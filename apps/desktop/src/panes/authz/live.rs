//! Live checks: while they are on, the open workspace replays each request its proxy captures,
//! whether or not the Authorization pane was ever opened. They run on the workspace's own
//! runtime, one exchange at a time, and only to hosts its scope names.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use domain::{BlobStore, EventBus, EventKind, TrafficRecord, TrafficTool, WorkspaceStore};
use policy::{EgressPacer, ScopePolicy};
use protect::AgentVaultBroker;
use proxy::authz::{AccountUse, AuthzOriginal, AuthzResult, AuthzSessions, check_authorization};
use proxy::intruder::{AttackContext, AttackControl};
use proxy::{Caller, SessionRegistry, SignInMode};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{broadcast, mpsc};
use weft::Proxy;
use weft::kit::Tone;

use super::{
    CANNOT_KEEP_UP, UNSCOPED, build_original, is_static, load_settings, resolve_identities, say,
    store_result,
};
use crate::App;
use crate::host::{Host, record_url};

/// Captured requests that wait for their check; one more is not checked, and said so.
const WAITING: usize = 256;

/// What a live check has to say to the window.
#[derive(Debug, Clone)]
pub(crate) enum LiveNote {
    Checked(Box<AuthzResult>),
    Warned(String),
    /// The checks fell behind and this many events were missed.
    Lagged(u64),
}

/// The workspace's live checks, and what every Authz run of it knows about its identities.
pub(crate) struct LiveAuthz {
    /// Stopped while live checks are off: switching off ends the check that is running and
    /// drops the ones that wait.
    run: Mutex<Arc<AttackControl>>,
    pub(crate) sessions: AuthzSessions,
    notes: broadcast::Sender<LiveNote>,
    said_unscoped: AtomicBool,
}

impl LiveAuthz {
    pub(crate) fn new(on: bool) -> Self {
        let run = AttackControl::for_switch();
        if !on {
            run.stop();
        }
        Self {
            run: Mutex::new(Arc::new(run)),
            sessions: AuthzSessions::default(),
            notes: broadcast::channel(WAITING).0,
            said_unscoped: AtomicBool::new(false),
        }
    }

    fn run(&self) -> Arc<AttackControl> {
        Arc::clone(&self.run.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn is_on(&self) -> bool {
        !self.run().is_stopped()
    }

    pub(crate) fn set(&self, on: bool) {
        let mut run = self.run.lock().unwrap_or_else(PoisonError::into_inner);
        if !on {
            run.stop();
        } else if run.is_stopped() {
            *run = Arc::new(AttackControl::for_switch());
            self.said_unscoped.store(false, Ordering::Relaxed);
        }
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<LiveNote> {
        self.notes.subscribe()
    }

    fn say(&self, note: LiveNote) {
        // Nobody listens in a headless host; the results are in the store all the same.
        let _ = self.notes.send(note);
    }
}

/// Whether a live check looks at `record` at all: a successful request of the operator's that
/// is not for a static file.
fn checkable(record: &TrafficRecord) -> bool {
    record.tool == TrafficTool::Proxy
        && (200..300).contains(&record.status_code)
        && !is_static(&record.path)
}

/// What checking one captured exchange needs.
pub(crate) struct LiveChecker {
    store: WorkspaceStore,
    blobs: BlobStore,
    bus: EventBus,
    scope: Arc<tokio::sync::Mutex<ScopePolicy>>,
    pacer: Arc<tokio::sync::Mutex<EgressPacer>>,
    vault: AgentVaultBroker,
    authz: Arc<LiveAuthz>,
    logins: Arc<SessionRegistry>,
}

impl LiveChecker {
    pub(crate) async fn check(
        &self,
        traffic_id: i64,
        control: &AttackControl,
    ) -> Result<Option<AuthzResult>, String> {
        let record = self
            .store
            .get_traffic_by_id(traffic_id)
            .map_err(|e| e.to_string())?;
        let Some(record) = record else {
            return Ok(None);
        };
        if !checkable(&record) {
            return Ok(None);
        }
        let policy = self.scope.lock().await.for_operator();
        let url = record_url(&record);
        if !policy.url_in_declared_scope(&url) {
            // The operator policy allows every host while no scope is declared; a check nobody
            // asked for must not send the identities to whatever was browsed.
            if policy.url_in_scope(&url) && !self.authz.said_unscoped.swap(true, Ordering::Relaxed)
            {
                self.authz.say(LiveNote::Warned(UNSCOPED.to_string()));
            }
            return Ok(None);
        }
        let settings = load_settings(&self.store);
        let identities = resolve_identities(&self.vault, &settings)?;
        if identities.is_empty() && !settings.config.test_unauthenticated {
            return Ok(None);
        }
        let (request, status, body, id) = build_original(&self.blobs, record)?;
        let pacer = self.pacer.lock().await.clone();
        let ctx = AttackContext {
            policy: &policy,
            pacer: &pacer,
            store: &self.store,
            blobs: Some(&self.blobs),
            bus: Some(&self.bus),
            sessions: Some(&self.logins),
        };
        let result = check_authorization(
            AuthzOriginal {
                request: &request,
                status,
                body: &body,
                traffic_id: Some(id),
            },
            &identities,
            Some(&self.vault.for_operator()),
            &self.authz.sessions,
            &settings.config,
            ctx,
            control,
            // Nobody asked for this check, so it signs nobody in.
            AccountUse {
                caller: Caller::Operator,
                sign_in: SignInMode::HeldOnly,
            },
        )
        .await
        .map_err(|err| err.to_string())?;
        if let Some(result) = &result {
            store_result(&self.store, result);
        }
        Ok(result)
    }
}

impl Host {
    pub(crate) fn live_checker(&self) -> LiveChecker {
        LiveChecker {
            store: self.store.clone(),
            blobs: self.blobs.clone(),
            bus: self.bus.clone(),
            scope: Arc::clone(&self.scope),
            pacer: Arc::clone(&self.pacer),
            vault: self.vault.clone(),
            authz: Arc::clone(&self.authz),
            logins: Arc::clone(&self.sessions),
        }
    }

    /// Start following the proxy's captures, for as long as the host's runtime lives. Live
    /// checks then run whenever they are on, as saved when the workspace opens.
    pub(crate) fn start_live_authz(&self) {
        let checker = self.live_checker();
        let authz = Arc::clone(&self.authz);
        let store = self.store.clone();
        // Subscribed here, so nothing captured after the workspace opened is missed.
        let mut events = self.bus.subscribe();
        let (queue, mut waiting) = mpsc::channel::<(i64, Arc<AttackControl>)>(WAITING);
        self.runtime().spawn(async move {
            let mut full = false;
            loop {
                let event = match events.recv().await {
                    Ok(event) => event,
                    Err(RecvError::Lagged(missed)) => {
                        if authz.is_on() {
                            authz.say(LiveNote::Lagged(missed));
                        }
                        continue;
                    }
                    Err(RecvError::Closed) => break,
                };
                let control = authz.run();
                if event.kind != EventKind::TrafficExchangeCaptured || control.is_stopped() {
                    continue;
                }
                let Some(id) = event.payload.get("traffic_id").and_then(|v| v.as_i64()) else {
                    continue;
                };
                // What is never checked must not take a place in the queue.
                match store.get_traffic_by_id(id) {
                    Ok(Some(record)) if checkable(&record) => {}
                    Ok(_) => continue,
                    Err(err) => {
                        authz.say(LiveNote::Warned(err.to_string()));
                        continue;
                    }
                }
                let refused = queue.try_send((id, control)).is_err();
                if refused && !full {
                    authz.say(LiveNote::Warned(CANNOT_KEEP_UP.to_string()));
                }
                full = refused;
            }
        });
        let authz = Arc::clone(&self.authz);
        self.runtime().spawn(async move {
            while let Some((id, control)) = waiting.recv().await {
                if control.is_stopped() {
                    continue;
                }
                // The switch outlives a stop of what sends; the check under way, which holds the
                // scope it was started with, does not.
                let sending = policy::stop::Ticket::now();
                let checked = tokio::select! {
                    biased;
                    () = sending.stopped() => Err(policy::stop::Stopped.to_string()),
                    checked = checker.check(id, &control) => checked,
                };
                match checked {
                    Ok(Some(result)) => {
                        if let Some(why) = &result.unrecorded {
                            authz.say(LiveNote::Warned(why.clone()));
                        }
                        authz.say(LiveNote::Checked(Box::new(result)));
                    }
                    Ok(None) => {}
                    Err(err) => authz.say(LiveNote::Warned(err)),
                }
            }
        });
    }
}

/// Show what `host`'s live checks find, while the workspace of `epoch` is the open one.
pub(crate) fn follow(host: &Host, ui: &Proxy<App>, epoch: u64) {
    let mut notes = host.authz.subscribe();
    let ui = ui.clone();
    host.runtime().spawn(async move {
        loop {
            let note = match notes.recv().await {
                Ok(note) => Some(note),
                // Every result is stored: a window that fell behind reads them again.
                Err(RecvError::Lagged(_)) => None,
                Err(RecvError::Closed) => break,
            };
            ui.send(move |app: &mut App, _| {
                if app.workspace_epoch != epoch {
                    return;
                }
                match note {
                    Some(LiveNote::Checked(result)) => app.authz.upsert_result(*result),
                    Some(LiveNote::Warned(words)) => app.toast(Tone::Danger, say(&words)),
                    Some(LiveNote::Lagged(missed)) => {
                        let words = app.plural(
                            "authz.live.fell_behind",
                            missed as f64,
                            &[("count", &missed)],
                        );
                        app.toast(Tone::Danger, words);
                    }
                    None => super::reload(app),
                }
            });
        }
    });
}

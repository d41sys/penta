//! A replay that is signed in: the rules' actions, the session put on, the answer judged and,
//! once, the request sent again.

use protect::WrittenHandles;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use domain::WorkspaceStore;
use policy::ScopePolicy;

use super::registry::Judged;
use super::wire::{holds_marker, strip_markers};
use super::{LoginContext, LoginUse, SessionRegistry, SignIn, Slot, select};
use crate::replay::{ReplayError, ReplayOptions, ReplayRequest, ReplayResponse, Wire, replay_once};
use crate::session_rules::{SessionRuleTool, apply_pre_send, load_session_rules};

impl From<SignIn> for ReplayError {
    fn from(refused: SignIn) -> Self {
        Self::SignIn {
            account: refused.account,
            why: refused.why,
            answer: refused.answer,
        }
    }
}

/// Whether a redirect hop to `url` keeps the login of `who`: by account, one its hosts do not
/// cover goes without it.
pub(crate) fn covers_hop(
    store: &WorkspaceStore,
    who: LoginUse<'_>,
    method: &str,
    url: &str,
) -> bool {
    !matches!(who, LoginUse::Account(_))
        || load_session_rules(store)
            .is_ok_and(|rules| select(&rules, who, Some(method), url, None).is_ok())
}

/// Send `req` with `options.login`.
pub(crate) async fn send(
    req: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    options: ReplayOptions<'_>,
    mut written: WrittenHandles,
) -> Result<ReplayResponse, ReplayError> {
    let rules = load_session_rules(store).map_err(ReplayError::Store)?;
    let tool = SessionRuleTool::of(&options.tool_source);
    let mut applicable = Vec::new();
    if let Some(tool) = tool {
        for rule in &rules {
            if rule
                .applies_to(tool, &req.url)
                .map_err(|e| ReplayError::Store(format!("session rule '{}': {e}", rule.name)))?
            {
                applicable.push(rule.clone());
            }
        }
    }
    // What the person typed is judged from the request as it was given: a cookie or header a
    // rule puts on it is not theirs.
    let given = options.keep_typed.then(|| {
        let mut headers = req.headers.clone();
        strip_markers(&mut String::new(), &mut headers, &mut Vec::new());
        headers
    });
    let mut prepared = req.clone();
    apply_pre_send(
        store,
        &applicable,
        &mut prepared,
        options.tested,
        &mut written,
    )?;
    let marked = holds_marker(&prepared.url, &prepared.headers, &prepared.body);
    if marked {
        strip_markers(&mut prepared.url, &mut prepared.headers, &mut prepared.body);
    }
    // Under the rules, only the tools they name are signed in.
    let login = if tool.is_none() && options.login == LoginUse::Rules {
        None
    } else {
        select(
            &rules,
            options.login,
            Some(&prepared.method),
            &prepared.url,
            tool,
        )?
    };
    let Some(login) = login else {
        return replay_once(&prepared, policy, store, options, Wire::default(), written)
            .await
            .map(|(response, _)| response);
    };
    let own;
    let registry = match options.sessions {
        Some(registry) => registry,
        None => {
            own = SessionRegistry::new();
            &own
        }
    };
    let ctx = LoginContext {
        policy,
        store,
        blobs: options.blobs,
        bus: options.bus,
        // Only a person's own send lends the steps the vault: not an agent's or a role's.
        vault_broker: options
            .vault_broker
            .filter(|_| options.actor_label == "operator"),
    };
    // A marker asks for the session it stood for, unless what it stood in is under test.
    let sign_in = matches!(options.login, LoginUse::Account(_))
        || marked
            && !options
                .tested
                .iter()
                .any(|slot| matches!(slot, Slot::Header(_) | Slot::Cookie(_)));
    let mut lease = registry
        .lease_for(&ctx, Arc::new(login), &prepared.url, sign_in)
        .await?;
    // The answer that failed the check, while the request is about to go again.
    let mut first = None;
    loop {
        let overlay = lease.overlay(
            given.as_ref().unwrap_or(&prepared.headers),
            options.tested,
            options.keep_typed,
        );
        lease.typed = overlay.kept_typed;
        if let Some(first) = first.take_if(|_| overlay.all_typed()) {
            return Ok(first);
        }
        let wire = Wire {
            session: Some(&overlay),
            must_verify: overlay.sends() && lease.must_verify(),
            ..Wire::default()
        };
        let (response, received) = replay_once(
            &prepared,
            policy,
            store,
            options.clone(),
            wire,
            written.clone(),
        )
        .await?;
        if let Some(received) = received {
            lease.absorb(&received.headers, registry.now());
        }
        // Every credential on it was typed: nothing here says anything of the session.
        if overlay.all_typed() {
            return Ok(response);
        }
        let judged = registry
            .judged(lease, &prepared, &response, options.tested)
            .await;
        match judged {
            Ok(Judged::Clean) => return Ok(response),
            Ok(Judged::Dead) => {
                if let Some(dead) = options.dead_answer {
                    dead.store(true, Ordering::Relaxed);
                }
                return Ok(response);
            }
            Ok(Judged::Resend(next)) => {
                lease = next;
                first = Some(response);
            }
            Err(mut refused) => {
                refused.answer = Some(Box::new(response));
                return Err(refused.into());
            }
        }
    }
}

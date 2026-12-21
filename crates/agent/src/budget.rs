//! Job budgets: money, tokens and active wall-clock, checked before every model call.
//!
//! One counter is shared by every worker of a job tree. A call already in flight is allowed to
//! finish, so the overshoot is bounded by one call per concurrent worker. Time spent waiting
//! for an operator (or paused) does not count. A limit that is hit ends the run cleanly:
//! `Pause` leaves a job that `resume` can continue with a raised limit; `Stop` is final.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::autonomous::TokenUsage;
use crate::pricing::{Price, price_for};

/// A monotonic clock; tests drive a [`ManualClock`].
pub trait Clock: Send + Sync {
    fn elapsed(&self) -> Duration;
}

/// The process clock.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn elapsed(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// A clock that moves only when told to.
#[derive(Debug, Default)]
pub struct ManualClock {
    now: Mutex<Duration>,
}

impl ManualClock {
    pub fn advance(&self, by: Duration) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        *now += by;
    }
}

impl Clock for ManualClock {
    fn elapsed(&self) -> Duration {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a budget limits. `None` is unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub max_usd: Option<f64>,
    pub max_tokens: Option<u64>,
    /// Active wall-clock seconds.
    pub max_active_secs: Option<u64>,
}

impl BudgetLimits {
    /// The limits of `self` with each one `other` sets replaced.
    #[must_use]
    pub fn raised_by(self, other: Self) -> Self {
        Self {
            max_usd: other.max_usd.or(self.max_usd),
            max_tokens: other.max_tokens.or(self.max_tokens),
            max_active_secs: other.max_active_secs.or(self.max_active_secs),
        }
    }
}

/// What a job has used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Spent {
    pub usd: f64,
    pub tokens: u64,
    pub active_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetKind {
    Money,
    Tokens,
    Time,
}

impl BudgetKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Money => "money",
            Self::Tokens => "tokens",
            Self::Time => "time",
        }
    }
}

/// The answer to "may the next model call go out?".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Go,
    /// A limit is reached; checkpoint and stop, a `resume` with a raised limit can continue.
    Pause(BudgetKind),
    /// A limit is reached and the run is over (a worker's share, or a run with no job).
    Stop(BudgetKind),
}

/// What a budget does when a limit is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnLimit {
    Pause,
    Stop,
}

/// Seen by the autonomous loop around each model call.
pub trait CallGate: Send + Sync {
    /// `est_prompt_tokens` is the size of the request about to be sent.
    fn before_call(&self, est_prompt_tokens: u64) -> Verdict;
    fn after_call(&self, usage: &TokenUsage, provider: &str, model: &str);
    /// The run is (not) waiting for an operator; waiting time is not active time.
    fn set_waiting(&self, waiting: bool);
    /// How much of the tightest limit is used, as a share of what this view may use (1.0 is
    /// the point where it stops). `None` when nothing is limited.
    fn used_fraction(&self) -> Option<f64> {
        None
    }
}

/// Where the model is told how much budget is gone, as a share of the limit.
pub const BUDGET_WARNING_LEVELS: [f64; 3] = [0.70, 0.85, 0.95];

/// The notice for crossing warning level `level` (an index into [`BUDGET_WARNING_LEVELS`]).
#[must_use]
pub fn budget_warning(level: usize) -> String {
    let percent =
        (BUDGET_WARNING_LEVELS[level.min(BUDGET_WARNING_LEVELS.len() - 1)] * 100.0).round();
    let advice = if level == 0 {
        "Prioritise what is left and stop exploring side paths."
    } else if level == 1 {
        "Finish the checks in progress and prepare your report."
    } else {
        "Stop starting new work: save unwritten leads with `record_coverage` or `upsert_hypothesis` and write your final report now."
    };
    format!("Budget notice: about {percent}% of this run's budget is used. {advice}")
}

struct State {
    limits: BudgetLimits,
    spent: Spent,
    /// Clock reading since which the job has been active, if it is.
    active_since: Option<Duration>,
    last_price: Option<Price>,
}

struct Shared {
    state: Mutex<State>,
    clock: Arc<dyn Clock>,
    price_override: Option<Price>,
    notify: Notify,
}

/// A budget: the root of a job tree, or a worker's view of its root's counters.
pub struct JobBudget {
    shared: Arc<Shared>,
    /// The share of each limit this view may use; the rest is left for the root's report.
    reserve: f64,
    on_limit: OnLimit,
}

impl std::fmt::Debug for JobBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobBudget")
            .field("spent", &self.spent())
            .field("limits", &self.limits())
            .field("reserve", &self.reserve)
            .finish()
    }
}

impl JobBudget {
    /// A root budget. `price` overrides the built-in price table for the whole job.
    #[must_use]
    pub fn new(
        limits: BudgetLimits,
        spent: Spent,
        price: Option<Price>,
        on_limit: OnLimit,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    limits,
                    spent,
                    active_since: None,
                    last_price: price,
                }),
                clock,
                price_override: price,
                notify: Notify::new(),
            }),
            reserve: 1.0,
            on_limit,
        })
    }

    /// A worker's view: same counters, but it stops at `reserve` of each limit.
    #[must_use]
    pub fn child(self: &Arc<Self>, reserve: f64) -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::clone(&self.shared),
            reserve: reserve.clamp(0.0, 1.0),
            on_limit: OnLimit::Stop,
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn active_ms_in(&self, state: &State) -> u64 {
        let running = state.active_since.map_or(Duration::ZERO, |since| {
            self.shared.clock.elapsed().saturating_sub(since)
        });
        state
            .spent
            .active_ms
            .saturating_add(u64::try_from(running.as_millis()).unwrap_or(u64::MAX))
    }

    /// Start counting active time. Idempotent.
    pub fn start_clock(&self) {
        let mut state = self.state();
        if state.active_since.is_none() {
            state.active_since = Some(self.shared.clock.elapsed());
        }
    }

    /// Stop counting active time and fold what ran into `spent`.
    pub fn stop_clock(&self) {
        let mut state = self.state();
        if state.active_since.is_some() {
            state.spent.active_ms = self.active_ms_in(&state);
            state.active_since = None;
        }
    }

    #[must_use]
    pub fn spent(&self) -> Spent {
        let state = self.state();
        Spent {
            active_ms: self.active_ms_in(&state),
            ..state.spent
        }
    }

    #[must_use]
    pub fn limits(&self) -> BudgetLimits {
        self.state().limits
    }

    /// Replace the limits `limits` sets (a resume with more room) and wake waiters.
    pub fn raise(&self, limits: BudgetLimits) {
        {
            let mut state = self.state();
            state.limits = state.limits.raised_by(limits);
        }
        self.shared.notify.notify_waiters();
    }

    /// Resolves when [`raise`](Self::raise) is called.
    pub async fn raised(&self) {
        self.shared.notify.notified().await;
    }

    /// Whether the next call of about `est_prompt_tokens` may go out.
    #[must_use]
    pub fn check(&self, est_prompt_tokens: u64) -> Verdict {
        let state = self.state();
        let share = self.reserve;
        let hit = |kind| match self.on_limit {
            OnLimit::Pause => Verdict::Pause(kind),
            OnLimit::Stop => Verdict::Stop(kind),
        };
        if let Some(max) = state.limits.max_usd {
            let next = state
                .last_price
                .map_or(0.0, |p| p.tokens_usd(est_prompt_tokens, 0));
            if state.spent.usd + next >= max * share {
                return hit(BudgetKind::Money);
            }
        }
        if let Some(max) = state.limits.max_tokens {
            let used = state.spent.tokens.saturating_add(est_prompt_tokens);
            if used as f64 > max as f64 * share {
                return hit(BudgetKind::Tokens);
            }
        }
        if let Some(max) = state.limits.max_active_secs
            && self.active_ms_in(&state) as f64 >= max as f64 * 1000.0 * share
        {
            return hit(BudgetKind::Time);
        }
        Verdict::Go
    }

    /// The share of the tightest limit used, relative to what this view may use.
    #[must_use]
    pub fn fraction(&self) -> Option<f64> {
        let state = self.state();
        let share = self.reserve.max(f64::MIN_POSITIVE);
        [
            state
                .limits
                .max_usd
                .map(|max| state.spent.usd / (max * share)),
            state
                .limits
                .max_tokens
                .map(|max| state.spent.tokens as f64 / (max as f64 * share)),
            state
                .limits
                .max_active_secs
                .map(|max| self.active_ms_in(&state) as f64 / (max as f64 * 1000.0 * share)),
        ]
        .into_iter()
        .flatten()
        .filter(|f| f.is_finite())
        .reduce(f64::max)
    }

    /// Count a finished call.
    pub fn record(&self, usage: &TokenUsage, provider: &str, model: &str) {
        let price = self
            .shared
            .price_override
            .unwrap_or_else(|| price_for(provider, model));
        let mut state = self.state();
        state.last_price = Some(price);
        state.spent.usd += price.cost_usd(usage);
        state.spent.tokens = state
            .spent
            .tokens
            .saturating_add(usage.prompt_tokens)
            .saturating_add(usage.completion_tokens);
    }
}

impl CallGate for JobBudget {
    fn before_call(&self, est_prompt_tokens: u64) -> Verdict {
        self.check(est_prompt_tokens)
    }

    fn after_call(&self, usage: &TokenUsage, provider: &str, model: &str) {
        self.record(usage, provider, model);
    }

    fn set_waiting(&self, waiting: bool) {
        if waiting {
            self.stop_clock();
        } else {
            self.start_clock();
        }
    }

    fn used_fraction(&self) -> Option<f64> {
        self.fraction()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(limits: BudgetLimits, on_limit: OnLimit) -> (Arc<JobBudget>, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::default());
        let b = JobBudget::new(
            limits,
            Spent::default(),
            Some(Price {
                input_per_million: 1_000_000.0,
                output_per_million: 1_000_000.0,
            }),
            on_limit,
            clock.clone(),
        );
        (b, clock)
    }

    fn usage(prompt: u64, completion: u64) -> TokenUsage {
        TokenUsage {
            prompt_tokens: prompt,
            completion_tokens: completion,
        }
    }

    #[test]
    fn money_is_checked_before_the_call_and_shared_with_workers() {
        let (root, _) = budget(
            BudgetLimits {
                max_usd: Some(10.0),
                ..BudgetLimits::default()
            },
            OnLimit::Pause,
        );
        let worker = root.child(0.9);
        assert_eq!(root.check(0), Verdict::Go);
        // One dollar per token here: a worker spends $8 and the root sees it.
        worker.record(&usage(5, 3), "x", "y");
        assert_eq!(root.spent().usd, 8.0);
        assert_eq!(root.check(0), Verdict::Go);
        // The worker stops at 90% ($9) while the root may still make its final report.
        worker.record(&usage(1, 0), "x", "y");
        assert_eq!(worker.check(0), Verdict::Stop(BudgetKind::Money));
        assert_eq!(root.check(0), Verdict::Go);
        root.record(&usage(1, 0), "x", "y");
        assert_eq!(root.check(0), Verdict::Pause(BudgetKind::Money));
    }

    #[test]
    fn a_request_that_would_cross_the_token_limit_is_refused() {
        let (b, _) = budget(
            BudgetLimits {
                max_tokens: Some(100),
                ..BudgetLimits::default()
            },
            OnLimit::Stop,
        );
        b.record(&usage(60, 0), "x", "y");
        assert_eq!(b.check(40), Verdict::Go);
        assert_eq!(b.check(41), Verdict::Stop(BudgetKind::Tokens));
    }

    #[test]
    fn waiting_time_is_not_active_time() {
        let (b, clock) = budget(
            BudgetLimits {
                max_active_secs: Some(60),
                ..BudgetLimits::default()
            },
            OnLimit::Pause,
        );
        b.start_clock();
        clock.advance(Duration::from_secs(30));
        b.set_waiting(true);
        clock.advance(Duration::from_secs(3600));
        b.set_waiting(false);
        assert_eq!(b.spent().active_ms, 30_000);
        assert_eq!(b.check(0), Verdict::Go);
        clock.advance(Duration::from_secs(30));
        assert_eq!(b.check(0), Verdict::Pause(BudgetKind::Time));
    }

    #[test]
    fn raising_a_limit_lets_a_paused_budget_go_again() {
        let (b, _) = budget(
            BudgetLimits {
                max_tokens: Some(10),
                ..BudgetLimits::default()
            },
            OnLimit::Pause,
        );
        b.record(&usage(10, 0), "x", "y");
        assert_eq!(b.check(1), Verdict::Pause(BudgetKind::Tokens));
        b.raise(BudgetLimits {
            max_tokens: Some(100),
            ..BudgetLimits::default()
        });
        assert_eq!(b.check(1), Verdict::Go);
    }

    #[test]
    fn a_local_model_costs_nothing_without_an_override() {
        let b = JobBudget::new(
            BudgetLimits {
                max_usd: Some(0.01),
                ..BudgetLimits::default()
            },
            Spent::default(),
            None,
            OnLimit::Stop,
            Arc::new(ManualClock::default()),
        );
        b.record(&usage(5_000_000, 5_000_000), "ollama", "llama3.1");
        assert_eq!(b.spent().usd, 0.0);
        assert_eq!(b.check(0), Verdict::Go);
    }
}

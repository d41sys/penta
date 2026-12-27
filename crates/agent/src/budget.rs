//! What model calls may cost. A [`BudgetLedger`] holds an upper bound of the price of a call
//! before it is sent ([`BudgetLedger::reserve`]) and replaces it with what the provider reported
//! once it is over, so calls in flight cannot together pass the limit.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::autonomous::{FinishReason, LlmTurnResponse, TokenUsage};
use crate::llm::LlmError;

/// The smallest reply a budget shrinks a call to: a tool call with its arguments, or a short
/// report, fits. With less room the call is refused before it is sent, rather than paid for and
/// cut off. A caller that asks for less than this gets what it asks for or nothing.
const MIN_REPLY_TOKENS: u64 = 1024;

/// Input tokens a provider may add to what the request body says (message framing, its own
/// tool-use preamble). The body's byte count bounds the rest: a token is at least one byte.
const REQUEST_OVERHEAD_TOKENS: u64 = 1024;

/// Holds the price of the request `build` makes and returns the body to send, whose output cap
/// is what the ledger granted. Without a ledger the body is built as asked.
pub(crate) fn admit(
    ledger: Option<&Arc<BudgetLedger>>,
    max_tokens: u32,
    build: impl Fn(u32) -> Value,
) -> Result<(Value, Option<Reservation>), BudgetError> {
    let body = build(max_tokens);
    let Some(ledger) = ledger else {
        return Ok((body, None));
    };
    let bytes = serde_json::to_vec(&body).map_or(0, |b| b.len() as u64);
    let held = ledger.reserve(
        bytes.saturating_add(REQUEST_OVERHEAD_TOKENS),
        bytes.div_ceil(4),
        max_tokens,
    )?;
    let body = if held.max_output() < max_tokens {
        build(held.max_output())
    } else {
        body
    };
    Ok((body, Some(held)))
}

/// Closes the reservation of a call with how it ended. A call the provider refused outright is
/// free; any other failure may have been billed, so the whole reservation is charged.
///
/// # Errors
/// When the reply was cut off at an output cap the budget had lowered: it is paid for, and the
/// run ends on the budget, not on an incomplete answer.
pub(crate) fn conclude(
    held: Option<Reservation>,
    outcome: Result<&LlmTurnResponse, &LlmError>,
) -> Result<(), BudgetError> {
    let Some(held) = held else { return Ok(()) };
    match outcome {
        Ok(reply) => {
            let cut = held.cut.filter(|_| reply.finish == FinishReason::Length);
            held.settle(&reply.usage);
            if let Some(shared) = cut {
                return Err(BudgetError::CutShort { shared });
            }
        }
        Err(error) if not_billed(error) => held.release(),
        Err(_) => drop(held),
    }
    Ok(())
}

/// Whether the request never reached a model: it was not sent, or was turned away with a
/// client error.
fn not_billed(error: &LlmError) -> bool {
    match error {
        LlmError::Http(e) => {
            e.is_builder() || e.is_connect() || e.status().is_some_and(|s| s.is_client_error())
        }
        LlmError::ContextOverflow(_) | LlmError::LocalOnly(_) | LlmError::Unrecorded(_) => true,
        // A stopped request may have reached the model.
        LlmError::InvalidBaseUrl(_)
        | LlmError::InvalidResponse(_)
        | LlmError::Budget(_)
        | LlmError::Stopped(_) => false,
    }
}

/// The token counts of one model call as the provider reported them. A provider that reports
/// none, or only one side, is [`Usage::Unknown`], which is not a free call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Usage {
    Known(TokenUsage),
    #[default]
    Unknown,
}

impl Usage {
    /// The counts when both were reported.
    #[must_use]
    pub fn from_counts(prompt: Option<u64>, completion: Option<u64>) -> Self {
        match (prompt, completion) {
            (Some(prompt_tokens), Some(completion_tokens)) => Self::Known(TokenUsage {
                prompt_tokens,
                completion_tokens,
            }),
            _ => Self::Unknown,
        }
    }
}

/// US dollars for a million tokens, as the user states them.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Pricing {
    pub input_usd_per_million: f64,
    pub output_usd_per_million: f64,
}

impl Pricing {
    fn cost(self, prompt: u64, completion: u64) -> f64 {
        (prompt as f64 * self.input_usd_per_million
            + completion as f64 * self.output_usd_per_million)
            / 1_000_000.0
    }

    /// Whether a cost can be computed at all.
    fn is_stated(self) -> bool {
        let valid = |p: f64| p.is_finite() && p >= 0.0;
        valid(self.input_usd_per_million)
            && valid(self.output_usd_per_million)
            && self.input_usd_per_million + self.output_usd_per_million > 0.0
    }
}

/// Why a call was not sent. `shared` says the limit that refused it is one this ledger shares
/// with others (a parent's), not its own.
#[derive(Debug, Clone, Copy, PartialEq, Error)]
pub enum BudgetError {
    #[error("a cost limit is set but the model has no price, so no call is sent")]
    NoPrice,
    #[error(
        "the cost limit leaves no room for another model call: ${committed:.4} of ${limit:.4} is spent or reserved"
    )]
    Cost {
        committed: f64,
        limit: f64,
        shared: bool,
    },
    #[error("the token limit is used up: {used} of {limit} tokens")]
    Tokens { used: u64, limit: u64, shared: bool },
    /// The reply ended at an output cap the budget had lowered.
    #[error("the budget left too little room and the model's reply was cut off")]
    CutShort { shared: bool },
}

/// What a ledger has been charged.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Spend {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
    /// Calls that returned a reply.
    pub replies: usize,
}

#[derive(Debug, Default)]
struct State {
    spent: Spend,
    reserved_usd: f64,
}

/// A spending limit, in US dollars, in tokens, or both (`0` is no limit). A [`child`] ledger
/// has its own limits and also charges every call to its parent.
///
/// [`child`]: BudgetLedger::child
#[derive(Debug)]
pub struct BudgetLedger {
    max_usd: f64,
    max_tokens: u64,
    pricing: Pricing,
    /// The most output tokens one call may ask for: a share of the parent's limits.
    reply_cap: u32,
    parent: Option<Arc<BudgetLedger>>,
    /// Shared by a ledger and its descendants: two reservations never interleave.
    admission: Arc<Mutex<()>>,
    state: Mutex<State>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl BudgetLedger {
    #[must_use]
    pub fn new(max_usd: f64, max_tokens: u64, pricing: Pricing) -> Arc<Self> {
        Arc::new(Self {
            max_usd,
            max_tokens,
            pricing,
            reply_cap: u32::MAX,
            parent: None,
            admission: Arc::default(),
            state: Mutex::default(),
        })
    }

    /// A ledger with its own limits, inside this one's and at the same prices.
    #[must_use]
    pub fn child(self: &Arc<Self>, max_usd: f64, max_tokens: u64) -> Arc<Self> {
        self.child_sharing(max_usd, max_tokens, None)
    }

    /// A [`child`](Self::child) that is one of several users of what this ledger has left:
    /// each of its `replies` calls may ask for no more than its share of it.
    #[must_use]
    pub fn child_sharing(
        self: &Arc<Self>,
        max_usd: f64,
        max_tokens: u64,
        replies: Option<usize>,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_usd,
            max_tokens,
            pricing: self.pricing,
            reply_cap: replies.map_or(u32::MAX, |n| self.reply_share(n)),
            parent: Some(Arc::clone(self)),
            admission: Arc::clone(&self.admission),
            state: Mutex::default(),
        })
    }

    fn chain(&self) -> impl Iterator<Item = &Self> {
        std::iter::successors(Some(self), |l| l.parent.as_deref())
    }

    /// Holds the price of a call of at most `input_upper` input tokens before it is sent. The
    /// reply is capped at what the limits can still pay, at most `max_output`;
    /// `input_estimate` is what is charged in tokens if the provider reports none.
    ///
    /// # Errors
    /// When a limit of this ledger or a parent cannot pay for the call, or a cost limit is set
    /// without prices. Nothing is held then.
    pub fn reserve(
        self: &Arc<Self>,
        input_upper: u64,
        input_estimate: u64,
        max_output: u32,
    ) -> Result<Reservation, BudgetError> {
        let _admitting = lock(&self.admission);
        let floor = u64::from(max_output).min(MIN_REPLY_TOKENS);
        let mut grant = u64::from(max_output.min(self.reply_cap));
        // Set once a limit lowers the cap; says whether that limit is shared.
        let mut cut = (grant < u64::from(max_output)).then_some(true);
        for (depth, ledger) in self.chain().enumerate() {
            let state = lock(&ledger.state);
            let shared = depth > 0;
            let used = state.spent.prompt_tokens + state.spent.completion_tokens;
            if ledger.max_tokens > 0 && used >= ledger.max_tokens {
                return Err(BudgetError::Tokens {
                    used,
                    limit: ledger.max_tokens,
                    shared,
                });
            }
            if ledger.max_usd <= 0.0 {
                continue;
            }
            if !self.pricing.is_stated() {
                return Err(BudgetError::NoPrice);
            }
            let committed = state.spent.cost_usd + state.reserved_usd;
            let room = ledger.max_usd - committed - self.pricing.cost(input_upper, 0);
            let output_price = self.pricing.output_usd_per_million;
            if room < self.pricing.cost(0, floor) || committed >= ledger.max_usd {
                return Err(BudgetError::Cost {
                    committed,
                    limit: ledger.max_usd,
                    shared,
                });
            }
            if output_price > 0.0 {
                // The cast saturates, so a tiny price cannot wrap to a small grant.
                let affordable = (room / output_price * 1_000_000.0) as u64;
                if affordable < grant {
                    grant = affordable;
                    cut = Some(shared);
                }
            }
        }
        let held_usd = self.pricing.cost(input_upper, grant);
        for ledger in self.chain() {
            lock(&ledger.state).reserved_usd += held_usd;
        }
        Ok(Reservation {
            ledger: Arc::clone(self),
            held_usd,
            input_estimate,
            max_output: u32::try_from(grant).unwrap_or(max_output),
            cut,
            open: true,
        })
    }

    #[must_use]
    pub fn spent(&self) -> Spend {
        lock(&self.state).spent.clone()
    }

    /// Whether a limit of this ledger is used up.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        let s = self.spent();
        (self.max_tokens > 0 && s.prompt_tokens + s.completion_tokens >= self.max_tokens)
            || (self.max_usd > 0.0 && s.cost_usd >= self.max_usd)
    }

    /// The most completion tokens one reply may ask for so that `replies` of them together stay
    /// inside what is left, but no less than a useful reply.
    fn reply_share(&self, replies: usize) -> u32 {
        let s = self.spent();
        let replies = replies.max(1) as u64;
        let mut room = u64::from(u32::MAX);
        if self.max_tokens > 0 {
            let used = s.prompt_tokens + s.completion_tokens;
            room = room.min(self.max_tokens.saturating_sub(used) / replies);
        }
        if self.max_usd > 0.0 && self.pricing.output_usd_per_million > 0.0 {
            let left = (self.max_usd - s.cost_usd).max(0.0);
            let affordable = (left / self.pricing.output_usd_per_million * 1_000_000.0) as u64;
            room = room.min(affordable / replies);
        }
        u32::try_from(room.max(MIN_REPLY_TOKENS)).unwrap_or(u32::MAX)
    }
}

/// Money held for one call. Dropping it without [`settle`](Self::settle) or
/// [`release`](Self::release) charges all of it: a call that was cancelled, cut off or failed
/// in a way that leaves billing open may have been billed in full.
#[derive(Debug)]
#[must_use]
pub struct Reservation {
    ledger: Arc<BudgetLedger>,
    held_usd: f64,
    input_estimate: u64,
    max_output: u32,
    /// The budget lowered `max_output`; true when a shared limit did.
    cut: Option<bool>,
    open: bool,
}

impl Reservation {
    /// The output-token cap the request must carry.
    #[must_use]
    pub fn max_output(&self) -> u32 {
        self.max_output
    }

    /// The call returned a reply: charge what it reported, or the ceiling held when it
    /// reported nothing.
    pub fn settle(mut self, usage: &Usage) {
        self.close(Some(usage), 1);
    }

    /// The call was refused before the model ran, so nothing is billed.
    pub fn release(mut self) {
        self.close(Some(&Usage::Known(TokenUsage::default())), 0);
    }

    fn close(&mut self, usage: Option<&Usage>, replies: usize) {
        if !std::mem::take(&mut self.open) {
            return;
        }
        let (prompt, completion, cost) = match usage {
            Some(Usage::Known(u)) => (
                u.prompt_tokens,
                u.completion_tokens,
                self.ledger
                    .pricing
                    .cost(u.prompt_tokens, u.completion_tokens),
            ),
            Some(Usage::Unknown) | None => (
                self.input_estimate,
                u64::from(self.max_output),
                self.held_usd,
            ),
        };
        for ledger in self.ledger.chain() {
            let mut state = lock(&ledger.state);
            state.reserved_usd = (state.reserved_usd - self.held_usd).max(0.0);
            state.spent.prompt_tokens = state.spent.prompt_tokens.saturating_add(prompt);
            state.spent.completion_tokens =
                state.spent.completion_tokens.saturating_add(completion);
            state.spent.cost_usd += cost;
            state.spent.replies += replies;
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.close(None, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), BudgetError>;

    /// $1 per million in, $10 per million out: 1,000 in and 1,000 out is $0.011.
    fn pricing() -> Pricing {
        Pricing {
            input_usd_per_million: 1.0,
            output_usd_per_million: 10.0,
        }
    }

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-12
    }

    fn known(prompt: u64, completion: u64) -> Usage {
        Usage::from_counts(Some(prompt), Some(completion))
    }

    #[test]
    fn calls_in_flight_hold_their_price_and_settle_to_what_was_reported() -> TestResult {
        let ledger = BudgetLedger::new(0.034, 0, pricing());
        let a = ledger.reserve(1_000, 1_000, 1_000)?;
        let b = ledger.reserve(1_000, 1_000, 1_000)?;
        // $0.022 is held: the third is cut to the $0.011 that is left after its input.
        assert_eq!(ledger.reserve(1_000, 1_000, 4_000)?.max_output(), 1_100);
        assert_eq!(ledger.spent().replies, 0);
        a.settle(&known(1_000, 100));
        b.release();
        let spent = ledger.spent();
        // The dropped third call is charged what it held, the released one nothing.
        assert!(close(spent.cost_usd, 0.002 + 0.012), "{}", spent.cost_usd);
        assert_eq!(spent.replies, 1);
        assert_eq!(
            (spent.prompt_tokens, spent.completion_tokens),
            (2_000, 1_200)
        );
        Ok(())
    }

    #[test]
    fn a_call_the_limit_cannot_pay_for_is_refused_and_holds_nothing() {
        let ledger = BudgetLedger::new(0.001, 0, pricing());
        // The input alone costs the whole limit, so not even a short reply fits.
        assert!(matches!(
            ledger.reserve(1_000, 250, 1_000),
            Err(BudgetError::Cost { shared: false, .. })
        ));
        assert_eq!(ledger.spent(), Spend::default());
        assert!(ledger.reserve(100, 25, 64).is_ok());
    }

    #[test]
    fn unknown_usage_is_not_free() -> TestResult {
        let ledger = BudgetLedger::new(1.0, 0, pricing());
        ledger.reserve(1_000, 250, 1_000)?.settle(&Usage::Unknown);
        // The ceiling that was held, in dollars; the estimate and the cap, in tokens.
        let spent = ledger.spent();
        assert!(close(spent.cost_usd, 0.011), "{}", spent.cost_usd);
        assert_eq!((spent.prompt_tokens, spent.completion_tokens), (250, 1_000));
        ledger.reserve(1_000, 250, 1_000)?.settle(&known(0, 0));
        assert!(close(ledger.spent().cost_usd, 0.011));
        assert_eq!(Usage::from_counts(Some(3), None), Usage::Unknown);
        Ok(())
    }

    #[test]
    fn a_cancelled_or_panicking_call_is_charged_what_it_held() -> TestResult {
        let ledger = BudgetLedger::new(1.0, 0, pricing());
        let held = ledger.reserve(1_000, 250, 1_000)?;
        let panicked = std::thread::spawn(move || {
            let _held = held;
            panic!("the call died");
        })
        .join();
        assert!(panicked.is_err());
        assert!(close(ledger.spent().cost_usd, 0.011));
        Ok(())
    }

    #[test]
    fn a_limit_without_prices_sends_nothing_and_no_limit_needs_none() -> TestResult {
        let unpriced = BudgetLedger::new(1.0, 0, Pricing::default());
        assert_eq!(
            unpriced.reserve(10, 10, 10).map(drop),
            Err(BudgetError::NoPrice)
        );
        let unlimited = BudgetLedger::new(0.0, 0, Pricing::default());
        assert_eq!(
            unlimited.reserve(1 << 40, 1, u32::MAX)?.max_output(),
            u32::MAX
        );
        Ok(())
    }

    #[test]
    fn a_child_charges_its_parent_and_the_tighter_limit_refuses() -> TestResult {
        let run = BudgetLedger::new(0.012, 0, pricing());
        let first = run.child(1.0, 0);
        first
            .reserve(1_000, 250, 1_000)?
            .settle(&known(1_000, 1_000));
        assert!(close(run.spent().cost_usd, 0.011));
        assert!(matches!(
            run.child(1.0, 0).reserve(1_000, 250, 1_000),
            Err(BudgetError::Cost { shared: true, .. })
        ));
        assert!(matches!(
            run.child(0.0005, 0).reserve(1_000, 250, 1_000),
            Err(BudgetError::Cost { shared: false, .. })
        ));
        Ok(())
    }

    #[test]
    fn a_token_limit_refuses_once_it_is_used_up() -> TestResult {
        let ledger = BudgetLedger::new(0.0, 100, Pricing::default());
        ledger.reserve(10, 10, 80)?.settle(&known(60, 40));
        assert!(ledger.exhausted());
        assert!(matches!(
            ledger.reserve(10, 10, 80),
            Err(BudgetError::Tokens {
                used: 100,
                limit: 100,
                shared: false
            })
        ));
        Ok(())
    }

    #[test]
    fn reservations_from_many_threads_never_pass_the_limit() {
        let run = BudgetLedger::new(0.11, 0, pricing());
        let held: Vec<_> = std::thread::scope(|s| {
            (0..32)
                .map(|_| s.spawn(|| run.child(0.0, 0).reserve(1_000, 250, 1_000)))
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|t| t.join().ok()?.ok())
                .collect()
        });
        held.into_iter().for_each(|r| r.settle(&Usage::Unknown));
        let cost = run.spent().cost_usd;
        assert!(cost <= 0.11 + 1e-9, "{cost}");
        assert!(cost > 0.1, "{cost}");
    }
}

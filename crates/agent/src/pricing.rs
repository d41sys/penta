//! Heuristic per-model token prices, used by the dashboard's cost column and by job budgets.
//!
//! The table is a guess by model family, not what a provider bills: providers can change
//! prices, bill cached tokens differently, or charge per request. Keep a token limit next to a
//! money limit, and set an explicit [`Price`] per job when the real rate is known.

use serde::{Deserialize, Serialize};

use crate::autonomous::TokenUsage;

/// USD per million tokens.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Price {
    pub input_per_million: f64,
    pub output_per_million: f64,
}

impl Price {
    pub const FREE: Self = Self {
        input_per_million: 0.0,
        output_per_million: 0.0,
    };

    /// USD of `usage` at this price.
    #[must_use]
    pub fn cost_usd(&self, usage: &TokenUsage) -> f64 {
        self.tokens_usd(usage.prompt_tokens, usage.completion_tokens)
    }

    #[must_use]
    pub fn tokens_usd(&self, prompt_tokens: u64, completion_tokens: u64) -> f64 {
        (prompt_tokens as f64 / 1_000_000.0) * self.input_per_million
            + (completion_tokens as f64 / 1_000_000.0) * self.output_per_million
    }
}

/// The price of `model` on `provider`. A local model costs nothing; an unknown hosted model gets
/// a conservative OpenAI-compatible estimate.
#[must_use]
pub fn price_for(provider: &str, model: &str) -> Price {
    let provider = provider.trim().to_ascii_lowercase();
    let model = model.trim().to_ascii_lowercase();
    if provider == "ollama" || provider == "local" || model.contains("local") {
        return Price::FREE;
    }
    let (input_per_million, output_per_million) = if model.contains("opus") {
        (15.0, 75.0)
    } else if model.contains("sonnet") {
        (3.0, 15.0)
    } else if model.contains("haiku") {
        (0.80, 4.0)
    } else if model.contains("gpt-4o-mini")
        || model.contains("o4-mini")
        || model.contains("o3-mini")
    {
        (0.15, 0.60)
    } else if model.contains("gpt-4o") || model.contains("gpt-4.1") {
        (2.50, 10.0)
    } else if model.contains("gemini") && model.contains("flash") {
        (0.10, 0.40)
    } else if model.contains("gemini") {
        (1.25, 5.0)
    } else if model.contains("deepseek") {
        (0.27, 1.10)
    } else {
        (1.0, 3.0)
    };
    Price {
        input_per_million,
        output_per_million,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_models_are_free_and_known_families_are_priced() {
        assert_eq!(price_for("ollama", "llama3.1"), Price::FREE);
        assert_eq!(price_for("openai", "my-local-model"), Price::FREE);
        let sonnet = price_for("anthropic", "claude-sonnet-4");
        assert!((sonnet.tokens_usd(1_000_000, 1_000_000) - 18.0).abs() < 1e-9);
    }

    #[test]
    fn an_unknown_hosted_model_uses_the_fallback_rate() {
        let p = price_for("openai", "mystery-1");
        assert!((p.tokens_usd(1_000_000, 0) - 1.0).abs() < 1e-9);
        assert!((p.tokens_usd(0, 1_000_000) - 3.0).abs() < 1e-9);
    }

    #[test]
    fn an_override_price_gives_the_exact_total() {
        let p = Price {
            input_per_million: 2.0,
            output_per_million: 8.0,
        };
        let usage = TokenUsage {
            prompt_tokens: 500_000,
            completion_tokens: 250_000,
        };
        assert!((p.cost_usd(&usage) - 3.0).abs() < 1e-9);
    }
}

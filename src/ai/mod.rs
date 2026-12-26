//! Optional, opt-in AI explanation subsystem.
//!
//! Guarantees:
//! - Disabled by default (`ai.enabled = false`, `ai.provider = "none"`).
//! - Core analysis works 100% offline with zero network calls.
//! - Redacts likely secrets locally before sending any request.
//! - Never allows AI output to override deterministic security findings.
//! - Treats AI output strictly as untrusted, sanitized display text.
//! - Falls back cleanly to local explanation whenever AI is unavailable.

pub mod ollama;
pub mod openai;
pub mod redact;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ai::ollama::OllamaProvider;
use crate::ai::openai::OpenAiProvider;
use crate::ai::redact::{redact_secrets, RedactionResult};
use crate::config::AiConfig;
use crate::risk::RiskLevel;
use crate::sanitize::sanitize_multiline;

/// Maximum response payload read from an AI provider (16 KiB).
pub const MAX_AI_RESPONSE_BYTES: usize = 16 * 1024;

pub const AI_UNTRUSTED_NOTICE: &str = "Supplementary AI text is untrusted and does not override Coffee's deterministic security risk findings.";

#[derive(Debug, Error)]
pub enum AiError {
    #[error("AI explanations are disabled in configuration")]
    Disabled,

    #[error("no AI provider is configured (`ai.provider = \"none\"`)")]
    NoProvider,

    #[error("this Coffee binary was built without the optional `ai` HTTP feature; rebuild with `cargo build --features ai` to enable network AI providers")]
    FeatureNotCompiled,

    #[error("missing API credentials: environment variable `{env_var}` is not set")]
    MissingCredentials { env_var: String },

    #[error("AI provider returned HTTP status {status}")]
    HttpStatus { status: u16 },

    #[error("AI provider request failed: {0}")]
    Network(String),

    #[error("AI provider returned an unexpected response format: {0}")]
    InvalidResponse(String),
}

/// Request passed to an `AiProvider` (always contains secret-redacted command text).
#[derive(Debug, Clone)]
pub struct AiExplainRequest {
    pub redacted_command: String,
    pub local_summary: String,
    pub local_risk_level: RiskLevel,
}

/// Sanitized supplementary explanation returned by an AI provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiExplanation {
    pub provider: String,
    pub model: String,
    pub text: String,
    pub untrusted_notice: String,
}

/// Structured outcome of an optional AI explanation attempt, including graceful fallback info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiOutcome {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explanation: Option<AiExplanation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub redactions_applied: usize,
}

/// Pluggable provider interface for optional AI backends.
pub trait AiProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn is_remote(&self) -> bool;
    fn privacy_notice(&self) -> String;
    fn explain(&self, request: &AiExplainRequest) -> Result<AiExplanation, AiError>;
}

/// Returns whether this build was compiled with the optional `ai` HTTP transport feature.
pub const fn ai_transport_compiled() -> bool {
    cfg!(feature = "ai")
}

/// Instantiates the configured provider (or `None` when disabled / provider is `"none"`).
pub fn build_provider(cfg: &AiConfig) -> Result<Box<dyn AiProvider>, AiError> {
    if !cfg.enabled {
        return Err(AiError::Disabled);
    }
    match cfg.provider.as_str() {
        "openai" => Ok(Box::new(OpenAiProvider::from_config(cfg))),
        "ollama" => Ok(Box::new(OllamaProvider::from_config(cfg))),
        _ => Err(AiError::NoProvider),
    }
}

/// Describes what data may leave the device for the selected provider configuration.
pub fn privacy_disclosure(cfg: &AiConfig) -> String {
    match cfg.provider.as_str() {
        "openai" => OpenAiProvider::from_config(cfg).privacy_notice(),
        "ollama" => OllamaProvider::from_config(cfg).privacy_notice(),
        _ => {
            "No AI provider configured; Coffee operates 100% offline and sends no network requests."
                .to_string()
        }
    }
}

/// Invokes a specific provider with local secret redaction and graceful fallback on error.
///
/// The returned text is always sanitized against terminal escape injection and
/// never alters deterministic risk findings.
pub fn request_with_provider(
    provider: &dyn AiProvider,
    raw_command: &str,
    local_summary: &str,
    local_risk_level: RiskLevel,
) -> AiOutcome {
    let RedactionResult {
        redacted,
        redaction_count,
        ..
    } = redact_secrets(raw_command);

    let summary = redact_secrets(local_summary);
    let redaction_count = redaction_count + summary.redaction_count;
    let req = AiExplainRequest {
        redacted_command: redacted,
        local_summary: summary.redacted,
        local_risk_level,
    };

    match provider.explain(&req) {
        Ok(mut expl) => {
            expl.text = sanitize_multiline(&expl.text);
            expl.untrusted_notice = AI_UNTRUSTED_NOTICE.to_string();
            AiOutcome {
                explanation: Some(expl),
                fallback_reason: None,
                redactions_applied: redaction_count,
            }
        }
        Err(err) => AiOutcome {
            explanation: None,
            fallback_reason: Some(format!(
                "AI explanation unavailable ({err}); showing local offline explanation."
            )),
            redactions_applied: redaction_count,
        },
    }
}

/// Attempts optional AI explanation according to `cfg`, falling back cleanly on error.
pub fn maybe_explain(
    cfg: &AiConfig,
    raw_command: &str,
    local_summary: &str,
    local_risk_level: RiskLevel,
) -> Option<AiOutcome> {
    if !cfg.enabled {
        return None;
    }
    match build_provider(cfg) {
        Ok(provider) => Some(request_with_provider(
            provider.as_ref(),
            raw_command,
            local_summary,
            local_risk_level,
        )),
        Err(err) => Some(AiOutcome {
            explanation: None,
            fallback_reason: Some(format!(
                "AI explanation unavailable ({err}); showing local offline explanation."
            )),
            redactions_applied: 0,
        }),
    }
}

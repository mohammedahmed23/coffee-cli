//! Coffee — Understand terminal commands before you execute them.
//!
//! Core library exposing parsing, curated command knowledge, plain-language
//! explanations, deterministic security risk analysis, configuration, guarded
//! execution, optional AI integration, and terminal/JSON rendering.

pub mod ai;
pub mod cli;
pub mod config;
pub mod execution;
pub mod explain;
pub mod invocation;
pub mod knowledge;
pub mod output;
pub mod parser;
pub mod paste;
pub mod risk;
pub mod sanitize;

use serde::{Deserialize, Serialize};

use crate::ai::AiOutcome;
use crate::config::Config;
use crate::explain::{explain_script, Explanation};
use crate::knowledge::KnowledgeBase;
use crate::parser::ast::{ParsedScript, UnsupportedNotice};
use crate::parser::{parse, ParseError};
use crate::risk::{assess_risk, RiskReport};

/// Complete static analysis output for a shell command string.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub command: String,
    pub fully_supported: bool,
    pub unsupported_constructs: Vec<UnsupportedNotice>,
    pub explanation: Explanation,
    pub risk: RiskReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai: Option<AiOutcome>,
}

/// Parses, explains, and risk-assesses a shell command string completely offline,
/// optionally enriching the output with an opt-in AI provider when `use_ai` is true
/// and AI is enabled in `cfg`.
pub fn analyze_command(
    input: &str,
    cfg: &Config,
    use_ai: bool,
) -> Result<(ParsedScript, AnalysisResult), ParseError> {
    let script = parse(input)?;
    let kb = KnowledgeBase::global();
    let explanation = explain_script(&script, input, kb);
    let risk = assess_risk(&script, input, &explanation, kb);

    let ai_outcome = if use_ai && cfg.ai.enabled {
        ai::maybe_explain(&cfg.ai, input, &explanation.summary, risk.overall)
    } else {
        None
    };

    let result = AnalysisResult {
        command: input.to_string(),
        fully_supported: script.is_fully_supported(),
        unsupported_constructs: script.unsupported.clone(),
        explanation,
        risk,
        ai: ai_outcome,
    };

    Ok((script, result))
}

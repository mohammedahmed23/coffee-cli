//! Stable, versioned JSON serialization for automation and CI integration.

use serde::Serialize;

use crate::ai::AiOutcome;
use crate::explain::Explanation;
use crate::parser::ast::UnsupportedNotice;
use crate::risk::rules::RuleDefinition;
use crate::risk::RiskReport;
use crate::sanitize::sanitize_inline;
use crate::AnalysisResult;

pub const JSON_SCHEMA_VERSION: &str = "1";

#[derive(Debug, Serialize)]
struct JsonAnalysisEnvelope<'a> {
    schema_version: &'static str,
    command: String,
    parse_status: JsonParseStatus<'a>,
    explanation: &'a Explanation,
    risk: &'a RiskReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    ai: Option<&'a AiOutcome>,
}

#[derive(Debug, Serialize)]
struct JsonParseStatus<'a> {
    fully_supported: bool,
    unsupported_constructs: &'a [UnsupportedNotice],
}

/// Serializes an `AnalysisResult` into stable pretty-printed JSON.
pub fn render_analysis_json(result: &AnalysisResult) -> Result<String, serde_json::Error> {
    let envelope = JsonAnalysisEnvelope {
        schema_version: JSON_SCHEMA_VERSION,
        command: sanitize_inline(&result.command),
        parse_status: JsonParseStatus {
            fully_supported: result.fully_supported,
            unsupported_constructs: &result.unsupported_constructs,
        },
        explanation: &result.explanation,
        risk: &result.risk,
        ai: result.ai.as_ref(),
    };
    serde_json::to_string_pretty(&envelope)
}

#[derive(Debug, Serialize)]
struct JsonRulesEnvelope<'a> {
    schema_version: &'static str,
    rules: &'a [RuleDefinition],
}

pub fn render_rules_json(rules: &[RuleDefinition]) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&JsonRulesEnvelope {
        schema_version: JSON_SCHEMA_VERSION,
        rules,
    })
}

pub fn render_rule_json(rule: &RuleDefinition) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(rule)
}

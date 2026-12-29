//! Stable, versioned JSON serialization for automation and CI integration.
//!
//! All string fields in the emitted JSON are sanitized against terminal control
//! sequences, bidirectional overrides, and invisible spoofing characters.

use serde::Serialize;

use crate::ai::AiOutcome;
use crate::explain::Explanation;
use crate::parser::ast::UnsupportedNotice;
use crate::risk::rules::RuleDefinition;
use crate::risk::RiskReport;
use crate::sanitize::{sanitize_inline, sanitize_multiline};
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

/// Serializes an `AnalysisResult` into stable pretty-printed JSON with all
/// string values sanitized against control/bidi/invisible character injection.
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
    let mut val = serde_json::to_value(&envelope)?;
    sanitize_json_value(&mut val, false);
    serde_json::to_string_pretty(&val)
}

#[derive(Debug, Serialize)]
struct JsonRulesEnvelope<'a> {
    schema_version: &'static str,
    rules: &'a [RuleDefinition],
}

pub fn render_rules_json(rules: &[RuleDefinition]) -> Result<String, serde_json::Error> {
    let mut val = serde_json::to_value(JsonRulesEnvelope {
        schema_version: JSON_SCHEMA_VERSION,
        rules,
    })?;
    sanitize_json_value(&mut val, false);
    serde_json::to_string_pretty(&val)
}

pub fn render_rule_json(rule: &RuleDefinition) -> Result<String, serde_json::Error> {
    let mut val = serde_json::to_value(rule)?;
    sanitize_json_value(&mut val, false);
    serde_json::to_string_pretty(&val)
}

fn sanitize_json_value(value: &mut serde_json::Value, allow_newlines: bool) {
    match value {
        serde_json::Value::String(s) => {
            *s = if allow_newlines {
                sanitize_multiline(s)
            } else {
                sanitize_inline(s)
            };
        }
        serde_json::Value::Array(items) => {
            for item in items {
                sanitize_json_value(item, allow_newlines);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let multiline = k == "text";
                sanitize_json_value(v, multiline);
            }
        }
        _ => {}
    }
}

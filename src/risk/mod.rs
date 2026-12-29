//! Deterministic, offline security risk analysis engine.
//!
//! Static analysis cannot guarantee safety: Coffee inspects AST structure and
//! curated heuristics without ever executing input, resolving environment
//! secrets, expanding command substitutions, or fetching URLs.

pub mod engine;
pub mod paths;
pub mod rules;

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::explain::Explanation;
use crate::knowledge::KnowledgeBase;
use crate::parser::ast::{ParsedScript, Span};

/// Conservative risk classification levels.
///
/// Ordering encodes conservative aggregation:
/// `Info < Low < Unknown < Medium < High < Critical`.
/// Thus an unknown command or unsupported syntax can never aggregate down to
/// `Info` or `Low`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RiskLevel {
    Info = 0,
    Low = 1,
    Unknown = 2,
    Medium = 3,
    High = 4,
    Critical = 5,
}

impl RiskLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Unknown => "UNKNOWN",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub const fn summary_label(self) -> &'static str {
        match self {
            Self::Info => "Read-only / informational with no risks identified by static analysis",
            Self::Low => "Routine local changes with no high-risk patterns identified",
            Self::Unknown => "Contains unknown commands, flags, or unsupported syntax; safety cannot be determined",
            Self::Medium => "Moderate impact or context-dependent effects; review before running",
            Self::High => "High risk of data loss, remote code execution, or security exposure",
            Self::Critical => "Critical risk of irreversible system damage or host compromise",
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RiskLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "INFO" => Ok(Self::Info),
            "LOW" => Ok(Self::Low),
            "UNKNOWN" => Ok(Self::Unknown),
            "MEDIUM" => Ok(Self::Medium),
            "HIGH" => Ok(Self::High),
            "CRITICAL" => Ok(Self::Critical),
            other => Err(format!(
                "invalid risk level `{other}` (expected one of: info, low, unknown, medium, high, critical)"
            )),
        }
    }
}

/// One deterministic security finding tied to an exact span of the analyzed command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFinding {
    pub rule_id: String,
    pub severity: RiskLevel,
    pub title: String,
    pub explanation: String,
    pub span: Span,
    pub matched_text: String,
    pub consequences: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safer_alternative: Option<String>,
}

/// Complete offline risk assessment for an analyzed shell command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskReport {
    pub overall: RiskLevel,
    pub findings: Vec<RiskFinding>,
    pub disclaimer: String,
}

pub const STATIC_ANALYSIS_DISCLAIMER: &str = "Static analysis cannot guarantee safety; actual effects depend on filesystem state, environment variables, permissions, and external targets.";

/// Runs deterministic offline security risk analysis over a parsed AST and its explanation.
pub fn assess_risk(
    script: &ParsedScript,
    input: &str,
    explanation: &Explanation,
    kb: &KnowledgeBase,
) -> RiskReport {
    engine::analyze(script, input, explanation, kb)
}

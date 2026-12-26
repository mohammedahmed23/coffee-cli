//! Explanation engine converting a parsed shell AST into plain-language breakdowns.
//!
//! Never invents meanings for unknown commands or unrecognized flags, and never
//! executes input or accesses external resources.

pub mod analyzer;

use serde::{Deserialize, Serialize};

use crate::knowledge::KnowledgeBase;
use crate::parser::ast::{ParsedScript, Span};

/// Semantic category for each item in a command breakdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakdownKind {
    Command,
    Subcommand,
    Flag,
    UnknownFlag,
    Argument,
    Path,
    Url,
    PermissionMode,
    EnvAssignment,
    EnvReference,
    Redirect,
    Pipe,
    Operator,
    CommandSubstitution,
    Arithmetic,
    Subshell,
    Group,
    Unsupported,
    Comment,
}

/// One explained token or structural element of a shell command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakdownItem {
    pub kind: BreakdownKind,
    pub token: String,
    pub description: String,
    pub span: Span,
    pub known: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Complete offline explanation of a parsed shell command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explanation {
    pub summary: String,
    pub items: Vec<BreakdownItem>,
    pub platform_notes: Vec<String>,
    pub unknown_commands: Vec<String>,
    pub unknown_flags: Vec<(String, String)>,
    pub has_unsupported_syntax: bool,
}

/// Generates a structured, plain-language explanation for `script` using `kb`.
pub fn explain_script(script: &ParsedScript, input: &str, kb: &KnowledgeBase) -> Explanation {
    analyzer::explain(script, input, kb)
}

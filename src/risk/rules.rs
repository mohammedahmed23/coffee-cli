//! Embedded deterministic security rule catalog for `coffee rules list` / `show`.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::risk::RiskLevel;

const RULES_TOML: &str = include_str!("../../data/rules/rules.toml");

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RulePack {
    rules: Vec<RuleDefinition>,
}

/// Structured documentation metadata for one deterministic Coffee security rule.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleDefinition {
    pub id: String,
    pub title: String,
    pub category: String,
    pub default_severity: RiskLevel,
    pub description: String,
    pub rationale: String,
    pub consequences: String,
    pub safer_alternative: String,
    #[serde(default)]
    pub examples: Vec<String>,
    pub limitations: String,
}

static RULE_CATALOG: OnceLock<Vec<RuleDefinition>> = OnceLock::new();

/// Returns all security rule definitions in catalog order.
pub fn all_rules() -> &'static [RuleDefinition] {
    RULE_CATALOG.get_or_init(|| {
        let pack: RulePack =
            toml::from_str(RULES_TOML).expect("embedded data/rules/rules.toml must be valid");
        pack.rules
    })
}

/// Looks up a rule definition by ID (case-insensitive, e.g., `COF001` or `cof001`).
pub fn find_rule(rule_id: &str) -> Option<&'static RuleDefinition> {
    let needle = rule_id.trim();
    all_rules()
        .iter()
        .find(|r| r.id.eq_ignore_ascii_case(needle))
}

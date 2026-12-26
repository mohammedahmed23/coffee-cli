//! Structured TOML schema for the curated local command knowledge database.

use serde::{Deserialize, Serialize};

/// A collection of command definitions stored in a TOML file under `data/commands/`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CommandPack {
    pub commands: Vec<CommandSpec>,
}

/// Metadata and curated plain-language documentation for a single CLI command.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CommandSpec {
    pub name: String,
    pub category: String,
    pub summary: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Indicates whether invoking this command without mutating flags or redirects
    /// is primarily read-only inspection.
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub platform_notes: Option<String>,
    #[serde(default)]
    pub positional_hint: Option<String>,
    #[serde(default)]
    pub flags: Vec<FlagSpec>,
    #[serde(default)]
    pub subcommands: Vec<SubcommandSpec>,
}

/// Metadata for a short and/or long CLI option.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FlagSpec {
    #[serde(default)]
    pub short: Option<String>,
    #[serde(default)]
    pub long: Option<String>,
    pub description: String,
    #[serde(default)]
    pub takes_value: bool,
    #[serde(default)]
    pub value_name: Option<String>,
    #[serde(default)]
    pub platform_notes: Option<String>,
}

/// Metadata for a subcommand (for example `git status` or `docker compose`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SubcommandSpec {
    pub name: String,
    pub summary: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub flags: Vec<FlagSpec>,
}

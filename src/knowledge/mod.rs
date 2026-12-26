//! Offline curated command knowledge database.
//!
//! Contributors can add commands and flags by editing TOML files under
//! `data/commands/`. Embedded data is parsed lazily and validated by unit tests.

pub mod embedded;
pub mod schema;

use std::collections::HashMap;
use std::sync::OnceLock;

use schema::{CommandPack, CommandSpec, FlagSpec, SubcommandSpec};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum KnowledgeError {
    #[error("failed to parse embedded command pack `{pack}`: {source}")]
    Parse {
        pack: String,
        source: toml::de::Error,
    },
    #[error("duplicate command name or alias `{name}` in knowledge database")]
    DuplicateCommand { name: String },
}

/// In-memory lookup index over curated command definitions.
#[derive(Debug)]
pub struct KnowledgeBase {
    commands: Vec<CommandSpec>,
    index: HashMap<String, usize>,
}

static GLOBAL_KB: OnceLock<KnowledgeBase> = OnceLock::new();

impl KnowledgeBase {
    /// Returns the shared process-wide knowledge database loaded from embedded TOML files.
    pub fn global() -> &'static Self {
        GLOBAL_KB.get_or_init(|| {
            Self::load_embedded().expect("embedded command knowledge database must be valid TOML")
        })
    }

    /// Loads and validates all embedded command packs.
    pub fn load_embedded() -> Result<Self, KnowledgeError> {
        let mut commands = Vec::new();
        let mut index = HashMap::new();

        for (pack_name, raw) in embedded::PACKS {
            let pack: CommandPack =
                toml::from_str(raw).map_err(|source| KnowledgeError::Parse {
                    pack: (*pack_name).to_string(),
                    source,
                })?;
            for cmd in pack.commands {
                let idx = commands.len();
                if index.insert(cmd.name.clone(), idx).is_some() {
                    return Err(KnowledgeError::DuplicateCommand {
                        name: cmd.name.clone(),
                    });
                }
                for alias in &cmd.aliases {
                    if index.insert(alias.clone(), idx).is_some() {
                        return Err(KnowledgeError::DuplicateCommand {
                            name: alias.clone(),
                        });
                    }
                }
                commands.push(cmd);
            }
        }

        Ok(Self { commands, index })
    }

    /// Looks up a command by executable name (stripping any leading path like `/bin/rm`).
    pub fn lookup(&self, command_name: &str) -> Option<&CommandSpec> {
        let base = basename(command_name);
        if let Some(&idx) = self.index.get(base) {
            return Some(&self.commands[idx]);
        }
        // Handle `mkfs.*` variants such as `mkfs.ext4`, `mkfs.xfs`, `mkfs.btrfs`.
        if base.starts_with("mkfs.") {
            if let Some(&idx) = self.index.get("mkfs") {
                return Some(&self.commands[idx]);
            }
        }
        None
    }

    /// Returns all registered command specifications.
    pub fn all_commands(&self) -> &[CommandSpec] {
        &self.commands
    }
}

impl CommandSpec {
    /// Finds a subcommand specification by name.
    pub fn find_subcommand(&self, name: &str) -> Option<&SubcommandSpec> {
        self.subcommands.iter().find(|sc| sc.name == name)
    }

    /// Finds a short flag (single character without leading `-`), checking subcommand flags first.
    pub fn find_short_flag<'a>(
        &'a self,
        sub: Option<&'a SubcommandSpec>,
        short: char,
    ) -> Option<&'a FlagSpec> {
        let mut buf = [0u8; 4];
        let needle = short.encode_utf8(&mut buf);
        if let Some(sc) = sub {
            if let Some(flag) = sc.flags.iter().find(|f| f.short.as_deref() == Some(needle)) {
                return Some(flag);
            }
        }
        self.flags
            .iter()
            .find(|f| f.short.as_deref() == Some(needle))
    }

    /// Finds a long flag (without leading `--`), checking subcommand flags first.
    pub fn find_long_flag<'a>(
        &'a self,
        sub: Option<&'a SubcommandSpec>,
        long: &str,
    ) -> Option<&'a FlagSpec> {
        if let Some(sc) = sub {
            if let Some(flag) = sc.flags.iter().find(|f| f.long.as_deref() == Some(long)) {
                return Some(flag);
            }
        }
        self.flags.iter().find(|f| f.long.as_deref() == Some(long))
    }
}

/// Extracts the final path component from an executable path such as `/usr/bin/curl`.
pub fn basename(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

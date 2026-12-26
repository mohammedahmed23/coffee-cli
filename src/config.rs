//! TOML configuration loading, validation, and secure persistence.
//!
//! Defaults are conservative and privacy-preserving: offline operation, AI
//! disabled, command history disabled, critical execution blocked, and explicit
//! confirmation required before any execution.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Environment variable allowing callers (and tests) to override the config file path.
pub const CONFIG_PATH_ENV: &str = "COFFEE_CONFIG_PATH";

pub const DEFAULT_OPENAI_ENDPOINT: &str = "https://api.openai.com/v1/chat/completions";
pub const DEFAULT_OPENAI_MODEL: &str = "gpt-4o-mini";
pub const DEFAULT_OLLAMA_ENDPOINT: &str = "http://127.0.0.1:11434/api/generate";
pub const DEFAULT_OLLAMA_MODEL: &str = "llama3.2";
pub const DEFAULT_API_KEY_ENV: &str = "OPENAI_API_KEY";
pub const DEFAULT_AI_TIMEOUT_SECS: u64 = 15;
pub const MAX_AI_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to determine platform configuration directory")]
    NoConfigDir,

    #[error("failed to read configuration file `{path}`: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("failed to write configuration file `{path}`: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("invalid TOML in configuration file `{path}`: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },

    #[error("failed to serialize configuration: {0}")]
    Serialize(#[from] toml::ser::Error),

    #[error("invalid configuration value for `{key}`: {reason}")]
    Validation { key: String, reason: String },

    #[error("unknown configuration key `{key}`")]
    UnknownKey { key: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: GeneralConfig,
    pub execution: ExecutionConfig,
    pub ai: AiConfig,
    pub privacy: PrivacyConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    /// `"auto"`, `"always"`, or `"never"`.
    pub color: String,
    /// `"text"`, `"compact"`, `"plain"`, or `"json"`.
    pub output: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            color: "auto".to_string(),
            output: "text".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExecutionConfig {
    pub enabled: bool,
    pub block_critical: bool,
    pub require_confirmation: bool,
    /// Explicit policy for compound shell syntax (pipes, redirects, operators, globs, vars).
    /// Disabled by default: Coffee prefers refusing compound execution over invoking a shell.
    pub allow_shell_compound: bool,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_critical: true,
            require_confirmation: true,
            allow_shell_compound: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiConfig {
    pub enabled: bool,
    /// `"none"`, `"openai"`, or `"ollama"`.
    pub provider: String,
    pub model: String,
    pub endpoint: String,
    /// Name of the environment variable holding an optional API key (NEVER the secret value itself).
    pub api_key_env: String,
    pub timeout_secs: u64,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "none".to_string(),
            model: String::new(),
            endpoint: String::new(),
            api_key_env: DEFAULT_API_KEY_ENV.to_string(),
            timeout_secs: DEFAULT_AI_TIMEOUT_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrivacyConfig {
    /// Disabled by default: Coffee does not record command history.
    pub history: bool,
}

impl Config {
    /// Resolves the active configuration file path using CLI override, env var,
    /// `XDG_CONFIG_HOME`, or platform-native configuration directory.
    pub fn resolve_path(override_path: Option<&Path>) -> Result<PathBuf, ConfigError> {
        if let Some(p) = override_path {
            return Ok(p.to_path_buf());
        }
        if let Ok(env_path) = std::env::var(CONFIG_PATH_ENV) {
            if !env_path.trim().is_empty() {
                return Ok(PathBuf::from(env_path));
            }
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return Ok(PathBuf::from(xdg).join("coffee").join("config.toml"));
            }
        }
        let dirs = ProjectDirs::from("", "", "coffee").ok_or(ConfigError::NoConfigDir)?;
        Ok(dirs.config_dir().join("config.toml"))
    }

    /// Loads configuration from `path`, returning secure defaults if the file does not exist.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let mut raw = String::new();
        fs::File::open(path)
            .and_then(|file| file.take(65537).read_to_string(&mut raw))
            .map_err(|source| ConfigError::Read {
                path: path.to_path_buf(),
                source,
            })?;
        // Guard against absurdly large config files.
        if raw.len() > 64 * 1024 {
            return Err(ConfigError::Validation {
                key: "config_file".to_string(),
                reason: "configuration file exceeds 64 KiB safety limit".to_string(),
            });
        }
        let cfg: Self = toml::from_str(&raw).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all configuration values against strict security and sanity constraints.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.execution.require_confirmation {
            return Err(ConfigError::Validation {
                key: "execution.require_confirmation".into(),
                reason: "interactive confirmation is mandatory".into(),
            });
        }
        if !matches!(self.general.color.as_str(), "auto" | "always" | "never") {
            return Err(ConfigError::Validation {
                key: "general.color".to_string(),
                reason: "must be one of: auto, always, never".to_string(),
            });
        }
        if !matches!(
            self.general.output.as_str(),
            "text" | "compact" | "plain" | "json"
        ) {
            return Err(ConfigError::Validation {
                key: "general.output".to_string(),
                reason: "must be one of: text, compact, plain, json".to_string(),
            });
        }
        if !matches!(self.ai.provider.as_str(), "none" | "openai" | "ollama") {
            return Err(ConfigError::Validation {
                key: "ai.provider".to_string(),
                reason: "must be one of: none, openai, ollama".to_string(),
            });
        }
        if self.ai.timeout_secs == 0 || self.ai.timeout_secs > MAX_AI_TIMEOUT_SECS {
            return Err(ConfigError::Validation {
                key: "ai.timeout_secs".to_string(),
                reason: format!("must be between 1 and {MAX_AI_TIMEOUT_SECS} seconds"),
            });
        }
        if !self.ai.api_key_env.is_empty() && !is_valid_env_var_name(&self.ai.api_key_env) {
            return Err(ConfigError::Validation {
                key: "ai.api_key_env".to_string(),
                reason: "must be a valid environment variable name (e.g., OPENAI_API_KEY), never a raw secret key".to_string(),
            });
        }
        if self.ai.model.chars().any(crate::sanitize::is_bidi_control)
            || self.ai.model.len() > 128
            || self
                .ai
                .model
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ConfigError::Validation {
                key: "ai.model".to_string(),
                reason: "must be at most 128 non-whitespace, non-control characters".to_string(),
            });
        }
        if !self.ai.endpoint.is_empty() {
            validate_endpoint(&self.ai.endpoint, &self.ai.provider)?;
        }
        Ok(())
    }

    /// Saves configuration to disk with restrictive file permissions on Unix.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let body = toml::to_string_pretty(self)?;
        let write_error = |source| ConfigError::Write {
            path: path.to_owned(),
            source,
        };
        let mut dirs = fs::DirBuilder::new();
        dirs.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dirs.mode(0o700);
        }
        dirs.create(parent).map_err(write_error)?;
        // Publish a private file atomically without following a destination symlink.
        let mut staged = tempfile::NamedTempFile::new_in(parent).map_err(write_error)?;
        staged.write_all(body.as_bytes()).map_err(write_error)?;
        staged.persist(path).map_err(|err| write_error(err.error))?;
        Ok(())
    }

    /// Reads a configuration value by dot-separated key.
    pub fn get_key(&self, key: &str) -> Result<String, ConfigError> {
        match key {
            "general.color" => Ok(self.general.color.clone()),
            "general.output" => Ok(self.general.output.clone()),
            "execution.enabled" => Ok(self.execution.enabled.to_string()),
            "execution.block_critical" => Ok(self.execution.block_critical.to_string()),
            "execution.require_confirmation" => Ok(self.execution.require_confirmation.to_string()),
            "execution.allow_shell_compound" => Ok(self.execution.allow_shell_compound.to_string()),
            "ai.enabled" => Ok(self.ai.enabled.to_string()),
            "ai.provider" => Ok(self.ai.provider.clone()),
            "ai.model" => Ok(self.ai.model.clone()),
            "ai.endpoint" => Ok(self.ai.endpoint.clone()),
            "ai.api_key_env" => Ok(self.ai.api_key_env.clone()),
            "ai.timeout_secs" => Ok(self.ai.timeout_secs.to_string()),
            "privacy.history" => Ok(self.privacy.history.to_string()),
            _ => Err(ConfigError::UnknownKey {
                key: key.to_string(),
            }),
        }
    }

    /// Validates and updates a configuration field by dot-separated key.
    pub fn set_key(&mut self, key: &str, value: &str) -> Result<(), ConfigError> {
        let mut candidate = self.clone();
        match key {
            "general.color" => candidate.general.color = value.to_string(),
            "general.output" => candidate.general.output = value.to_string(),
            "execution.enabled" => {
                candidate.execution.enabled = parse_bool(key, value)?;
            }
            "execution.block_critical" => {
                candidate.execution.block_critical = parse_bool(key, value)?;
            }
            "execution.require_confirmation" => {
                candidate.execution.require_confirmation = parse_bool(key, value)?;
            }
            "execution.allow_shell_compound" => {
                candidate.execution.allow_shell_compound = parse_bool(key, value)?;
            }
            "ai.enabled" => {
                candidate.ai.enabled = parse_bool(key, value)?;
            }
            "ai.provider" => candidate.ai.provider = value.to_string(),
            "ai.model" => candidate.ai.model = value.to_string(),
            "ai.endpoint" => candidate.ai.endpoint = value.to_string(),
            "ai.api_key_env" => candidate.ai.api_key_env = value.to_string(),
            "ai.timeout_secs" => {
                candidate.ai.timeout_secs =
                    value.parse::<u64>().map_err(|_| ConfigError::Validation {
                        key: key.to_string(),
                        reason: "must be a positive integer number of seconds".to_string(),
                    })?;
            }
            "privacy.history" => {
                candidate.privacy.history = parse_bool(key, value)?;
            }
            _ => {
                return Err(ConfigError::UnknownKey {
                    key: key.to_string(),
                });
            }
        }
        if candidate.ai.provider != self.ai.provider {
            candidate.ai.endpoint.clear();
            candidate.ai.model.clear();
        }
        if candidate.ai.provider != self.ai.provider
            || candidate.ai.endpoint != self.ai.endpoint
            || candidate.ai.api_key_env != self.ai.api_key_env
        {
            candidate.ai.enabled = false;
        }
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    /// Returns all supported configuration keys for help/documentation.
    pub const fn valid_keys() -> &'static [&'static str] {
        &[
            "general.color",
            "general.output",
            "execution.enabled",
            "execution.block_critical",
            "execution.require_confirmation",
            "execution.allow_shell_compound",
            "ai.enabled",
            "ai.provider",
            "ai.model",
            "ai.endpoint",
            "ai.api_key_env",
            "ai.timeout_secs",
            "privacy.history",
        ]
    }
}

fn parse_bool(key: &str, value: &str) -> Result<bool, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::Validation {
            key: key.to_string(),
            reason: "must be `true` or `false`".to_string(),
        }),
    }
}

pub(crate) fn is_local_endpoint(endpoint: &str) -> bool {
    let Some((_, rest)) = endpoint.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    ["localhost", "127.0.0.1", "[::1]"].iter().any(|host| {
        authority == *host
            || authority
                .strip_prefix(host)
                .and_then(|s| s.strip_prefix(':'))
                .is_some_and(|port| {
                    port.bytes().all(|b| b.is_ascii_digit())
                        && port.parse::<u16>().is_ok_and(|n| n > 0)
                })
    })
}

fn is_valid_env_var_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(crate) fn validate_endpoint(endpoint: &str, provider: &str) -> Result<(), ConfigError> {
    if endpoint.len() > 512
        || !endpoint.is_ascii()
        || endpoint.contains(['?', '#', '\\'])
        || endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ConfigError::Validation {
            key: "ai.endpoint".to_string(),
            reason: "use up to 512 ASCII bytes without whitespace, controls, backslashes, query, or fragment"
                .to_string(),
        });
    }
    let is_https = endpoint.starts_with("https://");
    let is_http = endpoint.starts_with("http://");
    if !is_https && !is_http {
        return Err(ConfigError::Validation {
            key: "ai.endpoint".to_string(),
            reason: "must start with `https://` or `http://`".to_string(),
        });
    }
    let after_scheme = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or("");
    let host_port = after_scheme.split('/').next().unwrap_or("");
    if host_port.is_empty() || host_port.contains('@') {
        return Err(ConfigError::Validation {
            key: "ai.endpoint".to_string(),
            reason: "must contain a valid host and must not embed credentials in the URL"
                .to_string(),
        });
    }
    let local = is_local_endpoint(endpoint);
    if is_http && (!local || provider != "ollama") {
        return Err(ConfigError::Validation {
            key: "ai.endpoint".to_string(),
            reason: "HTTPS required except for local Ollama".to_string(),
        });
    }
    Ok(())
}

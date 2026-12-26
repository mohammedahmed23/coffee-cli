use coffee::config::{Config, ConfigError};
use tempfile::TempDir;

#[test]
fn defaults_are_secure_and_offline() {
    let cfg = Config::default();
    assert_eq!(cfg.general.color, "auto");
    assert_eq!(cfg.general.output, "text");
    assert!(cfg.execution.enabled);
    assert!(cfg.execution.block_critical);
    assert!(cfg.execution.require_confirmation);
    assert!(!cfg.execution.allow_shell_compound);
    assert!(!cfg.ai.enabled);
    assert_eq!(cfg.ai.provider, "none");
    assert!(!cfg.privacy.history);
    cfg.validate().expect("default config must be valid");
}

#[test]
fn config_set_get_and_roundtrip_persistence() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("coffee").join("config.toml");

    let mut cfg = Config::default();
    cfg.set_key("general.color", "never").unwrap();
    cfg.set_key("general.output", "compact").unwrap();
    cfg.set_key("ai.provider", "ollama").unwrap();
    cfg.set_key("ai.timeout_secs", "20").unwrap();
    cfg.save(&path).expect("save config");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "config file should be user-readable/writable only"
        );
    }

    let loaded = Config::load(&path).expect("load config");
    assert_eq!(loaded.get_key("general.color").unwrap(), "never");
    assert_eq!(loaded.get_key("general.output").unwrap(), "compact");
    assert_eq!(loaded.get_key("ai.provider").unwrap(), "ollama");
    assert_eq!(loaded.get_key("ai.timeout_secs").unwrap(), "20");
    assert!(!loaded.ai.enabled);
}

#[test]
fn rejects_malicious_or_invalid_configuration_values() {
    let mut cfg = Config::default();

    assert!(matches!(
        cfg.set_key("general.color", "rainbow"),
        Err(ConfigError::Validation { .. })
    ));
    assert!(matches!(
        cfg.set_key("general.output", "xml"),
        Err(ConfigError::Validation { .. })
    ));
    assert!(matches!(
        cfg.set_key("ai.provider", "malicious-provider"),
        Err(ConfigError::Validation { .. })
    ));
    assert!(matches!(
        cfg.set_key("ai.timeout_secs", "0"),
        Err(ConfigError::Validation { .. })
    ));
    assert!(matches!(
        cfg.set_key("ai.timeout_secs", "9999"),
        Err(ConfigError::Validation { .. })
    ));
    // Must reject raw secret keys placed into `api_key_env`!
    assert!(matches!(
        cfg.set_key("ai.api_key_env", "sk-1234567890abcdef"),
        Err(ConfigError::Validation { .. })
    ));
    // Must reject non-HTTP/HTTPS endpoints or embedded credentials!
    assert!(matches!(
        cfg.set_key("ai.endpoint", "file:///etc/passwd"),
        Err(ConfigError::Validation { .. })
    ));
    assert!(matches!(
        cfg.set_key("ai.endpoint", "https://user:pass@evil.example/v1"),
        Err(ConfigError::Validation { .. })
    ));
    // Remote OpenAI must require HTTPS.
    cfg.set_key("ai.provider", "openai").unwrap();
    assert!(matches!(
        cfg.set_key("ai.endpoint", "http://api.openai.com/v1/chat/completions"),
        Err(ConfigError::Validation { .. })
    ));
    // Unknown keys rejected.
    assert!(matches!(
        cfg.set_key("nonexistent.key", "true"),
        Err(ConfigError::UnknownKey { .. })
    ));
}

#[test]
fn rejects_unknown_toml_fields_on_disk() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "[general]\ninjected_key = 'boom'\n").unwrap();

    assert!(matches!(
        Config::load(&path),
        Err(ConfigError::Parse { .. })
    ));
}

#[test]
fn confirmation_and_provider_boundaries() {
    let mut cfg = Config::default();
    assert!(cfg
        .set_key("execution.require_confirmation", "false")
        .is_err());
    cfg.set_key("ai.provider", "ollama").unwrap();
    for bad in [
        "http://localhost.example/api",
        "http://192.0.2.1/api",
        "https://example.org/api?key=demo",
        "http://localhost:bad",
    ] {
        assert!(cfg.set_key("ai.endpoint", bad).is_err());
    }
    cfg.set_key("ai.endpoint", "http://127.0.0.1:11434/api/generate")
        .unwrap();
    cfg.set_key("ai.enabled", "true").unwrap();
    cfg.set_key("ai.provider", "openai").unwrap();
    assert!(!cfg.ai.enabled);
    assert_eq!(cfg.ai.endpoint, "");
    assert!(cfg.set_key("ai.endpoint", "http://localhost:1234").is_err());
}

#[cfg(unix)]
#[test]
fn save_preserves_parent_and_symlink_target() {
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o750)).unwrap();
    let target = dir.path().join("fixture");
    let path = dir.path().join("config");
    fs::write(&target, "fixture").unwrap();
    symlink(&target, &path).unwrap();
    Config::default().save(&path).unwrap();
    assert_eq!(fs::read_to_string(target).unwrap(), "fixture");
    assert_eq!(
        fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
        0o750
    );
    fs::write(&path, " ".repeat(65537)).unwrap();
    assert!(matches!(
        Config::load(&path),
        Err(ConfigError::Validation { .. })
    ));
}

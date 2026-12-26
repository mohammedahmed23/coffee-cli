//! Embedded command knowledge packs compiled into the binary for offline startup.

pub const PACKS: &[(&str, &str)] = &[
    (
        "filesystem",
        include_str!("../../data/commands/filesystem.toml"),
    ),
    ("system", include_str!("../../data/commands/system.toml")),
    (
        "networking",
        include_str!("../../data/commands/networking.toml"),
    ),
    (
        "development",
        include_str!("../../data/commands/development.toml"),
    ),
    (
        "packages",
        include_str!("../../data/commands/packages.toml"),
    ),
];

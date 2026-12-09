//! Crate version information.

/// The version declared in `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// AGTree-compatible package version constant.
pub const AGTREE_VERSION: &str = VERSION;

//! Crate version information.

/// The version declared in `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version of the reviewed AGTree public-surface design snapshot.
///
/// This is not the crate version and does not claim runtime behavior parity.
pub const AGTREE_VERSION: &str = "5.0.0-alpha.0";

/// Exact commit of the reviewed AGTree public-surface design snapshot.
///
/// Behavior and generated compatibility data remain governed by the separately
/// admitted source pin.
pub const AGTREE_PUBLIC_SURFACE_COMMIT: &str = "7828893091d4a8e2198ed6f126d3e979bcaf6607";

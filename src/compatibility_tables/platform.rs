//! Explicitly injected platform definitions and fail-closed feature support.
//!
//! [`PlatformRegistry`] snapshots all registrations at build time. It contains
//! no mutable global state and leaves existing mask and generated-table
//! behavior unchanged.

mod compile;
mod definitions;
mod features;
mod query;
mod registry;

pub use definitions::{
    DefinitionError, GroupDefinition, PlatformDefinition, PlatformDefinitionError,
    PlatformGroupDefinition, PlatformQueryError, PlatformRegistryBuilder, QueryError,
};
pub use features::{
    FeatureCategory, FeatureSupport, FeatureSupportResult, PlatformFeatureSupport, RuleFamily,
    SelectorDialect, SyntaxFeature, SyntaxFeatureCategory, TrustGatedSyntax,
};
pub use query::{Platform, PlatformGroup, PlatformQuery};
pub use registry::{PlatformExpressionError, PlatformExpressionEvaluator, PlatformRegistry};

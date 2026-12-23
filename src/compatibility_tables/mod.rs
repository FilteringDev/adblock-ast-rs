//! Generated compatibility metadata and independently authored annotations.
//!
//! The tables are generated from pinned AGTree compatibility data plus
//! behavior-derived factual annotations admitted under the reference policy,
//! then embedded as static Rust values. GPL reference code and resource
//! payloads are never copied. [`PlatformRegistry`] provides the v5-style
//! immutable query context for built-in or custom platform/group definitions;
//! capability support can be queried per concrete member without folding mixed
//! group states into a Boolean. Runtime lookup does not read files, invoke
//! Git, inspect environment variables, or access the network.
//!
//! Static rows and ordered consumer stages are evidence about admitted syntax
//! and transformations, not proof that a browser, WebKit, Gecko, Chromium, or
//! another platform executed a rule. In particular, exact consumer spelling
//! admission does not establish a generic semantic or conversion contract for
//! `$reason`.
//!
//! Names are matched exactly. Aliases select a logical row; retrieval then
//! selects the requested platform variant, while existence checks additionally
//! require the queried alias to belong to that variant. Generic platform masks
//! remain an internal generated-row bridge. Public queries also accept
//! [`Platform`] and [`PlatformQuery`]. A missing name or platform returns no
//! generated result; registry feature queries return a typed error for undefined
//! support rather than fabricating a fallback.

mod catalog;
mod catalog_consumers;
mod consumer_modifiers;
mod extended_css;
#[rustfmt::skip]
mod generated;
mod masks;
mod models;
pub mod platform;
pub mod regex;
mod scriptlet_values;
mod tables;

use catalog::reserved_platform_availability;
pub(crate) use generated::WBLOCK_TRUSTED_SCRIPTLET_NAMES as WBLOCK_TRUSTED_SCRIPTLETS;
pub(crate) use generated::{WBLOCK_SCRIPTLET_DATA, WBLOCK_SCRIPTLET_NAMES};
pub(crate) use models::ScriptletValueContract;

pub use catalog::{PlatformAvailability, PlatformDescriptor, SpecificPlatform};
pub use consumer_modifiers::{ModifierStageSupport, PlatformModifierSupport};
pub use extended_css::{
    ExtendedCssArgumentShape, ExtendedCssCapability, ExtendedCssPlacement, ExtendedCssRuntimeNeed,
    extended_css_action, extended_css_action_by_kind, extended_css_action_support,
    extended_css_operator, extended_css_operator_by_kind, extended_css_operator_support,
    extended_css_platform_dialect, normalize_extended_css_operator_name,
};
pub use masks::{GenericPlatform, PlatformMask, parse_platform_mask};
pub use models::{
    ArgumentRole, CompatibilityCategory, CompatibilityMetadata, CompatibilityRecord,
    CompatibilityRow, ConsumerModifierSet, ConsumerModifierShape, JsonPathDialect,
    ModifierConsumer, ModifierData, ModifierStage, ModifierValueValidator, PlatformData,
    PlatformMatch, Provenance, ProvenanceKind, RedirectData, ResolvedPlatformMatch, ResourceType,
    ScriptletData, ScriptletParameter, SourceRowManifest,
};
pub use tables::{
    CompatibilityTable, NormalizedRedirectName, RedirectPriority, modifiers,
    normalize_modifier_name, normalize_redirect_name, parse_redirect_name, redirects, scriptlets,
};

pub use generated::{
    GENERATED_AGGREGATE_SHA256, GENERATED_AT_SOURCE_COMMIT, GENERATED_SCHEMA_VERSION,
    GENERATOR_VERSION, MODIFIER_ENTRY_COUNT, MODIFIER_ROW_COUNT, REDIRECT_ENTRY_COUNT,
    REDIRECT_ROW_COUNT, SCRIPTLET_ENTRY_COUNT, SCRIPTLET_ROW_COUNT, SOURCE_ROW_MANIFEST,
};
pub use platform::{
    DefinitionError, FeatureCategory, FeatureSupport, FeatureSupportResult, Platform,
    PlatformDefinition, PlatformDefinitionError, PlatformExpressionError,
    PlatformExpressionEvaluator, PlatformFeatureSupport, PlatformGroup, PlatformGroupDefinition,
    PlatformQuery, PlatformQueryError, PlatformRegistry, PlatformRegistryBuilder, QueryError,
    RuleFamily, SelectorDialect, SyntaxFeature, SyntaxFeatureCategory, TrustGatedSyntax,
};
pub use regex::{
    PlatformRegexBehavior, RegexContextBehavior, RegexEngine, RegexStage, RegexStageAvailability,
    RegexStageProfile, built_in_regex_behavior,
};
pub use scriptlet_values::{
    ScriptletValueConstraint, scriptlet_value_constraint, wblock_scriptlet_value_constraint,
};

pub(crate) use catalog_consumers::host_rule_max_hostnames;
pub(crate) use consumer_modifiers::known_consumer_name_public as consumer_modifier_known;
pub(crate) use consumer_modifiers::{
    exact_data as consumer_modifier_data, exact_identity as consumer_modifier_identity,
    is_exact_consumer as uses_exact_modifier_consumer,
};

pub(crate) fn wblock_scriptlet_name(name: &str) -> Option<&'static str> {
    WBLOCK_SCRIPTLET_NAMES
        .iter()
        .find(|candidate| **candidate == name)
        .copied()
        .or_else(|| {
            let stripped = name.strip_suffix(".js")?;
            WBLOCK_SCRIPTLET_NAMES
                .iter()
                .find(|candidate| **candidate == stripped)
                .copied()
        })
}

pub(crate) fn wblock_scriptlet_data(name: &str) -> Option<&'static ScriptletData> {
    let name = wblock_scriptlet_name(name)?;
    WBLOCK_SCRIPTLET_DATA
        .iter()
        .find(|data| data.metadata.name == name)
}

/// Returns the richer uBO parameter contract behind one wBlock spelling.
///
/// The wBlock catalog records names only. `name` may be any spelling of the
/// logical row, so callers must check wBlock admission separately.
pub(crate) fn wblock_ubo_scriptlet_data(name: &str) -> Option<&'static ScriptletData> {
    scriptlets()
        .row(name)?
        .entries
        .iter()
        .find(|entry| {
            entry
                .platforms
                .contains(SpecificPlatform::UboExtChrome.mask())
        })
        .map(|entry| &entry.data)
}

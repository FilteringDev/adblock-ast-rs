use std::collections::HashSet;

use adblock_ast::compatibility_tables::{
    ArgumentRole, CompatibilityCategory, CompatibilityMetadata, CompatibilityRecord,
    CompatibilityRow, CompatibilityTable, FeatureSupport, GENERATED_AGGREGATE_SHA256,
    GENERATED_AT_SOURCE_COMMIT, GENERATED_SCHEMA_VERSION, GENERATOR_VERSION, GenericPlatform,
    JsonPathDialect, MODIFIER_ENTRY_COUNT, MODIFIER_ROW_COUNT, ModifierStage, Platform,
    PlatformAvailability, PlatformDefinition, PlatformDefinitionError, PlatformDescriptor,
    PlatformGroup, PlatformGroupDefinition, PlatformMask, PlatformQuery, PlatformQueryError,
    PlatformRegexBehavior, PlatformRegistry, ProvenanceKind, REDIRECT_ENTRY_COUNT,
    REDIRECT_ROW_COUNT, RedirectData, RegexContextBehavior, RegexEngine, RegexStage,
    RegexStageProfile, ResourceType, RuleFamily, SCRIPTLET_ENTRY_COUNT, SCRIPTLET_ROW_COUNT,
    SOURCE_ROW_MANIFEST, ScriptletData, SelectorDialect, SpecificPlatform, SyntaxFeature,
    SyntaxFeatureCategory, TrustGatedSyntax, built_in_regex_behavior, modifiers,
    normalize_modifier_name, normalize_redirect_name, parse_platform_mask, parse_redirect_name,
    redirects, scriptlets,
};
use adblock_ast::nodes::{AdblockProduct, AdblockSyntax};
use adblock_ast::regex::{RegexContext, RegexProfile};
#[path = "compatibility_tables/consumer_catalog.rs"]
mod consumer_catalog;
#[path = "compatibility_tables/consumer_modifiers.rs"]
mod consumer_modifiers;
#[path = "compatibility_tables/generated_catalog.rs"]
mod generated_catalog;
#[path = "compatibility_tables/generated_tables.rs"]
mod generated_tables;
#[path = "compatibility_tables/registry.rs"]
mod registry;

//! Rust AST toolkit for adblock filter lists.
//!
//! The crate provides an AGTree v5-style public surface over an owned AST:
//! reusable rule/filter-list parser pipelines, typed generators, AST and raw
//! converters, compatibility-aware validators, deterministic walk/find
//! traversal, and an immutable platform registry for built-in or custom
//! targets. Modifier, redirect, scriptlet, selector, JSONPath, and trust
//! support are represented as independently tagged capabilities and unknown
//! support fails closed.
//!
//! The parser/generator/converter/validator flow is synchronous. With the
//! default `tokio-pipeline` feature, the separate `pipeline` module also
//! processes filter lists over bounded asynchronous input and output.
//!
//! See [`CONTRIBUTING.md`](https://github.com/FilteringDev/adblock-ast-rs/blob/main/CONTRIBUTING.md)
//! for development requirements and `docs/architecture.md` for the
//! TypeScript-to-Rust mapping.

mod ast_utils;
pub mod compatibility_tables;
pub mod converter;
pub mod diff_updates;
pub mod errors;
pub mod extended_css_runtime;
pub mod generator;
pub mod nodes;
pub mod parser;
#[cfg(feature = "tokio-pipeline")]
pub mod pipeline;
pub mod regex;
pub mod tokenizer;
pub mod utils;
pub mod validator;
pub mod version;
pub mod walker;

pub use compatibility_tables::{
    ExtendedCssArgumentShape, ExtendedCssCapability, ExtendedCssPlacement, ExtendedCssRuntimeNeed,
    FeatureCategory, FeatureSupport, FeatureSupportResult, ModifierConsumer, ModifierStage,
    ModifierStageSupport, Platform, PlatformDefinition, PlatformDefinitionError,
    PlatformExpressionError, PlatformExpressionEvaluator, PlatformFeatureSupport, PlatformGroup,
    PlatformGroupDefinition, PlatformModifierSupport, PlatformQuery, PlatformQueryError,
    PlatformRegexBehavior, PlatformRegistry, PlatformRegistryBuilder, RegexContextBehavior,
    RegexEngine, RegexStage, RegexStageAvailability, RegexStageProfile, RuleFamily,
    SelectorDialect, SyntaxFeature, SyntaxFeatureCategory, TrustGatedSyntax,
};
pub use converter::{
    ConversionOptions, ConversionResult, ExtendedCssConversionResult, ExtendedCssConverter,
    FilterListConverter, RawFilterListConverter, RawRuleConverter, RuleConverter,
};
pub use errors::{
    CapacityOverflowError, CapacityRegion, ConversionError, ConversionErrorKind, GenerationError,
    GenerationErrorKind, ParseError, ParseErrorKind, SourceSpanError, ValidationError,
    ValidationErrorKind,
};
pub use extended_css_runtime::{
    ExtendedCssActionAdapter, ExtendedCssActionPlan, ExtendedCssBranchMode, ExtendedCssDomAdapter,
    ExtendedCssObservationPlan, ExtendedCssRuntime, ExtendedCssRuntimeCapabilities,
    ExtendedCssRuntimeError, ExtendedCssRuntimeErrorKind, ExtendedCssRuntimeOptions,
    ExtendedCssRuntimeProfile, ExtendedCssRuntimeResult,
};
pub use generator::{ExtendedCssGenerator, FilterListGenerator, RuleGenerator};
pub use nodes::{
    AdblockProduct, AdblockSyntax, AnyCosmeticRule, AnyNetworkRule, AnyRule, App, AppList, AstNode,
    AttributeSelectorCase, AttributeSelectorFlagValue, AttributeSelectorOperator,
    AttributeSelectorOperatorValue, BasicNetworkRule, CommentMarker, CommentRule, CommentRuleType,
    CosmeticRule, CosmeticRuleSeparator, CosmeticRuleType, Domain, DomainList, DomainListSeparator,
    ElementHidingRule, ElementHidingRuleBody, EmptyRule, ExtendedCssAction, ExtendedCssActionKind,
    ExtendedCssArgument, ExtendedCssArgumentValue, ExtendedCssDialect, ExtendedCssOperator,
    ExtendedCssOperatorKind, ExtendedCssPattern, ExtendedCssPatternKind, ExtendedCssRule,
    ExtendedCssRuleBody, ExtendedCssSelector, ExtendedCssSelectorComponent,
    ExtendedCssSelectorList, FilterList, InvalidRule, ListItemNodeType, ListNodeType, Method,
    MethodList, Modifier, ModifierList, NetworkRule, NetworkRuleType, NewLine, NodeType, Parameter,
    ParameterList, QuoteKind, QuoteType, Raw, RawRule, RawSource, Rule, RuleCategory, RuleMetadata,
    ScriptletArgument, ScriptletInjectionRule, ScriptletInjectionRuleBody, SelectorCombinator,
    SelectorCombinatorValue, SelectorList, SourceSpan, StealthOption, StealthOptionList,
    SyntaxFlags, Value, ValueKind,
};
pub use parser::{
    ExtendedCssParseOptions, ExtendedCssParser, ExtendedCssParserCapacity, FilterListParseOptions,
    FilterListPipeline, FilterListScanner, MAX_EXTENDED_CSS_BRANCH_CAPACITY,
    MAX_EXTENDED_CSS_DEPTH_CAPACITY, MAX_EXTENDED_CSS_NODE_CAPACITY,
    MAX_EXTENDED_CSS_SOURCE_CAPACITY, ParseErrorHandler, ParseMode, ParseOptions, ParserCapacity,
    ParserOptions, RuleKind, RuleParserPipeline, ScannedRuleInfo,
};
pub use parser::{
    parse_app_list, parse_domain_list, parse_method_list, parse_modifier, parse_stealth_option_list,
};
pub use regex::{
    CapabilitySupport, RegexBraceQuantifierPolicy, RegexCapability, RegexContext, RegexDialect,
    RegexDuplicateGroupPolicy, RegexEscapePolicy, RegexProfile, RegexWordBoundaryPolicy,
};
pub use validator::{
    ExtendedCssValidator, FilterListValidator, ModifierValidationScope, ModifierValidator,
    RuleValidator, ValidationOptions, ValidationResult, ValidationWarning, ValidationWarningKind,
};
pub use version::AGTREE_VERSION;
pub use version::VERSION;
pub use walker::{WalkAction, WalkOptions, find, find_all, find_last, walk};

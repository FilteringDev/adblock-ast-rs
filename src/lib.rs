//! Rust AST toolkit for adblock filter lists.
//!
//! The crate provides an implemented, AGTree v5-style public surface over an
//! owned AST: reusable rule/filter-list parser pipelines, typed generators, AST
//! and raw converters, compatibility-aware validators, deterministic walk/find
//! traversal, and an immutable platform registry for built-in or custom
//! targets. Modifier, redirect, scriptlet, selector, JSONPath, and trust
//! support are independently tagged capabilities, and unknown support fails
//! closed.
//!
//! This is not a claim of complete TypeScript AGTree parity or wire-format
//! compatibility. Behavior outside the focused tests and admitted evidence
//! remains unsupported or unclaimed, including a generic semantic
//! compatibility/conversion contract for `$reason`.
//!
//! The parser/generator/converter/validator flow is synchronous. With the
//! default `tokio-pipeline` feature, the separate `pipeline` module also
//! processes filter lists over bounded asynchronous input and output.
//! Extended-CSS runtime evaluation and the Safari/wBlock runtime-handoff APIs
//! only return typed, host-owned plans. Optional external adapters may observe
//! exact parser, compiler, translator, matcher, or simulator stages, but none
//! of those results is browser execution. The 2027-01-01 committed-HEAD
//! closeout therefore keeps parser, static, engine, host, and browser evidence
//! separate. Exact uBOL child-Gitlink execution and Safari, Brave, and WebKit
//! browser/platform execution remain unavailable.
//!
//! See [`CONTRIBUTING.md`](https://github.com/FilteringDev/adblock-ast-rs/blob/main/CONTRIBUTING.md)
//! for development requirements, `docs/architecture.md` for the
//! TypeScript-to-Rust mapping, and `docs/reference-audit.md` for the dated
//! source-evidence closeout and explicit gaps.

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
pub mod runtime_handoff;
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
pub use runtime_handoff::{
    RuntimeHandoffError, RuntimeHandoffErrorKind, SafariAffinityScope, SafariContentBlocker,
    SafariFilterListPlan, SafariFilterListRulePlan, SafariListPlanOptions, SafariRuleLane,
    WblockRawJavaScriptHandoff, plan_safari_filter_list, plan_wblock_raw_javascript,
};
pub use validator::{
    ExtendedCssValidator, FilterListValidator, ModifierValidationScope, ModifierValidator,
    RuleValidator, ValidationOptions, ValidationResult, ValidationWarning, ValidationWarningKind,
};
pub use version::{AGTREE_PUBLIC_SURFACE_COMMIT, AGTREE_VERSION, VERSION};
pub use walker::{WalkAction, WalkOptions, find, find_all, find_last, walk};

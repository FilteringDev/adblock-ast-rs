use std::sync::Arc;

use adblock_ast::compatibility_tables::{
    ArgumentRole, JsonPathDialect, Platform, PlatformDefinition, PlatformRegistry,
    RegexContextBehavior, RegexEngine, RegexStage, RegexStageProfile, SpecificPlatform,
};
use adblock_ast::errors::ValidationErrorKind;
use adblock_ast::nodes::{
    AdblockSyntax, BasicNetworkRule, CosmeticRule, CosmeticRuleSeparator, ElementHidingRule,
    ElementHidingRuleBody, EmptyRule, HostRule, HostnameList, ModifierList, NetworkRule, Parameter,
    ParameterList, QuoteKind, Rule, RuleMetadata, ScriptletArgument, SelectorList, SourceSpan,
    Value,
};
use adblock_ast::parser::{ParseMode, ParserOptions, parse_filter_list, parse_rule};
use adblock_ast::regex::{RegexContext, RegexProfile};
use adblock_ast::validator::jsonpath::{
    JsonPathAnalysisState, JsonPathMode, JsonPathOperation, JsonPathSyntax,
    analyze_jsonpath_with_mode,
};
use adblock_ast::validator::{
    ValidationOptions, ValidationResult, ValidationWarningKind, validate_filter_list, validate_rule,
};
fn parse(input: &str) -> Rule {
    parse_rule(input, &ParserOptions::default()).expect("valid parser input")
}

fn options(platform: SpecificPlatform) -> ValidationOptions {
    ValidationOptions::new(platform)
}

fn trusted_adguard() -> ValidationOptions {
    options(SpecificPlatform::AdgExtChrome)
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true)
}

fn assert_send_sync<T: Send + Sync>() {}
#[path = "validation/api_and_rules.rs"]
mod api_and_rules;
#[path = "validation/cosmetic_and_scriptlet.rs"]
mod cosmetic_and_scriptlet;
#[path = "validation/modifiers.rs"]
mod modifiers;
#[path = "validation/regex_boundaries.rs"]
mod regex_boundaries;

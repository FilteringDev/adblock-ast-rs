//! Owned, thread-safe AST contracts for adblock rules.
//!
//! The values in this module model parsed state. Parsing and generation are
//! implemented separately over these owned values.

mod comments;
mod cosmetic;
mod extended_css;
mod network;
mod primitives;
mod rules;
mod selectors;

pub use comments::{
    Agent, AgentCommentRule, CommentMarker, CommentRule, ConfigCommentParams, ConfigCommentRule,
    ConfigNode, ConfigValue, ConfigValueKind, Hint, HintCommentRule, MetadataCommentRule,
    PreProcessorCommentParams, PreProcessorCommentRule, SimpleCommentRule,
};
pub use cosmetic::{
    CosmeticRule, CosmeticRuleSeparator, CssInjectionRule, CssInjectionRuleBody, ElementHidingRule,
    ElementHidingRuleBody, HtmlFilteringRule, HtmlFilteringRuleBody, JsInjectionRule,
    ScriptletInjectionRule, ScriptletInjectionRuleBody,
};
pub use extended_css::{
    ExtendedCssAction, ExtendedCssActionKind, ExtendedCssArgument, ExtendedCssArgumentValue,
    ExtendedCssDialect, ExtendedCssOperator, ExtendedCssOperatorKind, ExtendedCssPattern,
    ExtendedCssPatternKind, ExtendedCssRule, ExtendedCssRuleBody, ExtendedCssSelector,
    ExtendedCssSelectorComponent, ExtendedCssSelectorList,
};
pub use network::{
    App, AppList, BasicNetworkRule, Domain, DomainList, DomainListSeparator, HostRule,
    HostnameList, ListItemNodeType, ListNodeType, Method, MethodList, Modifier, ModifierList,
    NetworkRule, StealthOption, StealthOptionList,
};
pub use primitives::{
    AdblockProduct, AdblockSyntax, AnyCosmeticRule, AnyNetworkRule, AnyRule, AstNode,
    CommentRuleType, CosmeticRuleType, NetworkRuleType, NewLine, NodeType, Parameter,
    ParameterList, QuoteKind, QuoteType, Raw, RawSource, RuleCategory, RuleMetadata,
    ScriptletArgument, SelectorCombinatorValue, SourceSpan, SyntaxFlags, Value, ValueKind,
};
pub use rules::{EmptyRule, FilterList, InvalidRule, RawRule, Rule};
pub use selectors::{
    AttributeSelector, AttributeSelectorCase, AttributeSelectorFlagValue,
    AttributeSelectorOperator, AttributeSelectorOperatorValue, AttributeSelectorValue,
    ComplexSelector, CompoundSelector, PseudoClassArgument, PseudoClassSelector,
    SelectorCombinator, SelectorList, SimpleSelector,
};

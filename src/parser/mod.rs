//! AGTree v5-style parser pipelines plus focused lower-level parsers.
//!
//! [`RuleParserPipeline`] and [`FilterListPipeline`] are the public
//! source-to-AST entry points. [`StructuralRuleParser`] and [`RuleClassifier`]
//! expose the composition/classification tier without leaking tokenizer
//! buffer offsets. Legacy responsibility-specific functions remain available
//! from this module for focused integration work.

mod comment;
mod cosmetic;
mod extended_css;
mod filter_list;
mod network;
mod options;
mod parsing;
mod pipeline;
mod rule;
mod scriptlet;
mod selector;

pub use comment::parse_comment_rule;
pub use cosmetic::{parse_cosmetic_rule, parse_cosmetic_rule_at};
pub use extended_css::{
    ExtendedCssParseOptions, ExtendedCssParser, ExtendedCssParserCapacity,
    MAX_EXTENDED_CSS_BRANCH_CAPACITY, MAX_EXTENDED_CSS_DEPTH_CAPACITY,
    MAX_EXTENDED_CSS_NODE_CAPACITY, MAX_EXTENDED_CSS_SOURCE_CAPACITY,
};
pub use filter_list::{parse_filter_list, parse_filter_list_at};
pub use network::{parse_host_rule, parse_network_rule};
pub use options::ParserOptions as ParseOptions;
pub use options::ParserOptions as RuleParserOptions;
pub use options::{ParseErrorHandler, ParseMode, ParserOptions};
pub use parsing::{
    parse_app_list, parse_app_list_with_options, parse_domain_list,
    parse_domain_list_with_separator, parse_method_list, parse_method_list_with_options,
    parse_modifier, parse_modifier_with_options, parse_stealth_option_list,
    parse_stealth_option_list_with_options,
};
pub use pipeline::{
    FilterListParseOptions, FilterListPipeline, FilterListScanner, MAX_DOMAIN_CAPACITY,
    MAX_ITEM_CAPACITY, MAX_SCRIPTLET_BODY_CAPACITY, MAX_TOKEN_CAPACITY, ParserCapacity,
    RuleClassifier, RuleKind, RuleParserPipeline, ScannedRuleInfo, StructuralRuleParser,
};
pub use rule::{parse_rule, parse_rule_at};
pub use scriptlet::parse_scriptlet_rule;

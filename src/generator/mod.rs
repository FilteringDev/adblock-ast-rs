//! Serialization of AST values into adblock filter text.
//!
//! The generator serializes semantic AST values. Exact raw lexemes are used
//! only for invalid or intentionally unparsed rule nodes. [`RuleGenerator`]
//! and [`FilterListGenerator`] are the v5-style stable entry points.

mod comment;
mod cosmetic;
mod extended_css;
mod filter_list;
mod network;
mod pipeline;
mod rule;
mod scriptlet;
mod selector;

pub(crate) use selector::generate_selector_list;

pub use comment::generate_comment_rule;
pub use cosmetic::generate_cosmetic_rule;
pub use extended_css::{ExtendedCssGenerator, generate_extended_css_rule};
pub use filter_list::generate_filter_list;
pub use network::generate_network_rule;
pub use pipeline::{
    CommentRuleGenerator, CosmeticRuleGenerator, FilterListGenerator, NetworkRuleGenerator,
    RuleGenerator, ScriptletRuleGenerator,
};
pub use rule::generate_rule;
pub use scriptlet::generate_scriptlet_rule;

//! Serialization of AST values into adblock filter text.
//!
//! The generator serializes semantic AST values. Exact raw lexemes are used
//! only when an invalid rule deliberately owns its original source text.

mod comment;
mod cosmetic;
mod filter_list;
mod network;
mod rule;
mod scriptlet;
mod selector;

pub(crate) use selector::generate_selector_list;

pub use comment::generate_comment_rule;
pub use cosmetic::generate_cosmetic_rule;
pub use filter_list::generate_filter_list;
pub use network::generate_network_rule;
pub use rule::generate_rule;
pub use scriptlet::generate_scriptlet_rule;

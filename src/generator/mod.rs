//! Serialization of AST values into adblock filter text.
//!
//! The generator serializes semantic AST values. Exact raw lexemes are used
//! only when an invalid rule deliberately owns its original source text.

mod filter_list;
mod rule;
mod scriptlet;

pub use filter_list::generate_filter_list;
pub use rule::generate_rule;
pub use scriptlet::generate_scriptlet_rule;

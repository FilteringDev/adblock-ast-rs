//! Parser configuration and future parsing entry points.
//!
//! This phase defines and exports only parser options. No placeholder parser
//! API or parsing behavior is exposed yet.

mod options;

pub use options::{ParseErrorHandler, ParseMode, ParserOptions};

//! Parser configuration contracts used by rule and filter-list entry points.

use std::fmt;
use std::sync::Arc;

use crate::errors::ParseError;

/// Selects strict failure or tolerant invalid-rule retention.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ParseMode {
    /// Stop at the first parse error.
    #[default]
    Strict,
    /// Retain invalid input as an AST node and continue when implemented.
    Tolerant,
}

/// A thread-safe callback notified about errors in tolerant parsing.
///
/// The callback is stored behind an [`Arc`] and receives each error when a
/// parser constructs an invalid rule. Options alone do not invoke the callback.
pub type ParseErrorHandler = dyn Fn(&ParseError) + Send + Sync;

/// Configuration for rule and filter-list parsers.
///
/// Tolerant parsing will report each recoverable error to `on_parse_error` when
/// configured and retain the affected input as an [`crate::nodes::InvalidRule`].
/// This callback contract does not itself parse or invoke the callback.
#[derive(Clone)]
pub struct ParserOptions {
    /// Whether parsing stops or recovers from invalid syntax.
    pub mode: ParseMode,
    /// Whether AST nodes should retain source spans.
    pub include_locations: bool,
    /// Whether AST nodes should retain exact raw lexemes and rule text.
    pub include_raw: bool,
    /// Whether Adblock Plus-specific rules should be recognized.
    pub parse_abp_specific_rules: bool,
    /// Whether uBlock Origin-specific rules should be recognized.
    pub parse_ubo_specific_rules: bool,
    /// Whether recognized comments should be omitted from parsed lists.
    pub ignore_comments: bool,
    /// Whether recognized cosmetic rules should be retained without semantic parsing.
    pub ignore_cosmetic: bool,
    /// Whether recognized network and hosts rules should be retained without semantic parsing.
    pub ignore_network: bool,
    /// Whether hosts-style rules should be recognized.
    pub parse_host_rules: bool,
    /// Whether recognized HTML-filtering bodies should also be parsed into a
    /// structured selector AST. Raw recognition is retained when this is false.
    pub parse_html_filtering_bodies: bool,
    /// Optional tolerant-mode parse-error callback.
    pub on_parse_error: Option<Arc<ParseErrorHandler>>,
}

impl ParserOptions {
    /// Adds a thread-safe tolerant-mode parse-error callback.
    ///
    /// A parser using these options will invoke the callback for recoverable
    /// errors. Calling this builder does not itself parse or invoke it.
    #[must_use]
    pub fn with_parse_error_handler(mut self, handler: Arc<ParseErrorHandler>) -> Self {
        self.on_parse_error = Some(handler);
        self
    }
}

impl Default for ParserOptions {
    fn default() -> Self {
        Self {
            mode: ParseMode::Strict,
            include_locations: true,
            include_raw: true,
            parse_abp_specific_rules: true,
            parse_ubo_specific_rules: true,
            ignore_comments: false,
            ignore_cosmetic: false,
            ignore_network: false,
            parse_host_rules: false,
            parse_html_filtering_bodies: false,
            on_parse_error: None,
        }
    }
}

impl fmt::Debug for ParserOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParserOptions")
            .field("mode", &self.mode)
            .field("include_locations", &self.include_locations)
            .field("include_raw", &self.include_raw)
            .field("parse_abp_specific_rules", &self.parse_abp_specific_rules)
            .field("parse_ubo_specific_rules", &self.parse_ubo_specific_rules)
            .field("ignore_comments", &self.ignore_comments)
            .field("ignore_cosmetic", &self.ignore_cosmetic)
            .field("ignore_network", &self.ignore_network)
            .field("parse_host_rules", &self.parse_host_rules)
            .field(
                "parse_html_filtering_bodies",
                &self.parse_html_filtering_bodies,
            )
            .field("on_parse_error", &self.on_parse_error.is_some())
            .finish()
    }
}

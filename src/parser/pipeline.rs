//! Reusable high-level parsing entry points styled after AGTree v5.

use std::ops::ControlFlow;

use crate::errors::{CapacityOverflowError, CapacityRegion, ParseError, ParseErrorKind};
use crate::nodes::{FilterList, NodeType, Rule, RuleCategory};
use crate::tokenizer::tokenize;

use super::filter_list::parse_filter_list_at;
use super::rule::parse_rule_at;
use super::{ParseMode, ParserOptions};

/// Hard limit for tokens in one rule.
pub const MAX_TOKEN_CAPACITY: usize = 262_144;
/// Hard limit for direct children such as modifiers, hints, or agents.
pub const MAX_ITEM_CAPACITY: usize = 65_536;
/// Hard limit for secondary children such as cosmetic domains.
pub const MAX_DOMAIN_CAPACITY: usize = 65_536;
/// Hard limit for scriptlet parameter values across one rule body.
pub const MAX_SCRIPTLET_BODY_CAPACITY: usize = 65_536;

/// Initial capacity and growth policy for high-level parsers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ParserCapacity {
    /// Initial token capacity for each rule.
    pub token_capacity: usize,
    /// Initial modifier/hint/agent/item capacity.
    pub item_capacity: usize,
    /// Initial domain/secondary-item capacity.
    pub secondary_capacity: usize,
    /// Initial scriptlet-body item capacity.
    pub scriptlet_body_capacity: usize,
    /// Whether the parser may grow past the initial values up to hard limits.
    pub grow: bool,
}

impl Default for ParserCapacity {
    fn default() -> Self {
        Self {
            token_capacity: 1_024,
            item_capacity: 64,
            secondary_capacity: 128,
            scriptlet_body_capacity: 1_024,
            grow: true,
        }
    }
}

impl ParserCapacity {
    /// Validates the capacity before any input is parsed.
    ///
    /// # Errors
    ///
    /// Returns a typed parse error when a capacity is zero or exceeds a hard
    /// limit.
    pub fn checked(self) -> Result<Self, ParseError> {
        check_capacity("token_capacity", self.token_capacity, MAX_TOKEN_CAPACITY)?;
        check_capacity("item_capacity", self.item_capacity, MAX_ITEM_CAPACITY)?;
        check_capacity(
            "secondary_capacity",
            self.secondary_capacity,
            MAX_DOMAIN_CAPACITY,
        )?;
        check_capacity(
            "scriptlet_body_capacity",
            self.scriptlet_body_capacity,
            MAX_SCRIPTLET_BODY_CAPACITY,
        )?;
        Ok(self)
    }
}

/// AGTree v5-style high-level rule parser.
///
/// This Rust implementation does not promise zero-allocation parsing, but it
/// provides the same reusable object lifecycle and bounded capacity contract.
#[derive(Clone, Debug, Default)]
pub struct RuleParserPipeline {
    capacity: ParserCapacity,
    grew: bool,
}

/// Zero-copy classification facade for callers that only need rule family.
#[derive(Copy, Clone, Debug, Default)]
pub struct RuleClassifier;

impl RuleClassifier {
    /// Classifies a rule without retaining or generating an AST.
    #[must_use]
    pub fn classify(input: &str) -> RuleKind {
        if input.bytes().all(|byte| matches!(byte, b' ' | b'\t')) {
            RuleKind::Empty
        } else if super::comment::is_comment_rule(input) {
            RuleKind::Comment
        } else if super::scriptlet::is_cosmetic_rule(input) {
            RuleKind::Cosmetic
        } else {
            RuleKind::Network
        }
    }
}

/// Lower-level structural parser composition entry point.
///
/// Rust callers receive the same owned AST contract as the high-level pipeline,
/// but this type deliberately avoids exposing tokenizer buffer offsets.
#[derive(Copy, Clone, Debug, Default)]
pub struct StructuralRuleParser;

impl StructuralRuleParser {
    /// Parses one rule through the owned Rust structural contract.
    ///
    /// # Errors
    ///
    /// Returns the same typed strict/tolerant error as the high-level pipeline.
    pub fn parse(input: &str, options: &ParserOptions) -> Result<Rule, ParseError> {
        parse_rule_at(input, options, 0)
    }
}

impl RuleParserPipeline {
    /// Creates a parser with the requested capacity.
    #[must_use]
    pub const fn with_capacity(capacity: ParserCapacity) -> Self {
        Self {
            capacity,
            grew: false,
        }
    }

    /// Returns the configured capacity.
    #[must_use]
    pub const fn capacity(&self) -> ParserCapacity {
        self.capacity
    }

    /// Releases reusable state acquired by previous parses.
    pub fn reset(&mut self) {
        self.grew = false;
    }

    /// Parses one rule using strict default options.
    ///
    /// # Errors
    ///
    /// Returns a source-aware parse or capacity error.
    pub fn parse(&mut self, input: &str) -> Result<Rule, ParseError> {
        self.parse_with_options(input, &ParserOptions::default())
    }

    /// Parses one rule using explicit options.
    ///
    /// # Errors
    ///
    /// Returns a source-aware parse or capacity error.
    pub fn parse_with_options(
        &mut self,
        input: &str,
        options: &ParserOptions,
    ) -> Result<Rule, ParseError> {
        self.parse_at(input, options, 0)
    }

    /// Parses one rule and applies a global UTF-8 byte offset.
    ///
    /// # Errors
    ///
    /// Returns a source-aware parse or capacity error.
    pub fn parse_at(
        &mut self,
        input: &str,
        options: &ParserOptions,
        base_offset: usize,
    ) -> Result<Rule, ParseError> {
        self.capacity.checked()?;
        preflight_tokens(input, self.capacity)?;
        let rule = parse_rule_at(input, options, base_offset)?;
        self.check_rule_capacity(&rule)?;
        self.grew = true;
        Ok(rule)
    }

    fn check_rule_capacity(&self, rule: &Rule) -> Result<(), ParseError> {
        let counts = rule_counts(rule);
        enforce_count(
            CapacityRegion::Items,
            counts.items,
            self.capacity.item_capacity,
            MAX_ITEM_CAPACITY,
            self.capacity.grow,
        )?;
        enforce_count(
            CapacityRegion::Domains,
            counts.domains,
            self.capacity.secondary_capacity,
            MAX_DOMAIN_CAPACITY,
            self.capacity.grow,
        )?;
        enforce_count(
            CapacityRegion::ScriptletBody,
            counts.scriptlet_values,
            self.capacity.scriptlet_body_capacity,
            MAX_SCRIPTLET_BODY_CAPACITY,
            self.capacity.grow,
        )
    }
}

/// Filter-list parser options with the v5 tolerant default.
#[derive(Clone, Debug)]
pub struct FilterListParseOptions {
    /// Rule-level parser behavior.
    pub parser: ParserOptions,
    /// Recover invalid rules as `Rule::Invalid`.
    pub tolerant: bool,
}

impl Default for FilterListParseOptions {
    fn default() -> Self {
        Self {
            parser: ParserOptions {
                mode: ParseMode::Tolerant,
                ..ParserOptions::default()
            },
            tolerant: true,
        }
    }
}

/// Information passed to a filter-list scanner callback.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScannedRuleInfo<'a> {
    /// The parsed rule borrowed for this callback.
    pub rule: &'a Rule,
    /// Stable node discriminator.
    pub node_type: NodeType,
    /// Classified semantic category.
    pub category: RuleCategory,
}

/// AGTree v5-style callback scanner over a complete filter-list AST.
#[derive(Clone, Debug, Default)]
pub struct FilterListScanner {
    capacity: ParserCapacity,
}

impl FilterListScanner {
    /// Creates a scanner with the requested capacity.
    #[must_use]
    pub const fn with_capacity(capacity: ParserCapacity) -> Self {
        Self { capacity }
    }

    /// Scans a filter list and calls `callback` in source order.
    ///
    /// Returning `ControlFlow::Break(())` stops after the current callback.
    ///
    /// # Errors
    ///
    /// Returns the first strict parse or capacity error.
    pub fn scan<F>(
        &self,
        input: &str,
        options: &FilterListParseOptions,
        mut callback: F,
    ) -> Result<(), ParseError>
    where
        F: for<'a> FnMut(ScannedRuleInfo<'a>) -> ControlFlow<()>,
    {
        let list = self.parse(input, options)?;
        for rule in &list.children {
            if callback(ScannedRuleInfo {
                rule,
                node_type: rule.node_type(),
                category: rule.category(),
            })
            .is_break()
            {
                break;
            }
        }
        Ok(())
    }

    /// Parses a filter list into an owned AST.
    ///
    /// # Errors
    ///
    /// Returns the first strict parse or capacity error.
    pub fn parse(
        &self,
        input: &str,
        options: &FilterListParseOptions,
    ) -> Result<FilterList, ParseError> {
        let mut parser_options = options.parser.clone();
        parser_options.mode = if options.tolerant {
            ParseMode::Tolerant
        } else {
            ParseMode::Strict
        };
        self.capacity.checked()?;
        for line in crate::tokenizer::lines(input) {
            preflight_tokens(line.text, self.capacity)?;
        }
        let parsed = parse_filter_list_at(input, &parser_options, 0)?;
        validate_filter_list_capacity(&parsed, self.capacity)?;
        Ok(parsed)
    }
}

/// AGTree v5-style high-level filter-list parser.
#[derive(Clone, Debug, Default)]
pub struct FilterListPipeline {
    scanner: FilterListScanner,
}

impl FilterListPipeline {
    /// Creates a pipeline with the requested capacity.
    #[must_use]
    pub const fn with_capacity(capacity: ParserCapacity) -> Self {
        Self {
            scanner: FilterListScanner::with_capacity(capacity),
        }
    }

    /// Parses a filter list with tolerant v5 defaults.
    ///
    /// # Errors
    ///
    /// Returns a parser configuration or capacity error. Rule syntax errors
    /// are retained as invalid rules in the default mode.
    pub fn parse(&self, input: &str) -> Result<FilterList, ParseError> {
        self.parse_with_options(input, &FilterListParseOptions::default())
    }

    /// Parses a filter list with explicit tolerant and rule options.
    ///
    /// # Errors
    ///
    /// Returns the first strict parse or capacity error.
    pub fn parse_with_options(
        &self,
        input: &str,
        options: &FilterListParseOptions,
    ) -> Result<FilterList, ParseError> {
        self.scanner.parse(input, options)
    }

    /// Resets reusable parser state.
    pub const fn reset(&mut self) {}
}

/// AGTree-style rule classification vocabulary.
pub type RuleKind = RuleCategory;

fn check_capacity(name: &str, value: usize, hard_limit: usize) -> Result<(), ParseError> {
    if value == 0 || value > hard_limit {
        return Err(ParseError::new(
            ParseErrorKind::InvalidConfiguration,
            format!("{name} must be between 1 and {hard_limit}"),
        ));
    }
    Ok(())
}

fn preflight_tokens(input: &str, capacity: ParserCapacity) -> Result<(), ParseError> {
    let count = tokenize(input).count();
    enforce_count(
        CapacityRegion::Tokens,
        count,
        capacity.token_capacity,
        MAX_TOKEN_CAPACITY,
        capacity.grow,
    )
}

fn validate_filter_list_capacity(
    list: &FilterList,
    capacity: ParserCapacity,
) -> Result<(), ParseError> {
    capacity.checked()?;
    for rule in &list.children {
        if rule.as_raw().is_some() {
            let token_count = tokenize(&rule.as_raw().expect("raw rule").raw).count();
            preflight_tokens(&rule.as_raw().expect("raw rule").raw, capacity)?;
            debug_assert!(token_count > 0 || rule.raw_source().is_some());
        }
        let counts = rule_counts(rule);
        enforce_count(
            CapacityRegion::Items,
            counts.items,
            capacity.item_capacity,
            MAX_ITEM_CAPACITY,
            capacity.grow,
        )?;
        enforce_count(
            CapacityRegion::Domains,
            counts.domains,
            capacity.secondary_capacity,
            MAX_DOMAIN_CAPACITY,
            capacity.grow,
        )?;
        enforce_count(
            CapacityRegion::ScriptletBody,
            counts.scriptlet_values,
            capacity.scriptlet_body_capacity,
            MAX_SCRIPTLET_BODY_CAPACITY,
            capacity.grow,
        )?;
    }
    Ok(())
}

fn enforce_count(
    region: CapacityRegion,
    count: usize,
    initial: usize,
    hard_limit: usize,
    grow: bool,
) -> Result<(), ParseError> {
    if count > hard_limit || (!grow && count > initial) {
        let limit = if count > hard_limit {
            hard_limit
        } else {
            initial
        };
        return Err(ParseError::capacity(CapacityOverflowError::new(
            region, count, limit,
        )));
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, Default)]
struct RuleCounts {
    items: usize,
    domains: usize,
    scriptlet_values: usize,
}

fn rule_counts(rule: &Rule) -> RuleCounts {
    use crate::nodes::{CommentRule, CosmeticRule, NetworkRule};

    let mut counts = RuleCounts::default();
    match rule {
        Rule::Network(NetworkRule::Basic(network)) => {
            counts.items = network
                .modifiers
                .as_ref()
                .map_or(0, |list| list.children.len());
        }
        Rule::Cosmetic(CosmeticRule::ElementHiding(cosmetic)) => {
            counts.items = cosmetic
                .modifiers
                .as_ref()
                .map_or(0, |list| list.children.len());
            counts.domains = cosmetic.domains.children.len();
        }
        Rule::Cosmetic(CosmeticRule::CssInjection(cosmetic)) => {
            counts.items = cosmetic
                .modifiers
                .as_ref()
                .map_or(0, |list| list.children.len());
            counts.domains = cosmetic.domains.children.len();
        }
        Rule::Cosmetic(CosmeticRule::HtmlFiltering(cosmetic)) => {
            counts.items = cosmetic
                .modifiers
                .as_ref()
                .map_or(0, |list| list.children.len());
            counts.domains = cosmetic.domains.children.len();
        }
        Rule::Cosmetic(CosmeticRule::JsInjection(cosmetic)) => {
            counts.items = cosmetic
                .modifiers
                .as_ref()
                .map_or(0, |list| list.children.len());
            counts.domains = cosmetic.domains.children.len();
        }
        Rule::Cosmetic(CosmeticRule::Scriptlet(cosmetic)) => {
            counts.items = cosmetic
                .modifiers
                .as_ref()
                .map_or(0, |list| list.children.len());
            counts.domains = cosmetic.domains.children.len();
            counts.scriptlet_values = cosmetic
                .body
                .children
                .iter()
                .flat_map(|call| &call.children)
                .count();
        }
        Rule::Comment(CommentRule::Agent(comment)) => counts.items = comment.agents.len(),
        Rule::Comment(CommentRule::Hint(comment)) => counts.items = comment.hints.len(),
        Rule::Empty(_)
        | Rule::Invalid(_)
        | Rule::Raw(_)
        | Rule::Comment(_)
        | Rule::Network(NetworkRule::Host(_)) => {}
    }
    counts
}

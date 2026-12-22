mod arguments;
mod scanner;

use crate::errors::{CapacityOverflowError, CapacityRegion, ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRule, ExtendedCssAction, ExtendedCssActionKind, ExtendedCssArgument,
    ExtendedCssArgumentValue, ExtendedCssDialect, ExtendedCssRule, ExtendedCssRuleBody,
    ExtendedCssSelectorComponent,
};

use super::ParserOptions;
use super::cosmetic::parse_cosmetic_rule_at;

/// Hard limit for one extended-CSS source value in UTF-8 bytes.
pub const MAX_EXTENDED_CSS_SOURCE_CAPACITY: usize = 262_144;
/// Hard limit for semantic selector, operator, action, and argument nodes.
pub const MAX_EXTENDED_CSS_NODE_CAPACITY: usize = 65_536;
/// Hard limit for selector-list branches.
pub const MAX_EXTENDED_CSS_BRANCH_CAPACITY: usize = 4_096;
/// Hard limit for recursively nested selector arguments.
pub const MAX_EXTENDED_CSS_DEPTH_CAPACITY: usize = 128;

/// Initial and maximum-capacity controls for extended-CSS parsing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssParserCapacity {
    /// Maximum UTF-8 source bytes accepted by one rule.
    pub source_bytes: usize,
    /// Maximum semantic node count across selector lists and arguments.
    pub nodes: usize,
    /// Maximum number of branches across all selector lists.
    pub branches: usize,
    /// Maximum selector-argument nesting depth.
    pub depth: usize,
}

impl Default for ExtendedCssParserCapacity {
    fn default() -> Self {
        Self {
            source_bytes: MAX_EXTENDED_CSS_SOURCE_CAPACITY,
            nodes: MAX_EXTENDED_CSS_NODE_CAPACITY,
            branches: MAX_EXTENDED_CSS_BRANCH_CAPACITY,
            depth: 32,
        }
    }
}

impl ExtendedCssParserCapacity {
    /// Validates this capacity against crate hard limits.
    ///
    /// # Errors
    ///
    /// Returns a typed overflow when a configured limit is zero or exceeds the
    /// corresponding hard limit.
    pub fn checked(self) -> Result<Self, ParseError> {
        check_capacity(
            CapacityRegion::ExtendedCssSource,
            self.source_bytes,
            MAX_EXTENDED_CSS_SOURCE_CAPACITY,
        )?;
        check_capacity(
            CapacityRegion::ExtendedCssNodes,
            self.nodes,
            MAX_EXTENDED_CSS_NODE_CAPACITY,
        )?;
        check_capacity(
            CapacityRegion::ExtendedCssBranches,
            self.branches,
            MAX_EXTENDED_CSS_BRANCH_CAPACITY,
        )?;
        check_capacity(
            CapacityRegion::ExtendedCssDepth,
            self.depth,
            MAX_EXTENDED_CSS_DEPTH_CAPACITY,
        )?;
        Ok(self)
    }
}

fn check_capacity(
    region: CapacityRegion,
    requested: usize,
    maximum: usize,
) -> Result<(), ParseError> {
    if requested == 0 || requested > maximum {
        return Err(ParseError::capacity(CapacityOverflowError::new(
            region, requested, maximum,
        )));
    }
    Ok(())
}

/// Options for the additive extended-CSS parser.
#[derive(Clone, Debug, Default)]
pub struct ExtendedCssParseOptions {
    /// Existing cosmetic-envelope parser policy.
    pub parser: ParserOptions,
    /// Capacity controls specific to structured selector expansion.
    pub capacity: ExtendedCssParserCapacity,
}

/// Source-aware additive parser for extended cosmetic selectors.
///
/// The existing [`crate::parser::StructuralRuleParser`] remains unchanged.
/// This entry point reparses only the selector portion of an already recognized
/// element-hiding or CSS-injection rule into the extended-CSS model. Direct
/// calls report syntax failures as [`ParseError`], including when the enclosed
/// parser options request tolerant filter-list behavior.
#[derive(Copy, Clone, Debug, Default)]
pub struct ExtendedCssParser;

impl ExtendedCssParser {
    /// Parses one extended cosmetic rule with strict default behavior.
    ///
    /// # Errors
    ///
    /// Returns a typed error for an unsupported cosmetic category, malformed
    /// selector syntax, invalid source range, or parser-capacity overflow.
    pub fn parse(&self, input: &str) -> Result<ExtendedCssRule, ParseError> {
        self.parse_with_options(input, &ExtendedCssParseOptions::default())
    }

    /// Parses one extended cosmetic rule with explicit source/capacity options.
    ///
    /// # Errors
    ///
    /// Returns the same typed errors as [`Self::parse`].
    pub fn parse_with_options(
        &self,
        input: &str,
        options: &ExtendedCssParseOptions,
    ) -> Result<ExtendedCssRule, ParseError> {
        self.parse_at(input, options, 0)
    }

    /// Parses one extended cosmetic rule using a global UTF-8 byte offset.
    ///
    /// # Errors
    ///
    /// Returns the same typed errors as [`Self::parse`] and rejects source
    /// offset overflow.
    pub fn parse_at(
        &self,
        input: &str,
        options: &ExtendedCssParseOptions,
        base_offset: usize,
    ) -> Result<ExtendedCssRule, ParseError> {
        let capacity = options.capacity.checked()?;
        enforce_capacity(
            CapacityRegion::ExtendedCssSource,
            input.len(),
            capacity.source_bytes,
        )?;
        base_offset.checked_add(input.len()).ok_or_else(|| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "source offset overflow",
            )
        })?;

        let cosmetic = parse_cosmetic_rule_at(input, &options.parser, base_offset)?;
        match cosmetic {
            CosmeticRule::ElementHiding(rule) => {
                let dialect = dialect_from_syntax(rule.metadata.syntax);
                let selector_offset = retained_value_offset(
                    input,
                    &rule.body.selector.value,
                    rule.body.selector.span,
                    base_offset,
                )?;
                let mut context =
                    ParseContext::new(options, capacity, allows_native_has(rule.separator.value));
                let selector = scanner::parse_selector_list(
                    &rule.body.selector.value,
                    base_offset + selector_offset,
                    &mut context,
                )?;
                let parsed = ExtendedCssRule::new(
                    rule.metadata,
                    rule.domains,
                    rule.separator,
                    rule.exception,
                    dialect,
                    ExtendedCssRuleBody::new(selector)
                        .with_optional_span(rule.body.span)
                        .with_optional_raw(rule.body.raw),
                );
                Ok(match rule.modifiers {
                    Some(modifiers) => parsed.with_modifiers(modifiers),
                    None => parsed,
                })
            }
            CosmeticRule::CssInjection(rule) => parse_css_rule(input, rule, options, base_offset),
            _ => Err(ParseError::new(
                ParseErrorKind::UnsupportedSyntax,
                "extended CSS parser accepts only element-hiding or CSS-injection cosmetics",
            )),
        }
    }
}

fn parse_css_rule(
    input: &str,
    rule: crate::nodes::CssInjectionRule,
    options: &ExtendedCssParseOptions,
    base_offset: usize,
) -> Result<ExtendedCssRule, ParseError> {
    let dialect = dialect_from_syntax(rule.metadata.syntax);
    let selector_offset = retained_value_offset(
        input,
        &rule.body.selector.value,
        rule.body.selector.span,
        base_offset,
    )?;
    let mut context = ParseContext::new(
        options,
        options.capacity.checked()?,
        allows_native_has(rule.separator.value),
    );
    let mut selector = scanner::parse_selector_list(
        &rule.body.selector.value,
        base_offset + selector_offset,
        &mut context,
    )?;

    if rule.body.remove {
        append_action_to_every_branch(
            &mut selector,
            ExtendedCssAction::new("remove")
                .with_kind(ExtendedCssActionKind::Remove)
                .with_optional_span(rule.body.declarations.span),
        );
    } else if matches!(rule.metadata.syntax, AdblockSyntax::UBlockOrigin)
        && !rule.body.declarations.value.is_empty()
    {
        let argument = ExtendedCssArgument::new(ExtendedCssArgumentValue::Raw(
            rule.body.declarations.clone(),
        ))
        .with_optional_span(rule.body.declarations.span)
        .with_optional_raw(rule.body.declarations.raw.clone());
        append_action_to_every_branch(
            &mut selector,
            ExtendedCssAction::new("style")
                .with_kind(ExtendedCssActionKind::Style)
                .with_argument(argument)
                .with_optional_span(rule.body.declarations.span),
        );
    }

    let mut body = ExtendedCssRuleBody::new(selector)
        .with_optional_span(rule.body.span)
        .with_optional_raw(rule.body.raw);
    if let Some(media_query) = rule.body.media_query {
        body = body.with_media_query(media_query);
    }
    if !matches!(rule.metadata.syntax, AdblockSyntax::UBlockOrigin) {
        body = body.with_declarations(rule.body.declarations);
    }
    let parsed = ExtendedCssRule::new(
        rule.metadata,
        rule.domains,
        rule.separator,
        rule.exception,
        dialect,
        body,
    );
    Ok(match rule.modifiers {
        Some(modifiers) => parsed.with_modifiers(modifiers),
        None => parsed,
    })
}

fn retained_value_offset(
    input: &str,
    value: &str,
    absolute_span: Option<crate::nodes::SourceSpan>,
    base_offset: usize,
) -> Result<usize, ParseError> {
    if let Some(span) = absolute_span {
        let start = span.start().checked_sub(base_offset).ok_or_else(|| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "source span before rule offset",
            )
        })?;
        if input.get(start..start.saturating_add(value.len())) == Some(value) {
            return Ok(start);
        }
    }
    input.find(value).ok_or_else(|| {
        ParseError::new(
            ParseErrorKind::InvalidConfiguration,
            "selector value is absent from retained cosmetic source",
        )
    })
}

fn append_action_to_every_branch(
    selector: &mut crate::nodes::ExtendedCssSelectorList,
    action: ExtendedCssAction,
) {
    for branch in &mut selector.children {
        branch
            .components
            .push(ExtendedCssSelectorComponent::Action(action.clone()));
    }
}

const fn allows_native_has(separator: crate::nodes::CosmeticRuleSeparator) -> bool {
    matches!(
        separator,
        crate::nodes::CosmeticRuleSeparator::ElementHiding
            | crate::nodes::CosmeticRuleSeparator::ElementHidingException
    )
}

const fn dialect_from_syntax(syntax: AdblockSyntax) -> ExtendedCssDialect {
    match syntax {
        AdblockSyntax::Common => ExtendedCssDialect::Common,
        AdblockSyntax::AdGuard => ExtendedCssDialect::AdGuard,
        AdblockSyntax::UBlockOrigin => ExtendedCssDialect::UBlockOrigin,
        AdblockSyntax::AdblockPlus => ExtendedCssDialect::AdblockPlus,
    }
}

fn enforce_capacity(
    region: CapacityRegion,
    requested: usize,
    limit: usize,
) -> Result<(), ParseError> {
    if requested > limit {
        return Err(ParseError::capacity(CapacityOverflowError::new(
            region, requested, limit,
        )));
    }
    Ok(())
}

pub(super) struct ParseContext<'a> {
    options: &'a ExtendedCssParseOptions,
    capacity: ExtendedCssParserCapacity,
    nodes: usize,
    branches: usize,
    depth: usize,
    structural_depth: usize,
    allow_native_has: bool,
}

impl<'a> ParseContext<'a> {
    fn new(
        options: &'a ExtendedCssParseOptions,
        capacity: ExtendedCssParserCapacity,
        allow_native_has: bool,
    ) -> Self {
        Self {
            options,
            capacity,
            nodes: 0,
            branches: 0,
            depth: 0,
            structural_depth: 0,
            allow_native_has,
        }
    }

    pub(super) const fn options(&self) -> &ExtendedCssParseOptions {
        self.options
    }

    pub(super) fn count_nodes(&mut self, count: usize) -> Result<(), ParseError> {
        self.nodes = self
            .nodes
            .checked_add(count)
            .ok_or_else(|| overflow_error(CapacityRegion::ExtendedCssNodes, self.capacity.nodes))?;
        enforce_capacity(
            CapacityRegion::ExtendedCssNodes,
            self.nodes,
            self.capacity.nodes,
        )
    }

    pub(super) fn count_branch(&mut self) -> Result<(), ParseError> {
        self.branches = self.branches.checked_add(1).ok_or_else(|| {
            overflow_error(CapacityRegion::ExtendedCssBranches, self.capacity.branches)
        })?;
        enforce_capacity(
            CapacityRegion::ExtendedCssBranches,
            self.branches,
            self.capacity.branches,
        )
    }

    pub(super) fn enter_depth(&mut self) -> Result<(), ParseError> {
        self.depth = self
            .depth
            .checked_add(1)
            .ok_or_else(|| overflow_error(CapacityRegion::ExtendedCssDepth, self.capacity.depth))?;
        enforce_capacity(
            CapacityRegion::ExtendedCssDepth,
            self.depth,
            self.capacity.depth,
        )
    }

    pub(super) fn leave_depth(&mut self) {
        self.depth -= 1;
    }

    pub(super) const fn allows_native_has(&self) -> bool {
        self.allow_native_has
    }

    pub(super) const fn is_below_structural_operator(&self) -> bool {
        self.structural_depth > 0
    }

    pub(super) fn enter_structural_operator(&mut self) {
        self.structural_depth += 1;
    }

    pub(super) fn leave_structural_operator(&mut self) {
        self.structural_depth -= 1;
    }
}

fn overflow_error(region: CapacityRegion, limit: usize) -> ParseError {
    ParseError::capacity(CapacityOverflowError::new(region, usize::MAX, limit))
}

trait OptionalSource {
    fn with_optional_span(self, span: Option<crate::nodes::SourceSpan>) -> Self;
    fn with_optional_raw(self, raw: Option<String>) -> Self;
}

impl OptionalSource for ExtendedCssRuleBody {
    fn with_optional_span(mut self, span: Option<crate::nodes::SourceSpan>) -> Self {
        self.span = span;
        self
    }

    fn with_optional_raw(mut self, raw: Option<String>) -> Self {
        self.raw = raw;
        self
    }
}

impl OptionalSource for ExtendedCssAction {
    fn with_optional_span(mut self, span: Option<crate::nodes::SourceSpan>) -> Self {
        self.span = span;
        self
    }

    fn with_optional_raw(mut self, raw: Option<String>) -> Self {
        self.raw = raw;
        self
    }
}

impl OptionalSource for ExtendedCssArgument {
    fn with_optional_span(mut self, span: Option<crate::nodes::SourceSpan>) -> Self {
        self.span = span;
        self
    }

    fn with_optional_raw(mut self, raw: Option<String>) -> Self {
        self.raw = raw;
        self
    }
}

use std::any::Any;

use super::{
    AstNode, CosmeticRuleSeparator, DomainList, ModifierList, NodeType, QuoteKind, RuleMetadata,
    SelectorList, SourceSpan, Value,
};

/// The product grammar used for an extended-CSS value.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtendedCssDialect {
    /// Syntax shared by multiple admitted products.
    Common,
    /// AdGuard ExtendedCss syntax.
    AdGuard,
    /// uBlock Origin or uBOL procedural CSS syntax.
    UBlockOrigin,
    /// Adblock Plus extended element-hiding syntax.
    AdblockPlus,
    /// Brave's admitted Adblock Plus/uBlock procedural subset.
    Brave,
    /// wBlock's admitted cosmetic syntax.
    WBlock,
    /// Safari content-blocker-compatible syntax or limitations.
    Safari,
}

impl ExtendedCssDialect {
    /// Returns the stable dialect name used in diagnostics and external models.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Common => "Common",
            Self::AdGuard => "AdGuard",
            Self::UBlockOrigin => "UBlockOrigin",
            Self::AdblockPlus => "AdblockPlus",
            Self::Brave => "Brave",
            Self::WBlock => "WBlock",
            Self::Safari => "Safari",
        }
    }
}

/// Canonical semantic meaning of a recognized procedural operator.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtendedCssOperatorKind {
    /// Select descendants matching a nested selector or operator chain.
    Has,
    /// Legacy explicit form for a selector-list union.
    ///
    /// Extended-CSS parsers retain `:is(...)` as native CSS instead of
    /// producing this procedural kind.
    Is,
    /// Exclude candidates matching nested branches.
    Not,
    /// Match text content with a literal or regular expression.
    Contains,
    /// Match a candidate through a conditional nested selector.
    If,
    /// Reject a candidate through a conditional nested selector.
    IfNot,
    /// Match an attribute name or value.
    MatchesAttribute,
    /// Match a property path or value.
    MatchesProperty,
    /// Match computed CSS on a candidate.
    MatchesCss,
    /// Match computed CSS on a candidate's `::before` pseudo-element.
    MatchesCssBefore,
    /// Match computed CSS on a candidate's `::after` pseudo-element.
    MatchesCssAfter,
    /// Select under a matching media query.
    MatchesMedia,
    /// Match the document path.
    MatchesPath,
    /// Require a minimum text length.
    MinTextLength,
    /// Select sibling candidates relative to the current match set.
    Others,
    /// Select content roots, such as template contents.
    Content,
    /// Select within a shadow root.
    Shadow,
    /// Select a parent by distance or selector.
    Upward,
    /// Select based on an attribute observation declaration.
    WatchAttribute,
    /// Evaluate an XPath relative to each candidate.
    XPath,
    /// Adblock Plus property-oriented matching.
    Properties,
    /// Match elements whose normalized text content is empty.
    EmptyTrimmed,
}

impl ExtendedCssOperatorKind {
    /// Returns the canonical, product-neutral operator spelling.
    #[must_use]
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Has => "has",
            Self::Is => "is",
            Self::Not => "not",
            Self::Contains => "has-text",
            Self::If => "if",
            Self::IfNot => "if-not",
            Self::MatchesAttribute => "matches-attr",
            Self::MatchesProperty => "matches-property",
            Self::MatchesCss => "matches-css",
            Self::MatchesCssBefore => "matches-css-before",
            Self::MatchesCssAfter => "matches-css-after",
            Self::MatchesMedia => "matches-media",
            Self::MatchesPath => "matches-path",
            Self::MinTextLength => "min-text-length",
            Self::Others => "others",
            Self::Content => "content",
            Self::Shadow => "shadow",
            Self::Upward => "upward",
            Self::WatchAttribute => "watch-attr",
            Self::XPath => "xpath",
            Self::Properties => "-abp-properties",
            Self::EmptyTrimmed => "empty-trimmed",
        }
    }
}

/// Canonical semantic meaning of an action attached to a selector.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtendedCssActionKind {
    /// Remove each matched node.
    Remove,
    /// Remove one or more attributes from each matched node.
    RemoveAttribute,
    /// Remove one or more classes from each matched node.
    RemoveClass,
    /// Apply a declaration block to each matched node.
    Style,
}

impl ExtendedCssActionKind {
    /// Returns the canonical action spelling.
    #[must_use]
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Remove => "remove",
            Self::RemoveAttribute => "remove-attr",
            Self::RemoveClass => "remove-class",
            Self::Style => "style",
        }
    }
}

/// The semantic form of a literal or regular-expression pattern.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtendedCssPatternKind {
    /// Literal value compared using the operator's documented rules.
    Literal,
    /// Slash-delimited regular expression.
    Regex,
    /// Explicit wildcard or glob value whose semantics are supplied by the model.
    ///
    /// Parsers do not infer this kind from `*` in procedural text: a text star
    /// remains [`Self::Literal`] unless a separate dialect rule commits glob
    /// syntax.
    Wildcard,
}

/// A literal, wildcard, or regular-expression procedural argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssPattern {
    /// The decoded pattern text, excluding regex delimiters and flags.
    pub value: Value<String>,
    /// The semantic pattern form.
    pub kind: ExtendedCssPatternKind,
    /// The quote form surrounding a literal pattern, when present.
    pub quote: QuoteKind,
    /// Optional regular-expression flags, excluding surrounding delimiters.
    pub flags: Option<Value<String>>,
}

impl ExtendedCssPattern {
    /// Creates a pattern without flags.
    #[must_use]
    pub fn new(value: impl Into<String>, kind: ExtendedCssPatternKind, quote: QuoteKind) -> Self {
        Self {
            value: Value::new(value),
            kind,
            quote,
            flags: None,
        }
    }

    /// Adds regular-expression flags.
    #[must_use]
    pub fn with_flags(mut self, flags: Value<String>) -> Self {
        self.flags = Some(flags);
        self
    }
}

/// Typed semantic payload of an extended-CSS argument.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtendedCssArgumentValue {
    /// A recursively structured nested selector list.
    Selector(Box<ExtendedCssSelectorList>),
    /// A literal, wildcard, or regular-expression pattern.
    Pattern(ExtendedCssPattern),
    /// A bounded non-negative integer argument.
    Integer(Value<u32>),
    /// A named argument followed by an optional nested semantic value.
    NameValue {
        /// Name, attribute, or path component.
        name: Value<String>,
        /// Optional value component.
        value: Option<Box<ExtendedCssArgument>>,
    },
    /// A CSS property compared against a pattern.
    CssProperty {
        /// CSS property name.
        property: Value<String>,
        /// Expected literal or regular-expression pattern.
        pattern: ExtendedCssPattern,
    },
    /// Balanced opaque argument retained for later dialect-specific analysis.
    Raw(Value<String>),
}

/// A source-aware argument to an operator or action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssArgument {
    /// The semantic argument payload.
    pub value: ExtendedCssArgumentValue,
    /// The complete argument source range, excluding surrounding parentheses.
    pub span: Option<SourceSpan>,
    /// The exact argument lexeme.
    pub raw: Option<String>,
}

impl ExtendedCssArgument {
    /// Creates an argument from a typed payload.
    #[must_use]
    pub const fn new(value: ExtendedCssArgumentValue) -> Self {
        Self {
            value,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete argument source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact argument lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// One source-aware procedural operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssOperator {
    /// The semantic operator spelling, excluding the leading colon.
    pub name: Value<String>,
    /// Canonical known meaning, or `None` for an opaque unknown operator.
    pub kind: Option<ExtendedCssOperatorKind>,
    /// Optional balanced argument.
    pub argument: Option<ExtendedCssArgument>,
    /// The complete pseudo-class source range.
    pub span: Option<SourceSpan>,
    /// The exact pseudo-class lexeme.
    pub raw: Option<String>,
}

impl ExtendedCssOperator {
    /// Creates an opaque operator with an unknown canonical meaning.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: Value::new(name),
            kind: None,
            argument: None,
            span: None,
            raw: None,
        }
    }

    /// Associates a canonical known meaning.
    #[must_use]
    pub const fn with_kind(mut self, kind: ExtendedCssOperatorKind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// Adds a balanced argument.
    #[must_use]
    pub fn with_argument(mut self, argument: ExtendedCssArgument) -> Self {
        self.argument = Some(argument);
        self
    }

    /// Adds the complete pseudo-class source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact pseudo-class lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// One source-aware procedural action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssAction {
    /// The semantic action spelling, excluding the leading colon.
    pub name: Value<String>,
    /// Canonical known meaning, or `None` for an opaque unknown action.
    pub kind: Option<ExtendedCssActionKind>,
    /// Optional balanced action argument.
    pub argument: Option<ExtendedCssArgument>,
    /// The complete pseudo-class source range.
    pub span: Option<SourceSpan>,
    /// The exact pseudo-class lexeme.
    pub raw: Option<String>,
}

impl ExtendedCssAction {
    /// Creates an opaque action with an unknown canonical meaning.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: Value::new(name),
            kind: None,
            argument: None,
            span: None,
            raw: None,
        }
    }

    /// Associates a canonical known meaning.
    #[must_use]
    pub const fn with_kind(mut self, kind: ExtendedCssActionKind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// Adds a balanced action argument.
    #[must_use]
    pub fn with_argument(mut self, argument: ExtendedCssArgument) -> Self {
        self.argument = Some(argument);
        self
    }

    /// Adds the complete pseudo-class source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact pseudo-class lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// An ordered native-selector or procedural component in one selector branch.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtendedCssSelectorComponent {
    /// A native or previously admitted selector segment.
    Css(SelectorList),
    /// A procedural filtering/navigation operator.
    Operator(ExtendedCssOperator),
    /// A final mutation or style action.
    Action(ExtendedCssAction),
}

/// One ordered chain of native selector segments, operators, and optional action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssSelector {
    /// Components in lexical/evaluation order.
    pub components: Vec<ExtendedCssSelectorComponent>,
    /// The complete selector-branch source range.
    pub span: Option<SourceSpan>,
    /// The exact selector-branch lexeme.
    pub raw: Option<String>,
}

impl ExtendedCssSelector {
    /// Creates an ordered selector branch.
    #[must_use]
    pub const fn new(components: Vec<ExtendedCssSelectorComponent>) -> Self {
        Self {
            components,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete selector-branch source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact selector-branch lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// A comma-separated list of extended-CSS selector branches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssSelectorList {
    /// Selector branches in lexical order.
    pub children: Vec<ExtendedCssSelector>,
    /// The complete selector-list source range.
    pub span: Option<SourceSpan>,
    /// The exact selector-list lexeme.
    pub raw: Option<String>,
}

impl ExtendedCssSelectorList {
    /// Creates an extended-CSS selector list.
    #[must_use]
    pub const fn new(children: Vec<ExtendedCssSelector>) -> Self {
        Self {
            children,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete selector-list source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact selector-list lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }

    pub(crate) fn first_nested_action(&self) -> Option<&ExtendedCssAction> {
        for branch in &self.children {
            if let Some(action) = first_action_below_operator(branch, false) {
                return Some(action);
            }
        }
        None
    }
}

fn first_action_below_operator(
    selector: &ExtendedCssSelector,
    below_operator: bool,
) -> Option<&ExtendedCssAction> {
    for component in &selector.components {
        match component {
            ExtendedCssSelectorComponent::Action(action) if below_operator => return Some(action),
            ExtendedCssSelectorComponent::Operator(operator) => {
                if let Some(ExtendedCssArgument {
                    value: ExtendedCssArgumentValue::Selector(nested),
                    ..
                }) = &operator.argument
                {
                    for branch in &nested.children {
                        if let Some(action) = first_action_below_operator(branch, true) {
                            return Some(action);
                        }
                    }
                }
            }
            ExtendedCssSelectorComponent::Css(_) | ExtendedCssSelectorComponent::Action(_) => {}
        }
    }
    None
}

/// Structured semantic body of an extended-CSS cosmetic rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssRuleBody {
    /// Structured selector list.
    pub selector: ExtendedCssSelectorList,
    /// Optional `@media` query for injected declarations.
    pub media_query: Option<Value<String>>,
    /// Optional declaration block for style injection.
    pub declarations: Option<Value<String>>,
    /// The complete rule-body source range.
    pub span: Option<SourceSpan>,
    /// The exact rule-body lexeme.
    pub raw: Option<String>,
}

impl ExtendedCssRuleBody {
    /// Creates an extended-CSS body from a structured selector list.
    #[must_use]
    pub const fn new(selector: ExtendedCssSelectorList) -> Self {
        Self {
            selector,
            media_query: None,
            declarations: None,
            span: None,
            raw: None,
        }
    }

    /// Adds an optional media query.
    #[must_use]
    pub fn with_media_query(mut self, media_query: Value<String>) -> Self {
        self.media_query = Some(media_query);
        self
    }

    /// Adds a declaration block.
    #[must_use]
    pub fn with_declarations(mut self, declarations: Value<String>) -> Self {
        self.declarations = Some(declarations);
        self
    }

    /// Adds the complete rule-body source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact rule-body lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// An owned extended-CSS cosmetic rule independent from existing raw wrappers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssRule {
    /// Shared syntax, location, and retained-source metadata.
    pub metadata: RuleMetadata,
    /// Optional cosmetic rule modifiers.
    pub modifiers: Option<ModifierList>,
    /// Cosmetic domains; an empty list means no domain restriction.
    pub domains: DomainList,
    /// The exact cosmetic separator.
    pub separator: Value<CosmeticRuleSeparator>,
    /// Whether this is an exception rule.
    pub exception: bool,
    /// The product grammar used to parse or analyze the rule.
    pub dialect: ExtendedCssDialect,
    /// Structured rule body.
    pub body: ExtendedCssRuleBody,
}

impl ExtendedCssRule {
    /// Creates an extended-CSS rule around already-owned semantic values.
    #[must_use]
    pub const fn new(
        metadata: RuleMetadata,
        domains: DomainList,
        separator: Value<CosmeticRuleSeparator>,
        exception: bool,
        dialect: ExtendedCssDialect,
        body: ExtendedCssRuleBody,
    ) -> Self {
        Self {
            metadata,
            modifiers: None,
            domains,
            separator,
            exception,
            dialect,
            body,
        }
    }

    /// Adds cosmetic rule modifiers.
    #[must_use]
    pub fn with_modifiers(mut self, modifiers: ModifierList) -> Self {
        self.modifiers = Some(modifiers);
        self
    }

    /// Returns shared rule metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    /// Returns cosmetic rule modifiers, when present.
    #[must_use]
    pub const fn modifiers(&self) -> Option<&ModifierList> {
        self.modifiers.as_ref()
    }

    /// Returns cosmetic domains.
    #[must_use]
    pub const fn domains(&self) -> &DomainList {
        &self.domains
    }

    /// Returns the structured rule body.
    #[must_use]
    pub const fn body(&self) -> &ExtendedCssRuleBody {
        &self.body
    }
}

impl AstNode for ExtendedCssArgument {
    fn node_type(&self) -> NodeType {
        NodeType::ExtendedCssArgument
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        match &self.value {
            ExtendedCssArgumentValue::Selector(selector) => vec![selector.as_ref()],
            ExtendedCssArgumentValue::Pattern(pattern) => {
                let mut children: Vec<&dyn AstNode> = vec![&pattern.value];
                if let Some(flags) = &pattern.flags {
                    children.push(flags);
                }
                children
            }
            ExtendedCssArgumentValue::Integer(integer) => vec![integer],
            ExtendedCssArgumentValue::NameValue { name, value } => {
                let mut children: Vec<&dyn AstNode> = vec![name];
                if let Some(value) = value {
                    children.push(value.as_ref());
                }
                children
            }
            ExtendedCssArgumentValue::CssProperty { property, pattern } => {
                let mut children: Vec<&dyn AstNode> = vec![property, &pattern.value];
                if let Some(flags) = &pattern.flags {
                    children.push(flags);
                }
                children
            }
            ExtendedCssArgumentValue::Raw(raw) => vec![raw],
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ExtendedCssOperator {
    fn node_type(&self) -> NodeType {
        NodeType::ExtendedCssOperator
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.name];
        if let Some(argument) = &self.argument {
            children.push(argument);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ExtendedCssAction {
    fn node_type(&self) -> NodeType {
        NodeType::ExtendedCssAction
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.name];
        if let Some(argument) = &self.argument {
            children.push(argument);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ExtendedCssSelector {
    fn node_type(&self) -> NodeType {
        NodeType::ExtendedCssSelector
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        self.components
            .iter()
            .map(|component| match component {
                ExtendedCssSelectorComponent::Css(selector) => selector as &dyn AstNode,
                ExtendedCssSelectorComponent::Operator(operator) => operator as &dyn AstNode,
                ExtendedCssSelectorComponent::Action(action) => action as &dyn AstNode,
            })
            .collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ExtendedCssSelectorList {
    fn node_type(&self) -> NodeType {
        NodeType::ExtendedCssSelectorList
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        self.children
            .iter()
            .map(|child| child as &dyn AstNode)
            .collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ExtendedCssRuleBody {
    fn node_type(&self) -> NodeType {
        NodeType::ExtendedCssRuleBody
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children = Vec::with_capacity(3);
        children.push(&self.selector as &dyn AstNode);
        if let Some(media_query) = &self.media_query {
            children.push(media_query);
        }
        if let Some(declarations) = &self.declarations {
            children.push(declarations);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ExtendedCssRule {
    fn node_type(&self) -> NodeType {
        NodeType::ExtendedCssRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = Vec::with_capacity(4);
        if let Some(modifiers) = &self.modifiers {
            children.push(modifiers);
        }
        children.push(&self.domains);
        children.push(&self.separator);
        children.push(&self.body);
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

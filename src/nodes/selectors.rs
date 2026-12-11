use std::any::Any;

use super::{AstNode, NodeType, QuoteKind, SourceSpan, Value};

/// One combinator between compounds in a complex selector.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SelectorCombinator {
    /// Whitespace separating two compounds.
    Descendant,
    /// A child combinator (`>`).
    Child,
    /// An adjacent-sibling combinator (`+`).
    AdjacentSibling,
    /// A general-sibling combinator (`~`).
    GeneralSibling,
}

/// A decoded quoted or unquoted attribute-selector value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeSelectorValue {
    /// The semantic decoded value, excluding surrounding quotes.
    pub value: Value<String>,
    /// The spelling used to quote the value.
    pub quote: QuoteKind,
}

impl AttributeSelectorValue {
    /// Creates an unquoted attribute-selector value.
    #[must_use]
    pub fn unquoted(value: impl Into<String>) -> Self {
        Self {
            value: Value::new(value),
            quote: QuoteKind::Unquoted,
        }
    }

    /// Creates an attribute-selector value with the selected quote form.
    #[must_use]
    pub fn quoted(value: impl Into<String>, quote: QuoteKind) -> Self {
        Self {
            value: Value::new(value),
            quote,
        }
    }
}

/// The attribute operator in an attribute selector.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AttributeSelectorOperator {
    /// Exact match (`=`).
    Equals,
    /// Space-separated word match (`~=`).
    Includes,
    /// Exact or hyphen-prefixed match (`|=`).
    DashMatch,
    /// Prefix match (`^=`).
    Prefix,
    /// Suffix match (`$=`).
    Suffix,
    /// Substring match (`*=`).
    Substring,
}

/// Optional ASCII case-sensitivity flag in an attribute selector.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AttributeSelectorCase {
    /// Match ASCII case-insensitively (`i`).
    Insensitive,
    /// Match ASCII case-sensitively (`s`).
    Sensitive,
}

/// AGTree-compatible attribute-operator discriminator spelling.
pub type AttributeSelectorOperatorValue = AttributeSelectorOperator;
/// AGTree-compatible attribute-flag discriminator spelling.
pub type AttributeSelectorFlagValue = AttributeSelectorCase;

/// One bracketed simple selector.
///
/// Parsing is opt-in for HTML-filtering cosmetic bodies. The parser records
/// optional raw text and byte spans according to [`crate::parser::ParserOptions`].
/// Generation validates operator, value, quote, and case-flag consistency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeSelector {
    /// The semantic attribute name.
    pub name: Value<String>,
    /// The optional comparison operator; absence means an attribute-presence test.
    pub operator: Option<Value<AttributeSelectorOperator>>,
    /// The optional compared value, required by every operator.
    pub value: Option<AttributeSelectorValue>,
    /// The optional ASCII case-matching flag.
    pub case: Option<Value<AttributeSelectorCase>>,
    /// The complete bracketed source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact bracketed lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl AttributeSelector {
    /// Creates an attribute-presence selector.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: Value::new(name),
            operator: None,
            value: None,
            case: None,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete bracketed source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact bracketed lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// The argument of a functional pseudo-class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PseudoClassArgument {
    /// Structured selector-list arguments for selector-taking pseudo-classes.
    SelectorList(Box<SelectorList>),
    /// A balanced opaque function argument, including media- or numeric-like text.
    Raw(Value<String>),
}

/// One pseudo-class or functional pseudo-class simple selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PseudoClassSelector {
    /// The semantic pseudo-class name, without the leading colon.
    pub name: Value<String>,
    /// The optional functional argument. Presence of `Some` emits parentheses.
    pub argument: Option<PseudoClassArgument>,
    /// The complete pseudo source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact pseudo lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl PseudoClassSelector {
    /// Creates a non-functional pseudo-class.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: Value::new(name),
            argument: None,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete pseudo source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact pseudo lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// One atomic selector in a compound selector.
///
/// The variants retain decoded semantic names/values, while their [`Value`] and node
/// source fields retain optional exact lexemes and byte ranges. A parser can
/// produce compound selectors with valid type/universal ordering; generation
/// reports impossible ordering or malformed names as typed errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimpleSelector {
    /// An element type selector.
    Type(Value<String>),
    /// A universal selector (`*`).
    Universal {
        /// The source range, when locations were requested.
        span: Option<SourceSpan>,
        /// The exact universal lexeme, when retained.
        raw: Option<String>,
    },
    /// An ID selector, with `value` excluding `#`.
    Id(Value<String>),
    /// A class selector, with `value` excluding `.`.
    Class(Value<String>),
    /// A bracketed attribute selector.
    Attribute(AttributeSelector),
    /// A pseudo-class or functional pseudo-class.
    PseudoClass(PseudoClassSelector),
}

impl SimpleSelector {
    /// Returns the source range for this simple selector, when retained.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        match self {
            Self::Type(value) | Self::Id(value) | Self::Class(value) => value.span,
            Self::Universal { span, .. } => *span,
            Self::Attribute(attribute) => attribute.span,
            Self::PseudoClass(pseudo) => pseudo.span,
        }
    }
}

/// A nonempty sequence of adjacent simple selectors.
///
/// Parser input and generator output are selector syntax. Generation never
/// uses retained raw text, and therefore changes to semantic values affect the
/// output. Invalid type/universal placement is rejected with a typed error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompoundSelector {
    /// Adjacent simple selectors in lexical order.
    pub children: Vec<SimpleSelector>,
    /// The complete compound source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact compound lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl CompoundSelector {
    /// Creates a compound from adjacent simple selectors.
    #[must_use]
    pub const fn new(children: Vec<SimpleSelector>) -> Self {
        Self {
            children,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete compound source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact compound lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// A nonempty chain of compound selectors joined by combinators.
///
/// A valid value contains exactly one more compound than combinator. Parsing
/// preserves locations and raw lexemes when requested; generation rejects
/// malformed lengths and emits canonical spaces around explicit combinators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComplexSelector {
    /// An optional leading combinator for a relative selector argument.
    pub leading_combinator: Option<Value<SelectorCombinator>>,
    /// Compound selectors in left-to-right order.
    pub compounds: Vec<CompoundSelector>,
    /// Combinators between adjacent compounds.
    pub combinators: Vec<Value<SelectorCombinator>>,
    /// The complete complex-selector range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact complex-selector lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl ComplexSelector {
    /// Creates a complex selector from compounds and intervening combinators.
    #[must_use]
    pub const fn new(
        compounds: Vec<CompoundSelector>,
        combinators: Vec<Value<SelectorCombinator>>,
    ) -> Self {
        Self {
            leading_combinator: None,
            compounds,
            combinators,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete complex-selector source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact complex-selector lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// A nonempty comma-separated list of complex selectors.
///
/// This owned, `Send + Sync`-compatible representation is populated for HTML
/// filtering only when [`crate::parser::ParserOptions::parse_html_filtering_bodies`]
/// is enabled. Source spans are byte ranges and raw fields contain exact source
/// only when requested. Generation rejects empty branches and malformed nested
/// selectors rather than falling back to retained raw text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectorList {
    /// Complex selectors in lexical list order.
    pub children: Vec<ComplexSelector>,
    /// The complete selector-list range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact selector-list lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl SelectorList {
    /// Creates a selector list from complex selectors.
    #[must_use]
    pub const fn new(children: Vec<ComplexSelector>) -> Self {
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
}

impl AstNode for AttributeSelector {
    fn node_type(&self) -> NodeType {
        NodeType::AttributeSelector
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.name];
        if let Some(operator) = &self.operator {
            children.push(operator);
        }
        if let Some(value) = &self.value {
            children.push(&value.value);
        }
        if let Some(case) = &self.case {
            children.push(case);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for PseudoClassSelector {
    fn node_type(&self) -> NodeType {
        NodeType::PseudoClassSelector
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.name];
        match &self.argument {
            Some(PseudoClassArgument::SelectorList(list)) => children.push(list.as_ref()),
            Some(PseudoClassArgument::Raw(raw)) => children.push(raw),
            None => {}
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for SimpleSelector {
    fn node_type(&self) -> NodeType {
        match self {
            Self::Type(_) => NodeType::TypeSelector,
            Self::Universal { .. } => NodeType::UniversalSelector,
            Self::Id(_) => NodeType::IdSelector,
            Self::Class(_) => NodeType::ClassSelector,
            Self::Attribute(_) => NodeType::AttributeSelector,
            Self::PseudoClass(_) => NodeType::PseudoClassSelector,
        }
    }

    fn span(&self) -> Option<SourceSpan> {
        SimpleSelector::span(self)
    }

    fn raw_text(&self) -> Option<&str> {
        match self {
            Self::Type(value) | Self::Id(value) | Self::Class(value) => value.raw.as_deref(),
            Self::Universal { raw, .. } => raw.as_deref(),
            Self::Attribute(attribute) => attribute.raw.as_deref(),
            Self::PseudoClass(pseudo) => pseudo.raw.as_deref(),
        }
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        match self {
            Self::Type(value) | Self::Id(value) | Self::Class(value) => vec![value],
            Self::Universal { .. } => Vec::new(),
            Self::Attribute(attribute) => attribute.children(),
            Self::PseudoClass(pseudo) => pseudo.children(),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for CompoundSelector {
    fn node_type(&self) -> NodeType {
        NodeType::CompoundSelector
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

impl AstNode for ComplexSelector {
    fn node_type(&self) -> NodeType {
        NodeType::ComplexSelector
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = Vec::new();
        if let Some(combinator) = &self.leading_combinator {
            children.push(combinator);
        }
        for (index, compound) in self.compounds.iter().enumerate() {
            children.push(compound);
            if let Some(combinator) = self.combinators.get(index) {
                children.push(combinator);
            }
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for SelectorList {
    fn node_type(&self) -> NodeType {
        NodeType::SelectorList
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

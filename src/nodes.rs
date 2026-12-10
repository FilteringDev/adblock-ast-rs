//! Owned, thread-safe AST contracts for adblock rules.
//!
//! The values in this module model parsed state. Parsing and generation are
//! implemented separately over these owned values.

use std::any::Any;
use std::any::TypeId;
use std::fmt;

use crate::errors::{ParseError, SourceSpanError};

/// A half-open UTF-8 byte range in source text.
///
/// The range may be empty, but its start byte may not be after its end byte.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SourceSpan {
    start: usize,
    end: usize,
}

impl SourceSpan {
    /// Validates and creates a source span from half-open byte offsets.
    ///
    /// # Errors
    ///
    /// Returns [`SourceSpanError`] when `start` is greater than `end`.
    pub const fn new(start: usize, end: usize) -> Result<Self, SourceSpanError> {
        if start > end {
            Err(SourceSpanError::new(start, end))
        } else {
            Ok(Self { start, end })
        }
    }

    /// Returns the inclusive start byte offset.
    #[must_use]
    pub const fn start(self) -> usize {
        self.start
    }

    /// Returns the exclusive end byte offset.
    #[must_use]
    pub const fn end(self) -> usize {
        self.end
    }

    /// Returns the length of this range in UTF-8 bytes.
    #[must_use]
    pub const fn len(self) -> usize {
        self.end - self.start
    }

    /// Returns whether the range has zero length.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }
}

/// A stable semantic discriminator for an AST node.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NodeType {
    /// Terminal semantic value.
    Value,
    /// Source text intentionally left for a later sub-parser.
    Raw,
    /// One scriptlet parameter.
    Parameter,
    /// An ordered scriptlet parameter list.
    ParameterList,
    /// Complete filter list.
    FilterList,
    /// Diagnostic retained for an invalid rule.
    InvalidRuleError,
    /// Invalid rule retained by tolerant parsing.
    InvalidRule,
    /// Recognized rule whose parsing was intentionally skipped.
    RawRule,
    /// Empty rule line.
    EmptyRule,
    /// Configuration object property.
    ConfigNode,
    /// Recursive configuration value.
    ConfigValue,
    /// Agent declaration.
    Agent,
    /// AdGuard hint.
    Hint,
    /// Network or cosmetic modifier.
    Modifier,
    /// Ordered modifier list.
    ModifierList,
    /// Hosts-file hostname list.
    HostnameList,
    /// Cosmetic/network domain.
    Domain,
    /// Ordered domain list.
    DomainList,
    /// Application list item.
    App,
    /// Application list.
    AppList,
    /// HTTP method list item.
    Method,
    /// HTTP method list.
    MethodList,
    /// Stealth-option list item.
    StealthOption,
    /// Stealth-option list.
    StealthOptionList,
    /// CSS-injection body.
    CssInjectionRuleBody,
    /// Element-hiding body.
    ElementHidingRuleBody,
    /// Scriptlet-injection body.
    ScriptletInjectionRuleBody,
    /// HTML-filtering body.
    HtmlFilteringRuleBody,
    /// Simple comment.
    CommentRule,
    /// Metadata comment.
    MetadataCommentRule,
    /// AGLint/configuration comment.
    ConfigCommentRule,
    /// Preprocessor directive comment.
    PreProcessorCommentRule,
    /// Agent comment.
    AgentCommentRule,
    /// Hint comment.
    HintCommentRule,
    /// Element-hiding cosmetic rule.
    ElementHidingRule,
    /// CSS-injection cosmetic rule.
    CssInjectionRule,
    /// Scriptlet-injection cosmetic rule.
    ScriptletInjectionRule,
    /// HTML-filtering cosmetic rule.
    HtmlFilteringRule,
    /// JavaScript-injection cosmetic rule.
    JsInjectionRule,
    /// Basic network filtering rule.
    NetworkRule,
    /// Hosts-file rule.
    HostRule,
    /// CSS attribute selector.
    AttributeSelector,
    /// CSS pseudo-class selector.
    PseudoClassSelector,
    /// CSS selector combinator.
    SelectorCombinator,
    /// Element type selector.
    TypeSelector,
    /// Universal selector.
    UniversalSelector,
    /// ID selector.
    IdSelector,
    /// Class selector.
    ClassSelector,
    /// One compound selector.
    CompoundSelector,
    /// One complex selector.
    ComplexSelector,
    /// One selector list.
    SelectorList,
}

/// Common read-only view used by the AST walker and downstream inspection.
pub trait AstNode: Any {
    /// Returns this node's stable semantic discriminator.
    fn node_type(&self) -> NodeType;

    /// Returns this node's optional half-open source range.
    fn span(&self) -> Option<SourceSpan>;

    /// Returns the exact retained lexeme for this node, when present.
    fn raw_text(&self) -> Option<&str> {
        None
    }

    /// Returns semantic child nodes in document order.
    fn children(&self) -> Vec<&dyn AstNode> {
        Vec::new()
    }

    /// Returns this node as `Any` for typed downcasting.
    fn as_any(&self) -> &dyn Any;
}

impl dyn AstNode + '_ {
    /// Attempts a typed view of this node.
    #[must_use]
    pub fn downcast_ref<T: AstNode>(&self) -> Option<&T> {
        self.as_any().downcast_ref()
    }
}

impl NodeType {
    /// Returns the stable AGTree-style node name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Value => "Value",
            Self::Raw => "Raw",
            Self::Parameter => "Parameter",
            Self::ParameterList => "ParameterList",
            Self::FilterList => "FilterList",
            Self::InvalidRuleError => "InvalidRuleError",
            Self::InvalidRule => "InvalidRule",
            Self::RawRule => "RawRule",
            Self::EmptyRule => "EmptyRule",
            Self::ConfigNode => "ConfigNode",
            Self::ConfigValue => "ConfigValue",
            Self::Agent => "Agent",
            Self::Hint => "Hint",
            Self::Modifier => "Modifier",
            Self::ModifierList => "ModifierList",
            Self::HostnameList => "HostnameList",
            Self::Domain => "Domain",
            Self::DomainList => "DomainList",
            Self::App => "App",
            Self::AppList => "AppList",
            Self::Method => "Method",
            Self::MethodList => "MethodList",
            Self::StealthOption => "StealthOption",
            Self::StealthOptionList => "StealthOptionList",
            Self::CssInjectionRuleBody => "CssInjectionRuleBody",
            Self::ElementHidingRuleBody => "ElementHidingRuleBody",
            Self::ScriptletInjectionRuleBody => "ScriptletInjectionRuleBody",
            Self::HtmlFilteringRuleBody => "HtmlFilteringRuleBody",
            Self::CommentRule => "CommentRule",
            Self::MetadataCommentRule => "MetadataCommentRule",
            Self::ConfigCommentRule => "ConfigCommentRule",
            Self::PreProcessorCommentRule => "PreProcessorCommentRule",
            Self::AgentCommentRule => "AgentCommentRule",
            Self::HintCommentRule => "HintCommentRule",
            Self::ElementHidingRule => "ElementHidingRule",
            Self::CssInjectionRule => "CssInjectionRule",
            Self::ScriptletInjectionRule => "ScriptletInjectionRule",
            Self::HtmlFilteringRule => "HtmlFilteringRule",
            Self::JsInjectionRule => "JsInjectionRule",
            Self::NetworkRule => "NetworkRule",
            Self::HostRule => "HostRule",
            Self::AttributeSelector => "AttributeSelector",
            Self::PseudoClassSelector => "PseudoClassSelector",
            Self::SelectorCombinator => "SelectorCombinator",
            Self::TypeSelector => "TypeSelector",
            Self::UniversalSelector => "UniversalSelector",
            Self::IdSelector => "IdSelector",
            Self::ClassSelector => "ClassSelector",
            Self::CompoundSelector => "CompoundSelector",
            Self::ComplexSelector => "ComplexSelector",
            Self::SelectorList => "SelectorList",
        }
    }
}

impl fmt::Display for NodeType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Comment-specific node discriminator vocabulary.
pub type CommentRuleType = NodeType;
/// Cosmetic-rule-specific node discriminator vocabulary.
pub type CosmeticRuleType = NodeType;
/// Network-rule-specific node discriminator vocabulary.
pub type NetworkRuleType = NodeType;
/// Rule-level union used by v5-style downstream APIs.
pub type AnyRule = Rule;
/// Cosmetic-rule union used by v5-style downstream APIs.
pub type AnyCosmeticRule = CosmeticRule;
/// Network-rule union used by v5-style downstream APIs.
pub type AnyNetworkRule = NetworkRule;
/// AGTree-compatible quote discriminator spelling.
pub type QuoteType = QuoteKind;
/// AGTree-compatible selector combinator spelling.
pub type SelectorCombinatorValue = SelectorCombinator;

/// Semantic hint for a terminal or intentionally raw AST value.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValueKind {
    /// Identifier or simple token.
    Identifier,
    /// Regular-expression literal.
    Regex,
    /// Network matching pattern.
    Pattern,
    /// A domain list that can be parsed independently.
    DomainList,
    /// Content Security Policy value.
    Csp,
    /// CSS selector text.
    CssSelector,
    /// CSS declaration value.
    CssValue,
    /// CSS declaration-list text.
    CssDeclaration,
    /// JavaScript source text.
    JavaScript,
    /// Redirect or scriptlet resource name.
    Resource,
}

/// A line ending attached to an otherwise line-less raw rule.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum NewLine {
    /// Carriage return followed by line feed (`"\r\n"`).
    CrLf,
    /// Line feed (`"\n"`).
    Lf,
    /// Carriage return (`"\r"`).
    Cr,
}

impl NewLine {
    /// Returns the exact lexical spelling of this line ending.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CrLf => "\r\n",
            Self::Lf => "\n",
            Self::Cr => "\r",
        }
    }
}

/// Exact raw text and optional line ending for one source rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawSource {
    /// The rule text, excluding its optional line ending.
    pub text: String,
    /// The line ending that followed `text`, if one was present.
    pub newline: Option<NewLine>,
}

impl RawSource {
    /// Creates raw rule text without a line ending.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            newline: None,
        }
    }

    /// Adds an exact line ending to this raw rule.
    #[must_use]
    pub const fn with_newline(mut self, newline: NewLine) -> Self {
        self.newline = Some(newline);
        self
    }
}

/// Adblock syntaxes recognized by AGTree's semantic contract.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AdblockSyntax {
    /// Syntax shared by supported products.
    Common,
    /// AdGuard-specific syntax.
    AdGuard,
    /// uBlock Origin-specific syntax.
    UBlockOrigin,
    /// Adblock Plus-specific syntax.
    AdblockPlus,
}

impl AdblockSyntax {
    /// Returns the exact semantic string used by the TypeScript contract.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Common => "Common",
            Self::AdGuard => "AdGuard",
            Self::UBlockOrigin => "UblockOrigin",
            Self::AdblockPlus => "AdblockPlus",
        }
    }

    /// Returns the product associated with a product-specific syntax.
    #[must_use]
    pub const fn product(self) -> Option<AdblockProduct> {
        match self {
            Self::Common => None,
            Self::AdGuard => Some(AdblockProduct::AdGuard),
            Self::UBlockOrigin => Some(AdblockProduct::UBlockOrigin),
            Self::AdblockPlus => Some(AdblockProduct::AdblockPlus),
        }
    }
}

impl fmt::Display for AdblockSyntax {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The semantic category of a parsed rule.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RuleCategory {
    /// A blank or whitespace-only line.
    Empty,
    /// Input retained as an invalid rule in tolerant mode.
    Invalid,
    /// Recognized input intentionally retained without semantic parsing.
    Raw,
    /// A cosmetic filtering rule.
    Cosmetic,
    /// A network filtering rule.
    Network,
    /// A comment.
    Comment,
}

impl RuleCategory {
    /// Returns the exact semantic string used by the TypeScript contract.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::Invalid => "Invalid",
            Self::Raw => "Raw",
            Self::Cosmetic => "Cosmetic",
            Self::Network => "Network",
            Self::Comment => "Comment",
        }
    }
}

/// Syntax flags recording which adblock products accept a rule.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SyntaxFlags(u8);

impl SyntaxFlags {
    /// No product syntax is known.
    pub const UNKNOWN: Self = Self(0);
    /// AdGuard syntax.
    pub const ADGUARD: Self = Self(1 << 0);
    /// uBlock Origin syntax.
    pub const UBLOCK_ORIGIN: Self = Self(1 << 1);
    /// Adblock Plus syntax.
    pub const ADBLOCK_PLUS: Self = Self(1 << 2);
    /// Syntax accepted by wBlock.
    pub const WBLOCK: Self = Self(1 << 3);
    /// Syntax shared by every supported product.
    pub const ALL: Self =
        Self(Self::ADGUARD.0 | Self::UBLOCK_ORIGIN.0 | Self::ADBLOCK_PLUS.0 | Self::WBLOCK.0);

    /// Returns whether this set contains all flags from `other`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns whether the source syntax is unknown.
    #[must_use]
    pub const fn is_unknown(self) -> bool {
        self.0 == Self::UNKNOWN.0
    }

    /// Returns the exact source syntax when only one product is selected.
    #[must_use]
    pub const fn exact_syntax(self) -> Option<AdblockSyntax> {
        match self.0 {
            0b0001 | 0b1001 => Some(AdblockSyntax::AdGuard),
            0b0010 | 0b1010 => Some(AdblockSyntax::UBlockOrigin),
            0b0100 | 0b1100 => Some(AdblockSyntax::AdblockPlus),
            0b0111 | 0b1111 => Some(AdblockSyntax::Common),
            _ => None,
        }
    }

    /// Returns whether this syntax is accepted by `product`.
    #[must_use]
    pub const fn contains_product(self, product: AdblockProduct) -> bool {
        self.contains(Self::from_product(product))
    }

    const fn from_product(product: AdblockProduct) -> Self {
        match product {
            AdblockProduct::AdGuard => Self::ADGUARD,
            AdblockProduct::UBlockOrigin => Self::UBLOCK_ORIGIN,
            AdblockProduct::AdblockPlus => Self::ADBLOCK_PLUS,
            AdblockProduct::WBlock => Self::WBLOCK,
        }
    }
}

impl std::ops::BitOr for SyntaxFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl From<AdblockSyntax> for SyntaxFlags {
    fn from(value: AdblockSyntax) -> Self {
        match value {
            AdblockSyntax::Common => Self::ALL,
            AdblockSyntax::AdGuard => Self::ADGUARD | Self::WBLOCK,
            AdblockSyntax::UBlockOrigin => Self::UBLOCK_ORIGIN | Self::WBLOCK,
            AdblockSyntax::AdblockPlus => Self::ADBLOCK_PLUS | Self::WBLOCK,
        }
    }
}

impl From<SyntaxFlags> for Option<AdblockSyntax> {
    fn from(value: SyntaxFlags) -> Self {
        value.exact_syntax()
    }
}

/// A supported adblock product with product-specific syntax.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AdblockProduct {
    /// AdGuard.
    AdGuard,
    /// uBlock Origin.
    UBlockOrigin,
    /// Adblock Plus.
    AdblockPlus,
    /// wBlock.
    WBlock,
}

impl AdblockProduct {
    /// Returns the exact semantic string used by the TypeScript contract.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdGuard => "AdGuard",
            Self::UBlockOrigin => "UblockOrigin",
            Self::AdblockPlus => "AdblockPlus",
            Self::WBlock => "wBlock",
        }
    }
}

impl fmt::Display for AdblockProduct {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl fmt::Display for RuleCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Metadata shared by concrete rule nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMetadata {
    /// The syntax used to interpret this rule.
    pub syntax: AdblockSyntax,
    /// Product flags represented by this rule's source syntax.
    pub syntax_flags: SyntaxFlags,
    /// The complete source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The source line ending, including when exact raw text was not retained.
    pub newline: Option<NewLine>,
    /// Exact source text, when raw preservation was requested.
    pub raw: Option<RawSource>,
}

impl RuleMetadata {
    /// Creates metadata without an optional source location or raw lexeme.
    #[must_use]
    pub fn new(syntax: AdblockSyntax) -> Self {
        Self {
            syntax_flags: SyntaxFlags::from(syntax),
            syntax,
            span: None,
            newline: None,
            raw: None,
        }
    }

    /// Replaces the semantic syntax and keeps v5 syntax flags synchronized.
    pub fn set_syntax(&mut self, syntax: AdblockSyntax) {
        self.syntax = syntax;
        self.syntax_flags = SyntaxFlags::from(syntax);
    }

    /// Adds a complete source span.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the source line ending without requiring raw text retention.
    #[must_use]
    pub const fn with_newline(mut self, newline: NewLine) -> Self {
        self.newline = Some(newline);
        self
    }

    /// Adds exact raw source text.
    #[must_use]
    pub fn with_raw(mut self, raw: RawSource) -> Self {
        self.raw = Some(raw);
        self
    }
}

/// A semantic AST value together with optional exact lexical information.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value<T = String> {
    /// The decoded or otherwise semantic value.
    pub value: T,
    /// The exact source lexeme, when raw preservation was requested.
    pub raw: Option<String>,
    /// The value's source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// Optional semantic hint for downstream sub-parsing.
    pub kind: Option<ValueKind>,
}

impl<T> Value<T> {
    /// Creates a semantic value without source information.
    #[must_use]
    pub fn new(value: impl Into<T>) -> Self {
        Self {
            value: value.into(),
            raw: None,
            span: None,
            kind: None,
        }
    }

    /// Adds an exact raw lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }

    /// Adds the source range of this value.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds a semantic hint for this value.
    #[must_use]
    pub const fn with_kind(mut self, kind: ValueKind) -> Self {
        self.kind = Some(kind);
        self
    }
}

impl<T: Default> Default for Value<T> {
    fn default() -> Self {
        Self {
            value: T::default(),
            raw: None,
            span: None,
            kind: None,
        }
    }
}

/// Inline source text that can be decomposed by a later semantic sub-parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raw {
    /// Exact or cleaned source value.
    pub value: String,
    /// Semantic hint identifying the sub-parser this value accepts.
    pub kind: ValueKind,
    /// Exact source lexeme, when retained.
    pub raw: Option<String>,
    /// Source range, when retained.
    pub span: Option<SourceSpan>,
}

impl Raw {
    /// Creates an intentionally raw inline value.
    #[must_use]
    pub fn new(value: impl Into<String>, kind: ValueKind) -> Self {
        Self {
            value: value.into(),
            kind,
            raw: None,
            span: None,
        }
    }

    /// Adds an exact raw lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }

    /// Adds a source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }
}

/// The lexical quoting used for a scriptlet argument.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum QuoteKind {
    /// The argument had no surrounding quotes.
    Unquoted,
    /// The argument was surrounded by single quotes.
    Single,
    /// The argument was surrounded by double quotes.
    Double,
    /// The argument was surrounded by backticks.
    Backtick,
}

impl QuoteKind {
    /// Returns the exact semantic string used by the TypeScript contract.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unquoted => "none",
            Self::Single => "single",
            Self::Double => "double",
            Self::Backtick => "backtick",
        }
    }
}

/// One scriptlet parameter value and its exact lexical state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptletArgument {
    /// The decoded semantic parameter value.
    pub value: String,
    /// The exact parameter lexeme, including quotes when present.
    pub raw: Option<String>,
    /// The lexical quote form used by the parameter.
    pub quote: QuoteKind,
    /// The parameter's source range, when locations were requested.
    pub span: Option<SourceSpan>,
}

impl ScriptletArgument {
    /// Creates an argument with no optional lexical information.
    #[must_use]
    pub fn new(value: impl Into<String>, quote: QuoteKind) -> Self {
        Self {
            value: value.into(),
            raw: None,
            quote,
            span: None,
        }
    }

    /// Adds an exact parameter lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }

    /// Adds the source range of this parameter.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }
}

/// One lexical position in a scriptlet parameter list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parameter {
    /// An absent parameter slot.
    Empty {
        /// The source range of the absent slot.
        span: Option<SourceSpan>,
        /// Whether this empty slot follows a trailing list separator.
        trailing_separator: bool,
    },
    /// A present parameter, including a quoted empty string.
    Value(ScriptletArgument),
}

impl Parameter {
    /// Creates an absent parameter slot.
    #[must_use]
    pub const fn empty(span: Option<SourceSpan>, trailing_separator: bool) -> Self {
        Self::Empty {
            span,
            trailing_separator,
        }
    }
}

/// The ordered children and lexical state of a scriptlet parameter list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParameterList {
    /// Ordered present values and absent slots.
    pub children: Vec<Parameter>,
    /// The complete parenthesized list range, when available.
    pub span: Option<SourceSpan>,
    /// The exact parameter-list lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl ParameterList {
    /// Creates a parameter list from its ordered children.
    #[must_use]
    pub const fn new(children: Vec<Parameter>) -> Self {
        Self {
            children,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete list source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds an exact list lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// The leading marker of a comment rule.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CommentMarker {
    /// The regular exclamation-mark comment marker (`!`).
    Regular,
    /// The hashmark comment marker (`#`).
    Hashmark,
}

impl CommentMarker {
    /// Returns the marker's exact spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regular => "!",
            Self::Hashmark => "#",
        }
    }
}

/// A simple comment without specialized metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimpleCommentRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// The semantic and exact comment marker.
    pub marker: Value<CommentMarker>,
    /// Text immediately following the marker, retaining its internal spacing.
    pub text: Value<String>,
}

/// A recognized filter-list metadata comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataCommentRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// The semantic and exact comment marker.
    pub marker: Value<CommentMarker>,
    /// The source metadata header and its optional exact lexical spelling.
    pub header: Value<String>,
    /// The metadata value.
    pub value: Value<String>,
}

/// Parameters attached to a preprocessor directive.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PreProcessorCommentParams {
    /// Raw directive text, including a logical expression that is not interpreted yet.
    Value(Value<String>),
    /// A semantic comma-separated parameter list.
    ParameterList(ParameterList),
}

/// A preprocessor comment such as `!#if` or `!#include`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreProcessorCommentRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// The preprocessor directive name without `!#`.
    pub name: Value<String>,
    /// Optional directive parameters.
    pub params: Option<PreProcessorCommentParams>,
}

/// Parameters attached to an AGLint configuration comment.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigCommentParams {
    /// A semantic AGLint JSON5-compatible configuration object.
    Config(ConfigValue),
    /// A semantic comma-separated parameter list.
    ParameterList(ParameterList),
}

/// One named property in an AGLint configuration object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigNode {
    /// The decoded object key and its lexical state.
    pub key: Value<String>,
    /// The property's semantic value.
    pub value: ConfigValue,
    /// The complete property range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact property lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl ConfigNode {
    /// Creates one semantic configuration property.
    #[must_use]
    pub fn new(key: impl Into<String>, value: ConfigValue) -> Self {
        Self {
            key: Value::new(key),
            value,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete property source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact property lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// One semantic AGLint configuration value and its lexical state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigValue {
    /// The decoded semantic value kind.
    pub kind: ConfigValueKind,
    /// The complete value range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact value lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl ConfigValue {
    /// Creates a configuration value with no optional lexical information.
    #[must_use]
    pub const fn new(kind: ConfigValueKind) -> Self {
        Self {
            kind,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete value source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact value lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// Supported semantic JSON5-compatible AGLint configuration values.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigValueKind {
    /// An ordered configuration object.
    Object(Vec<ConfigNode>),
    /// An ordered array.
    Array(Vec<ConfigValue>),
    /// A decoded string.
    String(String),
    /// A semantic decimal spelling normalized for JSON-compatible generation.
    Number(String),
    /// A boolean value.
    Boolean(bool),
    /// The null value.
    Null,
}

/// An AGLint configuration or disable/enable comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigCommentRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// The semantic and exact comment marker.
    pub marker: Value<CommentMarker>,
    /// The case-insensitive AGLint command.
    pub command: Value<String>,
    /// Optional command parameters.
    pub params: Option<ConfigCommentParams>,
    /// Optional trailing comment value, including its leading `--`.
    pub comment: Option<Value<String>>,
}

/// One named AdGuard comment hint and its optional parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hint {
    /// The hint name.
    pub name: Value<String>,
    /// Optional comma-separated hint parameters.
    pub params: Option<ParameterList>,
}

/// An AdGuard hint comment containing one or more hints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HintCommentRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// The ordered hints in the comment.
    pub hints: Vec<Hint>,
}

/// One adblock product declaration in an agent comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agent {
    /// The product name as written semantically.
    pub adblock: Value<String>,
    /// The optional dotted-numeric product version in the final token.
    pub version: Option<Value<String>>,
    /// The recognized product syntax, or [`AdblockSyntax::Common`] for unknown products.
    pub product: AdblockSyntax,
}

/// A bracketed adblock agent comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentCommentRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// The ordered product declarations.
    pub agents: Vec<Agent>,
}

/// A supported comment-rule variant.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommentRule {
    /// A simple unclassified comment.
    Simple(SimpleCommentRule),
    /// A recognized filter-list metadata header.
    Metadata(MetadataCommentRule),
    /// A preprocessor directive.
    PreProcessor(PreProcessorCommentRule),
    /// An AGLint configuration comment.
    Config(ConfigCommentRule),
    /// One or more AdGuard hints.
    Hint(HintCommentRule),
    /// A bracketed adblock-agent declaration.
    Agent(AgentCommentRule),
}

impl CommentRule {
    /// Returns this comment rule's shared metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        match self {
            Self::Simple(rule) => &rule.metadata,
            Self::Metadata(rule) => &rule.metadata,
            Self::PreProcessor(rule) => &rule.metadata,
            Self::Config(rule) => &rule.metadata,
            Self::Hint(rule) => &rule.metadata,
            Self::Agent(rule) => &rule.metadata,
        }
    }

    /// Returns the simple comment when this is a simple comment.
    #[must_use]
    pub const fn as_simple(&self) -> Option<&SimpleCommentRule> {
        match self {
            Self::Simple(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the metadata comment when this is a metadata comment.
    #[must_use]
    pub const fn as_metadata(&self) -> Option<&MetadataCommentRule> {
        match self {
            Self::Metadata(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the preprocessor comment when this is a preprocessor comment.
    #[must_use]
    pub const fn as_preprocessor(&self) -> Option<&PreProcessorCommentRule> {
        match self {
            Self::PreProcessor(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the config comment when this is a config comment.
    #[must_use]
    pub const fn as_config(&self) -> Option<&ConfigCommentRule> {
        match self {
            Self::Config(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the hint comment when this is a hint comment.
    #[must_use]
    pub const fn as_hint(&self) -> Option<&HintCommentRule> {
        match self {
            Self::Hint(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the agent comment when this is an agent comment.
    #[must_use]
    pub const fn as_agent(&self) -> Option<&AgentCommentRule> {
        match self {
            Self::Agent(rule) => Some(rule),
            _ => None,
        }
    }
}

/// A cosmetic-filter domain, optionally preceded by a negation marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    /// The semantic domain text and its optional lexical state.
    pub value: Value<String>,
    /// Whether this is an exception domain.
    pub exception: bool,
}

impl Domain {
    /// Creates a normal, non-exception domain.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: Value::new(value.into()),
            exception: false,
        }
    }

    /// Sets whether this is an exception domain.
    #[must_use]
    pub const fn with_exception(mut self, exception: bool) -> Self {
        self.exception = exception;
        self
    }
}

/// The separator lexically used between domains.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum DomainListSeparator {
    /// A comma separator.
    #[default]
    Comma,
    /// A pipe separator.
    Pipe,
}

impl DomainListSeparator {
    /// Returns the separator's exact spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Comma => ",",
            Self::Pipe => "|",
        }
    }
}

/// Stable discriminator for independently parsed list nodes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ListNodeType {
    /// Unknown/custom list.
    Unknown,
    /// Application-name list.
    AppList,
    /// Domain list.
    DomainList,
    /// HTTP method list.
    MethodList,
    /// Stealth-option list.
    StealthOptionList,
}

/// Stable discriminator for independently parsed list items.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ListItemNodeType {
    /// Unknown/custom list item.
    Unknown,
    /// Application-name item.
    App,
    /// Domain item.
    Domain,
    /// HTTP method item.
    Method,
    /// Stealth-option item.
    StealthOption,
}

/// One application name in an app-list modifier value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct App {
    /// Semantic application name and lexical state.
    pub value: Value<String>,
    /// Whether the item is negated.
    pub exception: bool,
}

impl App {
    /// Creates an application item.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: Value::new(value),
            exception: false,
        }
    }

    /// Marks this item as negated.
    #[must_use]
    pub const fn with_exception(mut self, exception: bool) -> Self {
        self.exception = exception;
        self
    }
}

/// An ordered pipe-separated application list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppList {
    /// Ordered application items.
    pub children: Vec<App>,
    /// Complete source range.
    pub span: Option<SourceSpan>,
    /// Exact list lexeme.
    pub raw: Option<String>,
}

impl AppList {
    /// Creates an application list.
    #[must_use]
    pub const fn new(children: Vec<App>) -> Self {
        Self {
            children,
            span: None,
            raw: None,
        }
    }
}

/// One HTTP method in a method-list modifier value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Method {
    /// Semantic method name and lexical state.
    pub value: Value<String>,
    /// Whether the item is negated.
    pub exception: bool,
}

impl Method {
    /// Creates a method item.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: Value::new(value),
            exception: false,
        }
    }

    /// Marks this item as negated.
    #[must_use]
    pub const fn with_exception(mut self, exception: bool) -> Self {
        self.exception = exception;
        self
    }
}

/// An ordered pipe-separated HTTP method list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MethodList {
    /// Ordered method items.
    pub children: Vec<Method>,
    /// Complete source range.
    pub span: Option<SourceSpan>,
    /// Exact list lexeme.
    pub raw: Option<String>,
}

impl MethodList {
    /// Creates a method list.
    #[must_use]
    pub const fn new(children: Vec<Method>) -> Self {
        Self {
            children,
            span: None,
            raw: None,
        }
    }
}

/// One AdGuard stealth option.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOption {
    /// Semantic option name and lexical state.
    pub value: Value<String>,
    /// Whether the item is negated.
    pub exception: bool,
}

impl StealthOption {
    /// Creates a stealth option.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: Value::new(value),
            exception: false,
        }
    }

    /// Marks this item as negated.
    #[must_use]
    pub const fn with_exception(mut self, exception: bool) -> Self {
        self.exception = exception;
        self
    }
}

/// An ordered pipe-separated stealth-option list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StealthOptionList {
    /// Ordered option items.
    pub children: Vec<StealthOption>,
    /// Complete source range.
    pub span: Option<SourceSpan>,
    /// Exact list lexeme.
    pub raw: Option<String>,
}

impl StealthOptionList {
    /// Creates a stealth-option list.
    #[must_use]
    pub const fn new(children: Vec<StealthOption>) -> Self {
        Self {
            children,
            span: None,
            raw: None,
        }
    }
}

/// A homogeneous, ordered list of cosmetic-filter domains.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainList {
    /// Ordered domain entries.
    pub children: Vec<Domain>,
    /// The separator used throughout the list.
    pub separator: DomainListSeparator,
    /// The complete list source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact list lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl DomainList {
    /// Creates a domain list with the selected separator.
    #[must_use]
    pub const fn new(separator: DomainListSeparator, children: Vec<Domain>) -> Self {
        Self {
            children,
            separator,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete list source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds an exact list lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// One named rule modifier and its optional value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Modifier {
    /// The modifier name.
    pub name: Value<String>,
    /// The optional modifier value.
    pub value: Option<Value<String>>,
    /// Whether this modifier is an exception modifier.
    pub exception: bool,
    /// The complete modifier source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact modifier lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl Modifier {
    /// Creates a valueless modifier.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: Value::new(name.into()),
            value: None,
            exception: false,
            span: None,
            raw: None,
        }
    }

    /// Adds a semantic modifier value.
    #[must_use]
    pub fn with_value(mut self, value: impl Into<String>) -> Self {
        self.value = Some(Value::new(value.into()));
        self
    }

    /// Sets whether this is an exception modifier.
    #[must_use]
    pub const fn with_exception(mut self, exception: bool) -> Self {
        self.exception = exception;
        self
    }

    /// Adds the complete modifier source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds an exact modifier lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// An ordered list of rule modifiers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModifierList {
    /// Ordered modifier entries.
    pub children: Vec<Modifier>,
    /// The complete modifier-list source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact modifier-list lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl ModifierList {
    /// Creates a modifier list from ordered entries.
    #[must_use]
    pub const fn new(children: Vec<Modifier>) -> Self {
        Self {
            children,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete modifier-list source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds an exact modifier-list lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// An owned basic network filtering rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicNetworkRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// Whether the leading `@@` exception marker is present.
    pub exception: bool,
    /// The network address pattern.
    pub pattern: Value<String>,
    /// The optional network modifier list.
    pub modifiers: Option<ModifierList>,
}

impl BasicNetworkRule {
    /// Creates a basic network rule from its semantic fields.
    #[must_use]
    pub fn new(
        metadata: RuleMetadata,
        exception: bool,
        pattern: impl Into<String>,
        modifiers: Option<ModifierList>,
    ) -> Self {
        Self {
            metadata,
            exception,
            pattern: Value::new(pattern),
            modifiers,
        }
    }

    /// Returns the network address pattern.
    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern.value
    }

    /// Returns the network modifiers, when present.
    #[must_use]
    pub const fn modifiers(&self) -> Option<&ModifierList> {
        self.modifiers.as_ref()
    }
}

/// An ordered list of hosts-rule hostnames.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostnameList {
    /// Ordered hostname entries.
    pub children: Vec<Value<String>>,
    /// The complete hostname-list source range, when retained.
    pub span: Option<SourceSpan>,
    /// The exact hostname-list lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl HostnameList {
    /// Creates a hostname list from ordered entries.
    #[must_use]
    pub const fn new(children: Vec<Value<String>>) -> Self {
        Self {
            children,
            span: None,
            raw: None,
        }
    }

    /// Returns the ordered hostname values.
    #[must_use]
    pub fn hostnames(&self) -> &[Value<String>] {
        &self.children
    }

    /// Returns whether the list contains no hostname values.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.children.is_empty()
    }

    /// Adds the complete hostname-list source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds an exact hostname-list lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// An owned hosts-file-style network rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// The address placed before the hostnames.
    pub ip: Value<String>,
    /// The ordered hostnames mapped to this address.
    pub hostnames: HostnameList,
    /// Optional inline comment text without its `#` marker.
    pub comment: Option<Value<String>>,
}

impl HostRule {
    /// Creates a hosts-file-style rule from semantic fields.
    #[must_use]
    pub fn new(
        metadata: RuleMetadata,
        ip: impl Into<String>,
        hostnames: HostnameList,
        comment: Option<Value<String>>,
    ) -> Self {
        Self {
            metadata,
            ip: Value::new(ip),
            hostnames,
            comment,
        }
    }

    /// Returns the configured IP address.
    #[must_use]
    pub fn ip(&self) -> &str {
        &self.ip.value
    }

    /// Returns the ordered hostnames.
    #[must_use]
    pub const fn hostnames(&self) -> &HostnameList {
        &self.hostnames
    }

    /// Returns the optional inline comment text.
    #[must_use]
    pub fn comment(&self) -> Option<&str> {
        self.comment.as_ref().map(|comment| comment.value.as_str())
    }
}

/// The currently implemented network-rule AST variants.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkRule {
    /// A basic blocking or exception network rule.
    Basic(BasicNetworkRule),
    /// A hosts-file-style mapping rule.
    Host(HostRule),
}

impl NetworkRule {
    /// Returns this network rule's shared metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        match self {
            Self::Basic(rule) => &rule.metadata,
            Self::Host(rule) => &rule.metadata,
        }
    }

    /// Returns mutable shared metadata.
    #[must_use]
    pub const fn metadata_mut(&mut self) -> &mut RuleMetadata {
        match self {
            Self::Basic(rule) => &mut rule.metadata,
            Self::Host(rule) => &mut rule.metadata,
        }
    }

    /// Returns the basic rule when this is a basic network rule.
    #[must_use]
    pub const fn as_basic(&self) -> Option<&BasicNetworkRule> {
        match self {
            Self::Basic(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the host rule when this is a hosts-file-style rule.
    #[must_use]
    pub const fn as_host(&self) -> Option<&HostRule> {
        match self {
            Self::Host(rule) => Some(rule),
            _ => None,
        }
    }
}

/// Semantic cosmetic-rule separator spellings.
///
/// AdGuard CSS injection and Adblock Plus snippets intentionally have
/// distinct variants even though both are spelled `#$#`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CosmeticRuleSeparator {
    /// Common element-hiding separator (`##`).
    ElementHiding,
    /// Common element-hiding exception separator (`#@#`).
    ElementHidingException,
    /// Extended CSS element-hiding separator (`#?#`).
    ExtendedCssElementHiding,
    /// Extended CSS element-hiding exception separator (`#@?#`).
    ExtendedCssElementHidingException,
    /// AdGuard extended CSS element-hiding separator (`#$?#`).
    AdGuardExtendedCssInjection,
    /// AdGuard extended CSS element-hiding exception separator (`#@$?#`).
    AdGuardExtendedCssInjectionException,
    /// AdGuard CSS injection separator (`#$#`).
    AdGuardCssInjection,
    /// AdGuard CSS injection exception separator (`#@$#`).
    AdGuardCssInjectionException,
    /// AdGuard scriptlet injection separator (`#%#`).
    AdGuardScriptletInjection,
    /// AdGuard scriptlet injection exception separator (`#@%#`).
    AdGuardScriptletInjectionException,
    /// Adblock Plus snippet separator (`#$#`).
    AdblockPlusSnippet,
    /// Adblock Plus snippet exception separator (`#@$#`).
    AdblockPlusSnippetException,
    /// HTML filtering separator (`$$`).
    HtmlFiltering,
    /// HTML filtering exception separator (`$@$`).
    HtmlFilteringException,
}

#[allow(non_upper_case_globals)]
impl CosmeticRuleSeparator {
    /// Concise alias for extended CSS element hiding.
    pub const ExtendedCss: Self = Self::ExtendedCssElementHiding;
    /// Concise alias for extended CSS exceptions.
    pub const ExtendedCssException: Self = Self::ExtendedCssElementHidingException;
    /// Concise alias for AdGuard CSS injection.
    pub const CssInjection: Self = Self::AdGuardCssInjection;
    /// Concise alias for AdGuard CSS injection exceptions.
    pub const CssInjectionException: Self = Self::AdGuardCssInjectionException;
    /// Concise alias for AdGuard scriptlet injection.
    pub const ScriptletInjection: Self = Self::AdGuardScriptletInjection;
    /// Concise alias for AdGuard scriptlet exceptions.
    pub const ScriptletInjectionException: Self = Self::AdGuardScriptletInjectionException;
    /// Abbreviation alias for Adblock Plus snippets.
    pub const AbpSnippet: Self = Self::AdblockPlusSnippet;
    /// Abbreviation alias for Adblock Plus snippet exceptions.
    pub const AbpSnippetException: Self = Self::AdblockPlusSnippetException;
    /// Concise alias for extended CSS injection.
    pub const ExtendedCssInjection: Self = Self::AdGuardExtendedCssInjection;
    /// Concise alias for extended CSS injection exceptions.
    pub const ExtendedCssInjectionException: Self = Self::AdGuardExtendedCssInjectionException;

    /// Returns this separator's exact lexical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElementHiding => "##",
            Self::ElementHidingException => "#@#",
            Self::ExtendedCssElementHiding => "#?#",
            Self::ExtendedCssElementHidingException => "#@?#",
            Self::AdGuardExtendedCssInjection => "#$?#",
            Self::AdGuardExtendedCssInjectionException => "#@$?#",
            Self::AdGuardCssInjection | Self::AdblockPlusSnippet => "#$#",
            Self::AdGuardCssInjectionException | Self::AdblockPlusSnippetException => "#@$#",
            Self::AdGuardScriptletInjection => "#%#",
            Self::AdGuardScriptletInjectionException => "#@%#",
            Self::HtmlFiltering => "$$",
            Self::HtmlFilteringException => "$@$",
        }
    }
}

/// Ordered scriptlet calls making up a scriptlet rule body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptletInjectionRuleBody {
    /// Ordered scriptlet calls; the first parameter of each call is its name.
    pub children: Vec<ParameterList>,
    /// The complete body source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact scriptlet-body lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl ScriptletInjectionRuleBody {
    /// Creates a scriptlet body.
    #[must_use]
    pub const fn new(children: Vec<ParameterList>) -> Self {
        Self {
            children,
            span: None,
            raw: None,
        }
    }

    /// Returns the ordered scriptlet calls.
    #[must_use]
    pub fn calls(&self) -> &[ParameterList] {
        &self.children
    }

    /// Returns the first scriptlet name, if the body has a first call and name.
    #[must_use]
    pub fn first_name(&self) -> Option<&ScriptletArgument> {
        self.children
            .first()
            .and_then(|call| call.children.first())
            .and_then(|parameter| match parameter {
                Parameter::Value(argument) => Some(argument),
                Parameter::Empty { .. } => None,
            })
    }

    /// Adds the complete body source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds an exact body lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// A cosmetic scriptlet-injection rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptletInjectionRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// Rule modifiers, when present.
    pub modifiers: Option<ModifierList>,
    /// Cosmetic domains; an empty list means no domain restriction.
    pub domains: DomainList,
    /// The semantic and exact cosmetic-rule separator.
    pub separator: Value<CosmeticRuleSeparator>,
    /// Whether this is an exception rule.
    pub exception: bool,
    /// The scriptlet invocation body.
    pub body: ScriptletInjectionRuleBody,
}

impl ScriptletInjectionRule {
    /// Returns the rule metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    /// Returns the optional modifier list.
    #[must_use]
    pub const fn modifiers(&self) -> Option<&ModifierList> {
        self.modifiers.as_ref()
    }

    /// Returns the domain list.
    #[must_use]
    pub const fn domains(&self) -> &DomainList {
        &self.domains
    }

    /// Returns the scriptlet body.
    #[must_use]
    pub const fn body(&self) -> &ScriptletInjectionRuleBody {
        &self.body
    }
}

/// The raw selector body of an element-hiding cosmetic rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElementHidingRuleBody {
    /// The semantic selector, retained as raw text in this slice.
    pub selector: Value<String>,
    /// The complete body range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact body lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl ElementHidingRuleBody {
    /// Creates an element-hiding body from a semantic selector.
    #[must_use]
    pub fn new(selector: impl Into<String>) -> Self {
        Self {
            selector: Value::new(selector),
            span: None,
            raw: None,
        }
    }

    /// Returns the semantic selector.
    #[must_use]
    pub fn selector(&self) -> &str {
        &self.selector.value
    }

    /// Adds the complete body range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact body lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// A cosmetic element-hiding rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElementHidingRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// Rule modifiers, when present.
    pub modifiers: Option<ModifierList>,
    /// Cosmetic domains; an empty list means no domain restriction.
    pub domains: DomainList,
    /// The semantic and exact cosmetic-rule separator.
    pub separator: Value<CosmeticRuleSeparator>,
    /// Whether this is an exception rule.
    pub exception: bool,
    /// The element-hiding selector.
    pub body: ElementHidingRuleBody,
}

impl ElementHidingRule {
    /// Returns the rule metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    /// Returns the optional modifier list.
    #[must_use]
    pub const fn modifiers(&self) -> Option<&ModifierList> {
        self.modifiers.as_ref()
    }

    /// Returns the domain list.
    #[must_use]
    pub const fn domains(&self) -> &DomainList {
        &self.domains
    }

    /// Returns the element-hiding body.
    #[must_use]
    pub const fn body(&self) -> &ElementHidingRuleBody {
        &self.body
    }
}

/// The structured semantic body of a CSS-injection rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CssInjectionRuleBody {
    /// Optional `@media` query text.
    pub media_query: Option<Value<String>>,
    /// The semantic selector text.
    pub selector: Value<String>,
    /// Semantic declaration text, or empty text for a removal action.
    pub declarations: Value<String>,
    /// Whether the body uses the special removal action.
    pub remove: bool,
    /// The complete body range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact body lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl CssInjectionRuleBody {
    /// Creates a CSS-injection body from semantic components.
    #[must_use]
    pub fn new(
        media_query: Option<String>,
        selector: impl Into<String>,
        declarations: impl Into<String>,
        remove: bool,
    ) -> Self {
        Self {
            media_query: media_query.map(Value::new),
            selector: Value::new(selector),
            declarations: Value::new(declarations),
            remove,
            span: None,
            raw: None,
        }
    }

    /// Returns the optional media query.
    #[must_use]
    pub fn media_query(&self) -> Option<&str> {
        self.media_query.as_ref().map(|value| value.value.as_str())
    }

    /// Returns the selector.
    #[must_use]
    pub fn selector(&self) -> &str {
        &self.selector.value
    }

    /// Returns the declarations.
    #[must_use]
    pub fn declarations(&self) -> &str {
        &self.declarations.value
    }

    /// Adds the complete body range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact body lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// A cosmetic CSS-injection rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CssInjectionRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// Rule modifiers, when present.
    pub modifiers: Option<ModifierList>,
    /// Cosmetic domains; an empty list means no domain restriction.
    pub domains: DomainList,
    /// The semantic and exact cosmetic-rule separator.
    pub separator: Value<CosmeticRuleSeparator>,
    /// Whether this is an exception rule.
    pub exception: bool,
    /// The structured CSS body.
    pub body: CssInjectionRuleBody,
}

impl CssInjectionRule {
    /// Returns the rule metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    /// Returns the optional modifier list.
    #[must_use]
    pub const fn modifiers(&self) -> Option<&ModifierList> {
        self.modifiers.as_ref()
    }

    /// Returns the domain list.
    #[must_use]
    pub const fn domains(&self) -> &DomainList {
        &self.domains
    }

    /// Returns the structured CSS body.
    #[must_use]
    pub const fn body(&self) -> &CssInjectionRuleBody {
        &self.body
    }
}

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

/// The retained selector body of an HTML-filtering rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtmlFilteringRuleBody {
    /// The retained selector text from the rule body.
    ///
    /// This is the generation source when [`Self::parsed_selector`] is `None`.
    /// When structured parsing is present, this field remains a compatibility
    /// snapshot and the structured selector is authoritative.
    pub selector: Value<String>,
    /// The authoritative structured selector after opt-in HTML-body parsing.
    pub parsed_selector: Option<SelectorList>,
    /// The complete body range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact body lexeme, when raw preservation was requested.
    pub raw: Option<String>,
}

impl HtmlFilteringRuleBody {
    /// Creates an HTML-filtering body from a semantic selector.
    #[must_use]
    pub fn new(selector: impl Into<String>) -> Self {
        Self {
            selector: Value::new(selector),
            parsed_selector: None,
            span: None,
            raw: None,
        }
    }

    /// Returns the retained semantic HTML selector.
    #[must_use]
    pub fn selector(&self) -> &str {
        &self.selector.value
    }

    /// Returns the structured selector, when opted-in parsing was performed.
    #[must_use]
    pub const fn parsed_selector(&self) -> Option<&SelectorList> {
        self.parsed_selector.as_ref()
    }

    /// Adds the complete body range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds the exact body lexeme.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

/// A cosmetic HTML-filtering rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtmlFilteringRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// Rule modifiers, when present.
    pub modifiers: Option<ModifierList>,
    /// Cosmetic domains; an empty list means no domain restriction.
    pub domains: DomainList,
    /// The semantic and exact cosmetic-rule separator.
    pub separator: Value<CosmeticRuleSeparator>,
    /// Whether this is an exception rule.
    pub exception: bool,
    /// The retained and optionally structured HTML selector body.
    pub body: HtmlFilteringRuleBody,
}

impl HtmlFilteringRule {
    /// Returns the rule metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    /// Returns the optional modifier list.
    #[must_use]
    pub const fn modifiers(&self) -> Option<&ModifierList> {
        self.modifiers.as_ref()
    }

    /// Returns the domain list.
    #[must_use]
    pub const fn domains(&self) -> &DomainList {
        &self.domains
    }

    /// Returns the retained and optionally structured body.
    #[must_use]
    pub const fn body(&self) -> &HtmlFilteringRuleBody {
        &self.body
    }
}

/// A cosmetic raw JavaScript-injection rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsInjectionRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// Rule modifiers, when present.
    pub modifiers: Option<ModifierList>,
    /// Cosmetic domains; an empty list means no domain restriction.
    pub domains: DomainList,
    /// The semantic and exact cosmetic-rule separator.
    pub separator: Value<CosmeticRuleSeparator>,
    /// Whether this is an exception rule.
    pub exception: bool,
    /// The raw JavaScript body and its optional lexical state.
    pub body: Value<String>,
}

impl JsInjectionRule {
    /// Returns the rule metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        &self.metadata
    }

    /// Returns the optional modifier list.
    #[must_use]
    pub const fn modifiers(&self) -> Option<&ModifierList> {
        self.modifiers.as_ref()
    }

    /// Returns the domain list.
    #[must_use]
    pub const fn domains(&self) -> &DomainList {
        &self.domains
    }

    /// Returns the raw JavaScript body.
    #[must_use]
    pub const fn body(&self) -> &Value<String> {
        &self.body
    }
}

/// The currently implemented cosmetic-rule AST variants.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CosmeticRule {
    /// A common, extended, or AdGuard element-hiding rule.
    ElementHiding(ElementHidingRule),
    /// A structured CSS-injection rule.
    CssInjection(CssInjectionRule),
    /// A raw HTML-filtering rule.
    HtmlFiltering(HtmlFilteringRule),
    /// A raw JavaScript-injection rule.
    JsInjection(JsInjectionRule),
    /// A scriptlet-injection cosmetic rule.
    Scriptlet(ScriptletInjectionRule),
}

impl CosmeticRule {
    /// Returns this cosmetic rule's shared metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        match self {
            Self::ElementHiding(rule) => &rule.metadata,
            Self::CssInjection(rule) => &rule.metadata,
            Self::HtmlFiltering(rule) => &rule.metadata,
            Self::JsInjection(rule) => &rule.metadata,
            Self::Scriptlet(rule) => &rule.metadata,
        }
    }

    /// Returns the element-hiding rule for this variant.
    #[must_use]
    pub const fn as_element_hiding(&self) -> Option<&ElementHidingRule> {
        match self {
            Self::ElementHiding(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the CSS-injection rule for this variant.
    #[must_use]
    pub const fn as_css_injection(&self) -> Option<&CssInjectionRule> {
        match self {
            Self::CssInjection(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the HTML-filtering rule for this variant.
    #[must_use]
    pub const fn as_html_filtering(&self) -> Option<&HtmlFilteringRule> {
        match self {
            Self::HtmlFiltering(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the JavaScript-injection rule for this variant.
    #[must_use]
    pub const fn as_js_injection(&self) -> Option<&JsInjectionRule> {
        match self {
            Self::JsInjection(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the scriptlet rule when this value is a scriptlet rule.
    #[must_use]
    pub const fn as_scriptlet(&self) -> Option<&ScriptletInjectionRule> {
        match self {
            Self::Scriptlet(rule) => Some(rule),
            _ => None,
        }
    }
}

/// An empty rule line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmptyRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
}

impl EmptyRule {
    /// Creates an empty rule with shared metadata.
    #[must_use]
    pub const fn new(metadata: RuleMetadata) -> Self {
        Self { metadata }
    }
}

/// A recognized rule retained verbatim when semantic parsing was skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// The original rule text.
    pub raw: String,
    /// The structural category detected before parsing was skipped.
    pub kind: RuleCategory,
}

impl RawRule {
    /// Creates an intentionally unparsed rule.
    #[must_use]
    pub fn new(metadata: RuleMetadata, raw: impl Into<String>, kind: RuleCategory) -> Self {
        Self {
            metadata,
            raw: raw.into(),
            kind,
        }
    }
}

/// An invalid rule retained by tolerant parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidRule {
    /// Shared syntax, location, and raw-source metadata.
    pub metadata: RuleMetadata,
    /// The original invalid rule text, owned by this node.
    pub text: String,
    /// An owned copy of the typed parse error that rejected the rule.
    pub error: ParseError,
}

impl InvalidRule {
    /// Creates an invalid rule with an owned parse error.
    #[must_use]
    pub fn new(metadata: RuleMetadata, text: impl Into<String>, error: ParseError) -> Self {
        Self {
            metadata,
            text: text.into(),
            error,
        }
    }
}

/// A parsed rule.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
#[non_exhaustive]
pub enum Rule {
    /// An empty rule line.
    Empty(EmptyRule),
    /// An invalid rule retained by tolerant parsing.
    Invalid(InvalidRule),
    /// A recognized rule intentionally retained without semantic parsing.
    Raw(RawRule),
    /// A cosmetic filtering rule.
    Cosmetic(CosmeticRule),
    /// A comment rule.
    Comment(CommentRule),
    /// A network filtering or hosts-style rule.
    Network(NetworkRule),
}

impl Rule {
    /// Returns this rule's syntax.
    #[must_use]
    pub const fn syntax(&self) -> AdblockSyntax {
        self.metadata().syntax
    }

    /// Returns the products represented by this rule's syntax.
    #[must_use]
    pub const fn syntax_flags(&self) -> SyntaxFlags {
        self.metadata().syntax_flags
    }

    /// Returns this rule's semantic category.
    #[must_use]
    pub const fn category(&self) -> RuleCategory {
        match self {
            Self::Empty(_) => RuleCategory::Empty,
            Self::Invalid(_) => RuleCategory::Invalid,
            Self::Raw(_) => RuleCategory::Raw,
            Self::Cosmetic(_) => RuleCategory::Cosmetic,
            Self::Comment(_) => RuleCategory::Comment,
            Self::Network(_) => RuleCategory::Network,
        }
    }

    /// Returns the complete source range when retained.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.metadata().span
    }

    /// Returns the retained source line ending.
    #[must_use]
    pub const fn newline(&self) -> Option<NewLine> {
        self.metadata().newline
    }

    /// Returns exact source text when retained.
    #[must_use]
    pub const fn raw_source(&self) -> Option<&RawSource> {
        self.metadata().raw.as_ref()
    }

    /// Returns exact source text when retained.
    #[must_use]
    pub const fn raw_rule(&self) -> Option<&RawSource> {
        self.raw_source()
    }

    /// Returns the rule's shared metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RuleMetadata {
        match self {
            Self::Empty(rule) => &rule.metadata,
            Self::Invalid(rule) => &rule.metadata,
            Self::Raw(rule) => &rule.metadata,
            Self::Cosmetic(rule) => rule.metadata(),
            Self::Comment(rule) => rule.metadata(),
            Self::Network(rule) => rule.metadata(),
        }
    }

    /// Returns mutable shared metadata for parser and AST utility updates.
    #[must_use]
    pub const fn metadata_mut(&mut self) -> &mut RuleMetadata {
        match self {
            Self::Empty(rule) => &mut rule.metadata,
            Self::Invalid(rule) => &mut rule.metadata,
            Self::Raw(rule) => &mut rule.metadata,
            Self::Cosmetic(rule) => match rule {
                CosmeticRule::ElementHiding(rule) => &mut rule.metadata,
                CosmeticRule::CssInjection(rule) => &mut rule.metadata,
                CosmeticRule::HtmlFiltering(rule) => &mut rule.metadata,
                CosmeticRule::JsInjection(rule) => &mut rule.metadata,
                CosmeticRule::Scriptlet(rule) => &mut rule.metadata,
            },
            Self::Comment(rule) => match rule {
                CommentRule::Simple(rule) => &mut rule.metadata,
                CommentRule::Metadata(rule) => &mut rule.metadata,
                CommentRule::PreProcessor(rule) => &mut rule.metadata,
                CommentRule::Config(rule) => &mut rule.metadata,
                CommentRule::Hint(rule) => &mut rule.metadata,
                CommentRule::Agent(rule) => &mut rule.metadata,
            },
            Self::Network(rule) => rule.metadata_mut(),
        }
    }

    /// Returns an empty rule for convenient type-specific inspection.
    #[must_use]
    pub const fn as_empty(&self) -> Option<&EmptyRule> {
        match self {
            Self::Empty(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns an invalid rule for convenient type-specific inspection.
    #[must_use]
    pub const fn as_invalid(&self) -> Option<&InvalidRule> {
        match self {
            Self::Invalid(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns a raw rule for convenient type-specific inspection.
    #[must_use]
    pub const fn as_raw(&self) -> Option<&RawRule> {
        match self {
            Self::Raw(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns a cosmetic rule for convenient type-specific inspection.
    #[must_use]
    pub const fn as_cosmetic(&self) -> Option<&CosmeticRule> {
        match self {
            Self::Cosmetic(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns a comment rule for convenient type-specific inspection.
    #[must_use]
    pub const fn as_comment(&self) -> Option<&CommentRule> {
        match self {
            Self::Comment(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns a network rule for convenient type-specific inspection.
    #[must_use]
    pub const fn as_network(&self) -> Option<&NetworkRule> {
        match self {
            Self::Network(rule) => Some(rule),
            _ => None,
        }
    }

    /// Returns the stable v5-style discriminator for this rule.
    #[must_use]
    pub const fn node_type(&self) -> NodeType {
        match self {
            Self::Empty(_) => NodeType::EmptyRule,
            Self::Invalid(_) => NodeType::InvalidRule,
            Self::Raw(_) => NodeType::RawRule,
            Self::Comment(CommentRule::Simple(_)) => NodeType::CommentRule,
            Self::Comment(CommentRule::Metadata(_)) => NodeType::MetadataCommentRule,
            Self::Comment(CommentRule::PreProcessor(_)) => NodeType::PreProcessorCommentRule,
            Self::Comment(CommentRule::Config(_)) => NodeType::ConfigCommentRule,
            Self::Comment(CommentRule::Hint(_)) => NodeType::HintCommentRule,
            Self::Comment(CommentRule::Agent(_)) => NodeType::AgentCommentRule,
            Self::Cosmetic(CosmeticRule::ElementHiding(_)) => NodeType::ElementHidingRule,
            Self::Cosmetic(CosmeticRule::CssInjection(_)) => NodeType::CssInjectionRule,
            Self::Cosmetic(CosmeticRule::HtmlFiltering(_)) => NodeType::HtmlFilteringRule,
            Self::Cosmetic(CosmeticRule::JsInjection(_)) => NodeType::JsInjectionRule,
            Self::Cosmetic(CosmeticRule::Scriptlet(_)) => NodeType::ScriptletInjectionRule,
            Self::Network(NetworkRule::Basic(_)) => NodeType::NetworkRule,
            Self::Network(NetworkRule::Host(_)) => NodeType::HostRule,
        }
    }
}

/// An owned filter list represented by its ordered rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterList {
    /// Ordered rules in the filter list.
    pub children: Vec<Rule>,
    /// The complete filter-list source range, when locations were requested.
    pub span: Option<SourceSpan>,
    /// The exact complete filter-list text, when raw preservation was requested.
    pub raw: Option<String>,
}

impl FilterList {
    /// Creates an owned filter list from ordered rules.
    #[must_use]
    pub const fn new(rules: Vec<Rule>) -> Self {
        Self {
            children: rules,
            span: None,
            raw: None,
        }
    }

    /// Adds the complete filter-list source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Adds exact complete filter-list text.
    #[must_use]
    pub fn with_raw(mut self, raw: impl Into<String>) -> Self {
        self.raw = Some(raw.into());
        self
    }
}

impl<T: 'static> AstNode for Value<T> {
    fn node_type(&self) -> NodeType {
        if TypeId::of::<T>() == TypeId::of::<SelectorCombinator>() {
            NodeType::SelectorCombinator
        } else {
            NodeType::Value
        }
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for Raw {
    fn node_type(&self) -> NodeType {
        NodeType::Raw
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ScriptletArgument {
    fn node_type(&self) -> NodeType {
        NodeType::Parameter
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for Parameter {
    fn node_type(&self) -> NodeType {
        NodeType::Parameter
    }

    fn span(&self) -> Option<SourceSpan> {
        match self {
            Self::Empty { span, .. } => *span,
            Self::Value(argument) => argument.span,
        }
    }

    fn raw_text(&self) -> Option<&str> {
        match self {
            Self::Empty { .. } => None,
            Self::Value(argument) => argument.raw.as_deref(),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ParameterList {
    fn node_type(&self) -> NodeType {
        NodeType::ParameterList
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

impl AstNode for ConfigNode {
    fn node_type(&self) -> NodeType {
        NodeType::ConfigNode
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        vec![&self.key, &self.value]
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ConfigValue {
    fn node_type(&self) -> NodeType {
        NodeType::ConfigValue
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        match &self.kind {
            ConfigValueKind::Object(nodes) => {
                nodes.iter().map(|node| node as &dyn AstNode).collect()
            }
            ConfigValueKind::Array(values) => {
                values.iter().map(|value| value as &dyn AstNode).collect()
            }
            _ => Vec::new(),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for Hint {
    fn node_type(&self) -> NodeType {
        NodeType::Hint
    }

    fn span(&self) -> Option<SourceSpan> {
        self.name
            .span
            .or_else(|| self.params.as_ref().and_then(|parameters| parameters.span))
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.name];
        if let Some(parameters) = &self.params {
            children.push(parameters);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for Agent {
    fn node_type(&self) -> NodeType {
        NodeType::Agent
    }

    fn span(&self) -> Option<SourceSpan> {
        enclosing_span([
            self.adblock.span,
            self.version.as_ref().and_then(|value| value.span),
        ])
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.adblock];
        if let Some(version) = &self.version {
            children.push(version);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for DomainList {
    fn node_type(&self) -> NodeType {
        NodeType::DomainList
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

impl AstNode for ModifierList {
    fn node_type(&self) -> NodeType {
        NodeType::ModifierList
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

impl AstNode for HostnameList {
    fn node_type(&self) -> NodeType {
        NodeType::HostnameList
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

impl AstNode for Domain {
    fn node_type(&self) -> NodeType {
        NodeType::Domain
    }

    fn span(&self) -> Option<SourceSpan> {
        self.value.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.value.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        vec![&self.value]
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

macro_rules! impl_list_item_node {
    ($item:ty, $node_type:expr) => {
        impl AstNode for $item {
            fn node_type(&self) -> NodeType {
                $node_type
            }

            fn span(&self) -> Option<SourceSpan> {
                self.value.span
            }

            fn raw_text(&self) -> Option<&str> {
                self.value.raw.as_deref()
            }

            fn children(&self) -> Vec<&dyn AstNode> {
                vec![&self.value]
            }

            fn as_any(&self) -> &dyn Any {
                self
            }
        }
    };
}

impl_list_item_node!(App, NodeType::App);
impl_list_item_node!(Method, NodeType::Method);
impl_list_item_node!(StealthOption, NodeType::StealthOption);

macro_rules! impl_typed_list_node {
    ($list:ty, $node_type:expr) => {
        impl AstNode for $list {
            fn node_type(&self) -> NodeType {
                $node_type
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
    };
}

impl_typed_list_node!(AppList, NodeType::AppList);
impl_typed_list_node!(MethodList, NodeType::MethodList);
impl_typed_list_node!(StealthOptionList, NodeType::StealthOptionList);

impl AstNode for Modifier {
    fn node_type(&self) -> NodeType {
        NodeType::Modifier
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.name];
        if let Some(value) = &self.value {
            children.push(value);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for BasicNetworkRule {
    fn node_type(&self) -> NodeType {
        NodeType::NetworkRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.pattern];
        if let Some(modifiers) = &self.modifiers {
            children.push(modifiers);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for HostRule {
    fn node_type(&self) -> NodeType {
        NodeType::HostRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.ip, &self.hostnames];
        if let Some(comment) = &self.comment {
            children.push(comment);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for NetworkRule {
    fn node_type(&self) -> NodeType {
        match self {
            Self::Basic(_) => NodeType::NetworkRule,
            Self::Host(_) => NodeType::HostRule,
        }
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata().span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata().raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        match self {
            Self::Basic(rule) => rule.children(),
            Self::Host(rule) => rule.children(),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

macro_rules! impl_cosmetic_rule_node {
    ($node:ty, $node_type:expr) => {
        impl AstNode for $node {
            fn node_type(&self) -> NodeType {
                $node_type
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
    };
}

impl_cosmetic_rule_node!(ElementHidingRule, NodeType::ElementHidingRule);
impl_cosmetic_rule_node!(CssInjectionRule, NodeType::CssInjectionRule);
impl_cosmetic_rule_node!(HtmlFilteringRule, NodeType::HtmlFilteringRule);
impl_cosmetic_rule_node!(JsInjectionRule, NodeType::JsInjectionRule);
impl_cosmetic_rule_node!(ScriptletInjectionRule, NodeType::ScriptletInjectionRule);

impl AstNode for ElementHidingRuleBody {
    fn node_type(&self) -> NodeType {
        NodeType::ElementHidingRuleBody
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        vec![&self.selector]
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for CssInjectionRuleBody {
    fn node_type(&self) -> NodeType {
        NodeType::CssInjectionRuleBody
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children = Vec::with_capacity(3);
        if let Some(media) = &self.media_query {
            children.push(media as &dyn AstNode);
        }
        children.push(&self.selector);
        children.push(&self.declarations);
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ScriptletInjectionRuleBody {
    fn node_type(&self) -> NodeType {
        NodeType::ScriptletInjectionRuleBody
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

impl AstNode for HtmlFilteringRuleBody {
    fn node_type(&self) -> NodeType {
        NodeType::HtmlFilteringRuleBody
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.selector];
        if let Some(parsed) = &self.parsed_selector {
            children.push(parsed);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for CosmeticRule {
    fn node_type(&self) -> NodeType {
        match self {
            Self::ElementHiding(_) => NodeType::ElementHidingRule,
            Self::CssInjection(_) => NodeType::CssInjectionRule,
            Self::HtmlFiltering(_) => NodeType::HtmlFilteringRule,
            Self::JsInjection(_) => NodeType::JsInjectionRule,
            Self::Scriptlet(_) => NodeType::ScriptletInjectionRule,
        }
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata().span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata().raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        match self {
            Self::ElementHiding(rule) => rule.children(),
            Self::CssInjection(rule) => rule.children(),
            Self::HtmlFiltering(rule) => rule.children(),
            Self::JsInjection(rule) => rule.children(),
            Self::Scriptlet(rule) => rule.children(),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for SimpleCommentRule {
    fn node_type(&self) -> NodeType {
        NodeType::CommentRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        vec![&self.marker, &self.text]
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for MetadataCommentRule {
    fn node_type(&self) -> NodeType {
        NodeType::MetadataCommentRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        vec![&self.marker, &self.header, &self.value]
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for PreProcessorCommentRule {
    fn node_type(&self) -> NodeType {
        NodeType::PreProcessorCommentRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.name];
        match &self.params {
            Some(PreProcessorCommentParams::Value(value)) => children.push(value),
            Some(PreProcessorCommentParams::ParameterList(list)) => children.push(list),
            None => {}
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for ConfigCommentRule {
    fn node_type(&self) -> NodeType {
        NodeType::ConfigCommentRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        let mut children: Vec<&dyn AstNode> = vec![&self.marker, &self.command];
        match &self.params {
            Some(ConfigCommentParams::Config(config)) => children.push(config),
            Some(ConfigCommentParams::ParameterList(list)) => children.push(list),
            None => {}
        }
        if let Some(comment) = &self.comment {
            children.push(comment);
        }
        children
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for HintCommentRule {
    fn node_type(&self) -> NodeType {
        NodeType::HintCommentRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        self.hints.iter().map(|hint| hint as &dyn AstNode).collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for AgentCommentRule {
    fn node_type(&self) -> NodeType {
        NodeType::AgentCommentRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        self.agents
            .iter()
            .map(|agent| agent as &dyn AstNode)
            .collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for CommentRule {
    fn node_type(&self) -> NodeType {
        match self {
            Self::Simple(_) => NodeType::CommentRule,
            Self::Metadata(_) => NodeType::MetadataCommentRule,
            Self::PreProcessor(_) => NodeType::PreProcessorCommentRule,
            Self::Config(_) => NodeType::ConfigCommentRule,
            Self::Hint(_) => NodeType::HintCommentRule,
            Self::Agent(_) => NodeType::AgentCommentRule,
        }
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata().span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata().raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        match self {
            Self::Simple(rule) => rule.children(),
            Self::Metadata(rule) => rule.children(),
            Self::PreProcessor(rule) => rule.children(),
            Self::Config(rule) => rule.children(),
            Self::Hint(rule) => rule.children(),
            Self::Agent(rule) => rule.children(),
        }
    }

    fn as_any(&self) -> &dyn Any {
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

impl AstNode for EmptyRule {
    fn node_type(&self) -> NodeType {
        NodeType::EmptyRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        self.metadata.raw.as_ref().map(|raw| raw.text.as_str())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for RawRule {
    fn node_type(&self) -> NodeType {
        NodeType::RawRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        Some(&self.raw)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for InvalidRule {
    fn node_type(&self) -> NodeType {
        NodeType::InvalidRule
    }

    fn span(&self) -> Option<SourceSpan> {
        self.metadata.span
    }

    fn raw_text(&self) -> Option<&str> {
        Some(&self.text)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for Rule {
    fn node_type(&self) -> NodeType {
        self.node_type()
    }

    fn span(&self) -> Option<SourceSpan> {
        self.span()
    }

    fn raw_text(&self) -> Option<&str> {
        match self {
            Self::Raw(rule) => Some(&rule.raw),
            Self::Invalid(rule) => Some(&rule.text),
            _ => self.metadata().raw.as_ref().map(|raw| raw.text.as_str()),
        }
    }

    fn children(&self) -> Vec<&dyn AstNode> {
        match self {
            Self::Empty(_) | Self::Raw(_) | Self::Invalid(_) => Vec::new(),
            Self::Comment(rule) => rule.children(),
            Self::Cosmetic(rule) => rule.children(),
            Self::Network(rule) => rule.children(),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl AstNode for FilterList {
    fn node_type(&self) -> NodeType {
        NodeType::FilterList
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
            .map(|rule| rule as &dyn AstNode)
            .collect()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn enclosing_span<const N: usize>(spans: [Option<SourceSpan>; N]) -> Option<SourceSpan> {
    let mut retained = spans.into_iter().flatten();
    let first = retained.next()?;
    let mut start = first.start();
    let mut end = first.end();
    for span in retained {
        start = start.min(span.start());
        end = end.max(span.end());
    }
    SourceSpan::new(start, end).ok()
}

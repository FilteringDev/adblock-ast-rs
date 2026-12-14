use std::any::{Any, TypeId};
use std::fmt;

use crate::errors::SourceSpanError;

use super::{CosmeticRule, NetworkRule, Rule, SelectorCombinator};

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
    /// Complete structured extended-CSS cosmetic rule.
    ExtendedCssRule,
    /// Structured extended-CSS rule body.
    ExtendedCssRuleBody,
    /// Comma-separated extended-CSS selector list.
    ExtendedCssSelectorList,
    /// One extended-CSS selector branch.
    ExtendedCssSelector,
    /// One procedural extended-CSS operator.
    ExtendedCssOperator,
    /// One procedural extended-CSS action.
    ExtendedCssAction,
    /// One source-aware extended-CSS argument.
    ExtendedCssArgument,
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
            Self::ExtendedCssRule => "ExtendedCssRule",
            Self::ExtendedCssRuleBody => "ExtendedCssRuleBody",
            Self::ExtendedCssSelectorList => "ExtendedCssSelectorList",
            Self::ExtendedCssSelector => "ExtendedCssSelector",
            Self::ExtendedCssOperator => "ExtendedCssOperator",
            Self::ExtendedCssAction => "ExtendedCssAction",
            Self::ExtendedCssArgument => "ExtendedCssArgument",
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
    /// Syntax accepted by Brave.
    pub const BRAVE: Self = Self(1 << 4);
    /// Syntax accepted by Firefox's in-tree ETP engine.
    pub const FIREFOX: Self = Self(1 << 5);
    /// Syntax shared by every supported product.
    pub const ALL: Self = Self(
        Self::ADGUARD.0
            | Self::UBLOCK_ORIGIN.0
            | Self::ADBLOCK_PLUS.0
            | Self::WBLOCK.0
            | Self::BRAVE.0
            | Self::FIREFOX.0,
    );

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
        match self.0 & (Self::ADGUARD.0 | Self::UBLOCK_ORIGIN.0 | Self::ADBLOCK_PLUS.0) {
            0b0001 => Some(AdblockSyntax::AdGuard),
            0b0010 => Some(AdblockSyntax::UBlockOrigin),
            0b0100 => Some(AdblockSyntax::AdblockPlus),
            0b0111 => Some(AdblockSyntax::Common),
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
            AdblockProduct::Brave => Self::BRAVE,
            AdblockProduct::Firefox => Self::FIREFOX,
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
            AdblockSyntax::UBlockOrigin => {
                Self::UBLOCK_ORIGIN | Self::WBLOCK | Self::BRAVE | Self::FIREFOX
            }
            AdblockSyntax::AdblockPlus => {
                Self::ADBLOCK_PLUS | Self::WBLOCK | Self::BRAVE | Self::FIREFOX
            }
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
    /// Brave Browser.
    Brave,
    /// Mozilla Firefox.
    Firefox,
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
            Self::Brave => "Brave",
            Self::Firefox => "Firefox",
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

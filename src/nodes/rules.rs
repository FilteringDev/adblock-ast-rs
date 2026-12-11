use std::any::Any;

use crate::errors::ParseError;

use super::{
    AdblockSyntax, AstNode, CommentRule, CosmeticRule, NetworkRule, NewLine, NodeType, RawSource,
    RuleCategory, RuleMetadata, SourceSpan, SyntaxFlags,
};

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

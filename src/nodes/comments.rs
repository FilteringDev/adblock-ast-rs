use std::any::Any;

use super::{AdblockSyntax, AstNode, NodeType, ParameterList, RuleMetadata, SourceSpan, Value};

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
    /// The typed boolean parameter of `!#safari_advanced`.
    Boolean(Value<bool>),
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
            Some(PreProcessorCommentParams::Boolean(value)) => children.push(value),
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

use std::any::Any;

use super::{AstNode, NodeType, RuleMetadata, SourceSpan, Value};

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

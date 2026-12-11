use std::any::Any;

use super::{
    AstNode, DomainList, ModifierList, NodeType, Parameter, ParameterList, RuleMetadata,
    ScriptletArgument, SelectorList, SourceSpan, Value,
};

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

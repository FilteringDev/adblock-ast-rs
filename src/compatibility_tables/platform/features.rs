use std::fmt;

use crate::compatibility_tables::JsonPathDialect;

use super::*;

/// Semantically distinct rule-family capability.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RuleFamily {
    /// Network filtering rules.
    Network,
    /// Hosts-file network rules.
    Host,
    /// Cosmetic filtering rules.
    Cosmetic,
    /// Element-hiding cosmetic rules.
    ElementHiding,
    /// CSS-injection cosmetic rules.
    CssInjection,
    /// HTML-filtering cosmetic rules.
    HtmlFiltering,
    /// JavaScript-injection cosmetic rules.
    JsInjection,
    /// Comment and metadata-comment syntax.
    Comment,
    /// Scriptlet-injection rule syntax.
    ScriptletInjection,
}

/// Selector grammar used independently of the surrounding rule family.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SelectorDialect {
    /// Product-independent CSS selector syntax.
    CommonCss,
    /// AdGuard extended-selector syntax.
    AdGuard,
    /// uBlock Origin procedural-selector syntax.
    UBlockOrigin,
    /// Adblock Plus selector syntax.
    AdblockPlus,
}

/// Syntax whose execution requires an explicitly trusted context.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrustGatedSyntax {
    /// A scriptlet whose generated metadata requires trust.
    Scriptlet(Box<str>),
    /// Arbitrary JavaScript in an AdGuard-style raw injection body.
    RawJavaScript,
    /// JSONPath assignment in a specific dialect.
    JsonPathAssignment(JsonPathDialect),
    /// A registry-defined trust-gated syntax key.
    Custom(Box<str>),
}

impl TrustGatedSyntax {
    /// Creates a trust-gated scriptlet feature.
    #[must_use]
    pub fn scriptlet(name: impl Into<Box<str>>) -> Self {
        Self::Scriptlet(name.into())
    }

    /// Creates the raw-JavaScript trust feature.
    #[must_use]
    pub const fn raw_javascript() -> Self {
        Self::RawJavaScript
    }

    /// Creates a trust-gated JSONPath assignment feature.
    #[must_use]
    pub const fn json_path_assignment(dialect: JsonPathDialect) -> Self {
        Self::JsonPathAssignment(dialect)
    }

    /// Creates a custom trust-gated feature.
    #[must_use]
    pub fn custom(name: impl Into<Box<str>>) -> Self {
        Self::Custom(name.into())
    }
}

/// Independently tagged syntax capability queried against a registry.
///
/// Categories intentionally do not overlap: for example, a network modifier,
/// cosmetic modifier, and scriptlet with the same spelling are separate keys.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SyntaxFeature {
    /// A complete rule family.
    RuleFamily(RuleFamily),
    /// A named network-rule modifier.
    NetworkModifier(Box<str>),
    /// A named cosmetic-rule modifier.
    CosmeticModifier(Box<str>),
    /// A named scriptlet injection.
    ScriptletInjection(Box<str>),
    /// A named redirect.
    Redirect(Box<str>),
    /// A selector grammar or extension family.
    SelectorDialect(SelectorDialect),
    /// A named extended-CSS procedural operator.
    ExtendedCssOperator(Box<str>),
    /// A named extended-CSS final action.
    ExtendedCssAction(Box<str>),
    /// A JSONPath expression dialect.
    JsonPathDialect(JsonPathDialect),
    /// A syntax construct that additionally requires trust.
    TrustGatedSyntax(TrustGatedSyntax),
}

impl SyntaxFeature {
    /// Creates a rule-family feature.
    #[must_use]
    pub const fn rule_family(family: RuleFamily) -> Self {
        Self::RuleFamily(family)
    }

    /// Creates a network-modifier feature.
    #[must_use]
    pub fn network_modifier(name: impl Into<Box<str>>) -> Self {
        Self::NetworkModifier(name.into())
    }

    /// Creates a cosmetic-modifier feature.
    #[must_use]
    pub fn cosmetic_modifier(name: impl Into<Box<str>>) -> Self {
        Self::CosmeticModifier(name.into())
    }

    /// Creates a scriptlet-injection feature.
    #[must_use]
    pub fn scriptlet_injection(name: impl Into<Box<str>>) -> Self {
        Self::ScriptletInjection(name.into())
    }

    /// Creates a redirect feature.
    #[must_use]
    pub fn redirect(name: impl Into<Box<str>>) -> Self {
        Self::Redirect(name.into())
    }

    /// Creates a selector-dialect feature.
    #[must_use]
    pub const fn selector_dialect(dialect: SelectorDialect) -> Self {
        Self::SelectorDialect(dialect)
    }

    /// Creates an extended-CSS operator feature.
    #[must_use]
    pub fn extended_css_operator(name: impl Into<Box<str>>) -> Self {
        Self::ExtendedCssOperator(name.into())
    }

    /// Creates an extended-CSS action feature.
    #[must_use]
    pub fn extended_css_action(name: impl Into<Box<str>>) -> Self {
        Self::ExtendedCssAction(name.into())
    }

    /// Creates a JSONPath-dialect feature.
    #[must_use]
    pub const fn json_path_dialect(dialect: JsonPathDialect) -> Self {
        Self::JsonPathDialect(dialect)
    }

    /// Creates a trust-gated syntax feature.
    #[must_use]
    pub const fn trust_gated_syntax(syntax: TrustGatedSyntax) -> Self {
        Self::TrustGatedSyntax(syntax)
    }

    /// Returns the independently tagged feature category.
    #[must_use]
    pub const fn category(&self) -> SyntaxFeatureCategory {
        match self {
            Self::RuleFamily(_) => SyntaxFeatureCategory::RuleFamily,
            Self::NetworkModifier(_) => SyntaxFeatureCategory::NetworkModifier,
            Self::CosmeticModifier(_) => SyntaxFeatureCategory::CosmeticModifier,
            Self::ScriptletInjection(_) => SyntaxFeatureCategory::ScriptletInjection,
            Self::Redirect(_) => SyntaxFeatureCategory::Redirect,
            Self::SelectorDialect(_) => SyntaxFeatureCategory::SelectorDialect,
            Self::ExtendedCssOperator(_) => SyntaxFeatureCategory::ExtendedCssOperator,
            Self::ExtendedCssAction(_) => SyntaxFeatureCategory::ExtendedCssAction,
            Self::JsonPathDialect(_) => SyntaxFeatureCategory::JsonPathDialect,
            Self::TrustGatedSyntax(_) => SyntaxFeatureCategory::TrustGatedSyntax,
        }
    }
}

impl From<&SyntaxFeature> for SyntaxFeature {
    fn from(value: &SyntaxFeature) -> Self {
        value.clone()
    }
}

impl fmt::Display for SyntaxFeature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RuleFamily(family) => write!(formatter, "rule-family:{family:?}"),
            Self::NetworkModifier(name) => write!(formatter, "network-modifier:{name}"),
            Self::CosmeticModifier(name) => write!(formatter, "cosmetic-modifier:{name}"),
            Self::ScriptletInjection(name) => write!(formatter, "scriptlet-injection:{name}"),
            Self::Redirect(name) => write!(formatter, "redirect:{name}"),
            Self::SelectorDialect(dialect) => write!(formatter, "selector-dialect:{dialect:?}"),
            Self::ExtendedCssOperator(name) => {
                write!(formatter, "extended-css-operator:{name}")
            }
            Self::ExtendedCssAction(name) => write!(formatter, "extended-css-action:{name}"),
            Self::JsonPathDialect(dialect) => write!(formatter, "jsonpath-dialect:{dialect:?}"),
            Self::TrustGatedSyntax(syntax) => match syntax {
                TrustGatedSyntax::Scriptlet(name) => {
                    write!(formatter, "trust-gated-scriptlet:{name}")
                }
                TrustGatedSyntax::RawJavaScript => {
                    write!(formatter, "trust-gated-syntax:wblock-raw-javascript")
                }
                TrustGatedSyntax::JsonPathAssignment(dialect) => {
                    write!(formatter, "trust-gated-jsonpath:{dialect:?}")
                }
                TrustGatedSyntax::Custom(name) => {
                    write!(formatter, "trust-gated-syntax:{name}")
                }
            },
        }
    }
}

/// Independent category tag for a [`SyntaxFeature`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SyntaxFeatureCategory {
    /// Complete rule-family syntax.
    RuleFamily,
    /// Network-rule modifier syntax.
    NetworkModifier,
    /// Cosmetic-rule modifier syntax.
    CosmeticModifier,
    /// Scriptlet-injection syntax.
    ScriptletInjection,
    /// Redirect syntax.
    Redirect,
    /// Selector grammar.
    SelectorDialect,
    /// Extended-CSS procedural operator.
    ExtendedCssOperator,
    /// Extended-CSS final action.
    ExtendedCssAction,
    /// JSONPath grammar.
    JsonPathDialect,
    /// Trust-gated syntax.
    TrustGatedSyntax,
}

/// Concise alias for [`SyntaxFeatureCategory`].
pub type FeatureCategory = SyntaxFeatureCategory;

/// Lifecycle and availability state for one concrete platform and feature.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FeatureSupport {
    /// The feature is currently supported.
    Supported,
    /// The feature still works but is deprecated.
    Deprecated,
    /// The feature is known but has been removed.
    Removed,
    /// The feature is defined but unavailable on this platform.
    Unsupported,
    /// No definition can establish support.
    Unknown,
}

impl FeatureSupport {
    /// Returns whether this state is currently usable, including deprecated
    /// support.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        self.is_usable()
    }

    /// Returns whether this state represents an available, usable capability.
    #[must_use]
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Supported | Self::Deprecated)
    }

    /// Returns whether support was explicitly defined.
    #[must_use]
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// One concrete platform's support result.
///
/// Group queries produce one of these values per distinct concrete platform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformFeatureSupport {
    /// Concrete platform represented by this result.
    pub platform: Platform,
    /// Explicit support state for the queried feature.
    pub support: FeatureSupport,
}

/// Concise alias for one concrete platform support result.
pub type FeatureSupportResult = PlatformFeatureSupport;

impl PlatformFeatureSupport {
    /// Returns the concrete platform.
    #[must_use]
    pub const fn platform(&self) -> &Platform {
        &self.platform
    }

    /// Returns the explicit support state.
    #[must_use]
    pub const fn support(&self) -> FeatureSupport {
        self.support
    }

    /// Returns whether this result is currently usable, including deprecated
    /// support.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        self.support.is_supported()
    }

    /// Returns whether this result is currently usable.
    #[must_use]
    pub const fn is_usable(&self) -> bool {
        self.support.is_usable()
    }
}

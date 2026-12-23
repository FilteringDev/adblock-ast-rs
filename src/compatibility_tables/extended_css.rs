use crate::nodes::{
    AdblockProduct, ExtendedCssActionKind, ExtendedCssDialect, ExtendedCssOperatorKind,
};

use super::{FeatureSupport, SpecificPlatform};

/// The semantic argument grammar admitted for one extended-CSS construct.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtendedCssArgumentShape {
    /// No argument is accepted.
    None,
    /// A recursively structured selector list.
    Selector,
    /// A literal, wildcard, or slash-delimited regular expression.
    Pattern,
    /// A non-negative integer.
    Integer,
    /// Either a non-negative integer or a recursively structured selector.
    IntegerOrSelector,
    /// A name followed by an optional pattern/value.
    NameValue,
    /// A CSS property followed by a pattern.
    CssPropertyPattern,
    /// A balanced product-specific opaque argument.
    Raw,
}

/// Host behavior required to evaluate an admitted construct at runtime.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtendedCssRuntimeNeed {
    /// Native DOM candidate selection or relationship traversal.
    Dom,
    /// Element text-content access.
    Text,
    /// Attribute-name or value access.
    Attribute,
    /// JavaScript property-path access.
    Property,
    /// Computed CSS or pseudo-element style access.
    ComputedCss,
    /// Media-query evaluation.
    MediaQuery,
    /// Current document path observation.
    DocumentPath,
    /// XPath evaluation relative to candidates.
    XPath,
    /// Shadow-root access.
    ShadowRoot,
    /// Mutation or attribute observation.
    MutationObservation,
}

/// Placement rule for a structural or mutating construct.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtendedCssPlacement {
    /// The construct may occur anywhere in an operator chain.
    Anywhere,
    /// The construct must be final in each selector branch.
    Final,
    /// The construct is a cosmetic modifier or selector prefix.
    Prefix,
}

/// Public semantic compatibility description for an operator or action.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExtendedCssCapability {
    /// Stable canonical spelling selected by this project.
    pub canonical_name: &'static str,
    /// Product spellings admitted as aliases of the canonical meaning.
    pub aliases: &'static [&'static str],
    /// Argument shape expected before semantic validation.
    pub argument: ExtendedCssArgumentShape,
    /// Whether an argument is required.
    pub argument_required: bool,
    /// Whether any supported dialect admits an explicit empty argument.
    pub empty_argument_allowed: bool,
    /// Position allowed in the selector chain.
    pub placement: ExtendedCssPlacement,
    /// Host operations required if the construct is evaluated.
    pub runtime_needs: &'static [ExtendedCssRuntimeNeed],
    supported_dialects: &'static [ExtendedCssDialect],
    removed_dialects: &'static [ExtendedCssDialect],
    empty_argument_dialects: &'static [ExtendedCssDialect],
}

impl ExtendedCssCapability {
    /// Returns support for `dialect`, distinguishing known removal from absence.
    #[must_use]
    pub fn support(&self, dialect: ExtendedCssDialect) -> FeatureSupport {
        if self.removed_dialects.contains(&dialect) {
            FeatureSupport::Removed
        } else if self.supported_dialects.contains(&dialect) {
            FeatureSupport::Supported
        } else {
            FeatureSupport::Unsupported
        }
    }

    /// Returns whether `name` is the canonical spelling or an admitted alias.
    #[must_use]
    pub fn matches_name(&self, name: &str) -> bool {
        self.canonical_name == name || self.aliases.contains(&name)
    }

    /// Returns the preferred source spelling for `dialect` and this meaning.
    #[must_use]
    pub fn source_name(self, dialect: ExtendedCssDialect) -> Option<&'static str> {
        if self.support(dialect) != FeatureSupport::Supported {
            return None;
        }
        Some(
            if self.canonical_name == "matches-property"
                && matches!(
                    dialect,
                    ExtendedCssDialect::UBlockOrigin | ExtendedCssDialect::WBlock
                )
            {
                "matches-prop"
            } else {
                self.canonical_name
            },
        )
    }

    /// Returns whether `name` is admitted as source spelling in `dialect`.
    #[must_use]
    pub fn admits_source_name(self, dialect: ExtendedCssDialect, name: &str) -> bool {
        let dialect_name = self.canonical_name != "has-text"
            || dialect != ExtendedCssDialect::AdblockPlus
            || name != "contains";
        self.matches_name(name)
            && self.support(dialect) == FeatureSupport::Supported
            && dialect_name
            && (self.canonical_name != "matches-property"
                || self.source_name(dialect) == Some(name))
    }

    /// Returns whether an action must be represented by a braced cosmetic
    /// body instead of an inline procedural action.
    #[must_use]
    pub fn requires_braced_body(self, dialect: ExtendedCssDialect) -> bool {
        dialect == ExtendedCssDialect::AdblockPlus
            && matches!(self.canonical_name, "remove" | "style")
    }

    /// Returns whether `dialect` admits an explicit empty argument.
    #[must_use]
    pub fn allows_empty_argument(&self, dialect: ExtendedCssDialect) -> bool {
        self.empty_argument_allowed
            && (self.empty_argument_dialects.is_empty()
                || self.empty_argument_dialects.contains(&dialect))
    }

    /// Returns whether declaration restrictions apply to a style argument in
    /// `dialect`.
    #[must_use]
    pub fn requires_safe_style_declarations(&self, dialect: ExtendedCssDialect) -> bool {
        self.canonical_name == "style"
            && matches!(
                dialect,
                ExtendedCssDialect::UBlockOrigin
                    | ExtendedCssDialect::Brave
                    | ExtendedCssDialect::WBlock
            )
    }

    /// Returns whether `dialect` rejects action arguments beginning directly
    /// with quote or regular-expression delimiters.
    #[must_use]
    pub fn forbids_quoted_or_regex_argument_prefix(&self, dialect: ExtendedCssDialect) -> bool {
        dialect == ExtendedCssDialect::Brave
            && matches!(self.canonical_name, "remove-attr" | "remove-class")
    }

    /// Returns supported source dialects in deterministic declaration order.
    #[must_use]
    pub const fn supported_dialects(&self) -> &'static [ExtendedCssDialect] {
        self.supported_dialects
    }

    /// Returns source dialects where this construct was explicitly removed.
    #[must_use]
    pub const fn removed_dialects(&self) -> &'static [ExtendedCssDialect] {
        self.removed_dialects
    }
}

const DOM: &[ExtendedCssRuntimeNeed] = &[ExtendedCssRuntimeNeed::Dom];
const DOM_TEXT: &[ExtendedCssRuntimeNeed] =
    &[ExtendedCssRuntimeNeed::Dom, ExtendedCssRuntimeNeed::Text];
const DOM_ATTRIBUTE: &[ExtendedCssRuntimeNeed] = &[
    ExtendedCssRuntimeNeed::Dom,
    ExtendedCssRuntimeNeed::Attribute,
];
const DOM_PROPERTY: &[ExtendedCssRuntimeNeed] = &[
    ExtendedCssRuntimeNeed::Dom,
    ExtendedCssRuntimeNeed::Property,
];
const COMPUTED_CSS: &[ExtendedCssRuntimeNeed] = &[
    ExtendedCssRuntimeNeed::Dom,
    ExtendedCssRuntimeNeed::ComputedCss,
];
const MEDIA: &[ExtendedCssRuntimeNeed] = &[ExtendedCssRuntimeNeed::MediaQuery];
const PATH: &[ExtendedCssRuntimeNeed] = &[ExtendedCssRuntimeNeed::DocumentPath];
const XPATH: &[ExtendedCssRuntimeNeed] =
    &[ExtendedCssRuntimeNeed::Dom, ExtendedCssRuntimeNeed::XPath];
const SHADOW: &[ExtendedCssRuntimeNeed] = &[
    ExtendedCssRuntimeNeed::Dom,
    ExtendedCssRuntimeNeed::ShadowRoot,
];
const MUTATION: &[ExtendedCssRuntimeNeed] = &[
    ExtendedCssRuntimeNeed::Dom,
    ExtendedCssRuntimeNeed::MutationObservation,
];

const ADG: &[ExtendedCssDialect] = &[ExtendedCssDialect::AdGuard];
const UBO: &[ExtendedCssDialect] = &[ExtendedCssDialect::UBlockOrigin];
const ABP: &[ExtendedCssDialect] = &[ExtendedCssDialect::AdblockPlus];
const ADG_UBO_BRAVE_WBLOCK: &[ExtendedCssDialect] = &[
    ExtendedCssDialect::AdGuard,
    ExtendedCssDialect::UBlockOrigin,
    ExtendedCssDialect::Brave,
    ExtendedCssDialect::WBlock,
];
const UBO_BRAVE_WBLOCK: &[ExtendedCssDialect] = &[
    ExtendedCssDialect::UBlockOrigin,
    ExtendedCssDialect::Brave,
    ExtendedCssDialect::WBlock,
];
const UBO_WBLOCK: &[ExtendedCssDialect] =
    &[ExtendedCssDialect::UBlockOrigin, ExtendedCssDialect::WBlock];
const ALL_PRODUCTS: &[ExtendedCssDialect] = &[
    ExtendedCssDialect::AdGuard,
    ExtendedCssDialect::UBlockOrigin,
    ExtendedCssDialect::AdblockPlus,
    ExtendedCssDialect::Brave,
    ExtendedCssDialect::WBlock,
];
const EMPTY_DIALECTS: &[ExtendedCssDialect] = &[];

const OPERATOR_CAPABILITIES: &[ExtendedCssCapability] = &[
    capability(
        "has",
        &["-abp-has"],
        ExtendedCssArgumentShape::Selector,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM,
        ALL_PRODUCTS,
        EMPTY_DIALECTS,
    ),
    capability(
        "is",
        &["matches"],
        ExtendedCssArgumentShape::Selector,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM,
        ADG_UBO_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "not",
        &[],
        ExtendedCssArgumentShape::Selector,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM,
        ALL_PRODUCTS,
        EMPTY_DIALECTS,
    ),
    capability_with_empty_dialects(
        "has-text",
        &["contains", "-abp-contains"],
        ExtendedCssArgumentShape::Pattern,
        true,
        true,
        ExtendedCssPlacement::Anywhere,
        DOM_TEXT,
        ALL_PRODUCTS,
        EMPTY_DIALECTS,
        UBO,
    ),
    capability(
        "if",
        &[],
        ExtendedCssArgumentShape::Selector,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM,
        UBO_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "if-not",
        &[],
        ExtendedCssArgumentShape::Selector,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM,
        UBO_WBLOCK,
        ADG,
    ),
    capability(
        "matches-attr",
        &[],
        ExtendedCssArgumentShape::NameValue,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM_ATTRIBUTE,
        ADG_UBO_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "matches-property",
        &["matches-prop"],
        ExtendedCssArgumentShape::NameValue,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM_PROPERTY,
        ADG_UBO_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "matches-css",
        &[],
        ExtendedCssArgumentShape::CssPropertyPattern,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        COMPUTED_CSS,
        ADG_UBO_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "matches-css-before",
        &[],
        ExtendedCssArgumentShape::CssPropertyPattern,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        COMPUTED_CSS,
        ADG_UBO_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "matches-css-after",
        &[],
        ExtendedCssArgumentShape::CssPropertyPattern,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        COMPUTED_CSS,
        ADG_UBO_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "matches-media",
        &[],
        ExtendedCssArgumentShape::Raw,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        MEDIA,
        UBO_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "matches-path",
        &[],
        ExtendedCssArgumentShape::Pattern,
        true,
        false,
        ExtendedCssPlacement::Prefix,
        PATH,
        UBO_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "min-text-length",
        &[],
        ExtendedCssArgumentShape::Integer,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM_TEXT,
        UBO_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "others",
        &[],
        ExtendedCssArgumentShape::None,
        false,
        true,
        ExtendedCssPlacement::Anywhere,
        DOM,
        UBO_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "content",
        &[],
        ExtendedCssArgumentShape::Selector,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM,
        UBO,
        EMPTY_DIALECTS,
    ),
    capability(
        "shadow",
        &[],
        ExtendedCssArgumentShape::Selector,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        SHADOW,
        UBO_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "upward",
        &["nth-ancestor"],
        ExtendedCssArgumentShape::IntegerOrSelector,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM,
        ADG_UBO_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "watch-attr",
        &["watch-attrs"],
        ExtendedCssArgumentShape::Raw,
        false,
        true,
        ExtendedCssPlacement::Anywhere,
        MUTATION,
        UBO_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "xpath",
        &[],
        ExtendedCssArgumentShape::Raw,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        XPATH,
        ADG_UBO_ABP_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "-abp-properties",
        &[],
        ExtendedCssArgumentShape::Pattern,
        true,
        false,
        ExtendedCssPlacement::Anywhere,
        COMPUTED_CSS,
        ABP,
        EMPTY_DIALECTS,
    ),
    capability(
        "empty-trimmed",
        &[],
        ExtendedCssArgumentShape::None,
        false,
        false,
        ExtendedCssPlacement::Anywhere,
        DOM_TEXT,
        ADG,
        EMPTY_DIALECTS,
    ),
];

const ACTION_CAPABILITIES: &[ExtendedCssCapability] = &[
    capability(
        "remove",
        &[],
        ExtendedCssArgumentShape::None,
        false,
        true,
        ExtendedCssPlacement::Final,
        DOM,
        ALL_PRODUCTS,
        EMPTY_DIALECTS,
    ),
    capability(
        "remove-attr",
        &[],
        ExtendedCssArgumentShape::Pattern,
        true,
        false,
        ExtendedCssPlacement::Final,
        DOM_ATTRIBUTE,
        ADG_UBO_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "remove-class",
        &[],
        ExtendedCssArgumentShape::Pattern,
        true,
        false,
        ExtendedCssPlacement::Final,
        DOM_ATTRIBUTE,
        ADG_UBO_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
    capability(
        "style",
        &[],
        ExtendedCssArgumentShape::Raw,
        true,
        false,
        ExtendedCssPlacement::Final,
        DOM,
        UBO_ABP_BRAVE_WBLOCK,
        EMPTY_DIALECTS,
    ),
];

const ADG_UBO_WBLOCK: &[ExtendedCssDialect] = &[
    ExtendedCssDialect::AdGuard,
    ExtendedCssDialect::UBlockOrigin,
    ExtendedCssDialect::WBlock,
];
const ADG_UBO_ABP_BRAVE_WBLOCK: &[ExtendedCssDialect] = ALL_PRODUCTS;
const UBO_ABP_BRAVE_WBLOCK: &[ExtendedCssDialect] = &[
    ExtendedCssDialect::UBlockOrigin,
    ExtendedCssDialect::AdblockPlus,
    ExtendedCssDialect::Brave,
    ExtendedCssDialect::WBlock,
];

#[allow(clippy::too_many_arguments)]
const fn capability(
    canonical_name: &'static str,
    aliases: &'static [&'static str],
    argument: ExtendedCssArgumentShape,
    argument_required: bool,
    empty_argument_allowed: bool,
    placement: ExtendedCssPlacement,
    runtime_needs: &'static [ExtendedCssRuntimeNeed],
    supported_dialects: &'static [ExtendedCssDialect],
    removed_dialects: &'static [ExtendedCssDialect],
) -> ExtendedCssCapability {
    capability_with_empty_dialects(
        canonical_name,
        aliases,
        argument,
        argument_required,
        empty_argument_allowed,
        placement,
        runtime_needs,
        supported_dialects,
        removed_dialects,
        EMPTY_DIALECTS,
    )
}

#[allow(clippy::too_many_arguments)]
const fn capability_with_empty_dialects(
    canonical_name: &'static str,
    aliases: &'static [&'static str],
    argument: ExtendedCssArgumentShape,
    argument_required: bool,
    empty_argument_allowed: bool,
    placement: ExtendedCssPlacement,
    runtime_needs: &'static [ExtendedCssRuntimeNeed],
    supported_dialects: &'static [ExtendedCssDialect],
    removed_dialects: &'static [ExtendedCssDialect],
    empty_argument_dialects: &'static [ExtendedCssDialect],
) -> ExtendedCssCapability {
    ExtendedCssCapability {
        canonical_name,
        aliases,
        argument,
        argument_required,
        empty_argument_allowed,
        placement,
        runtime_needs,
        supported_dialects,
        removed_dialects,
        empty_argument_dialects,
    }
}

/// Returns the closed-world operator capability matching `name`.
#[must_use]
pub fn extended_css_operator(name: &str) -> Option<&'static ExtendedCssCapability> {
    OPERATOR_CAPABILITIES
        .iter()
        .find(|capability| capability.matches_name(name))
}

/// Returns the closed-world action capability matching `name`.
#[must_use]
pub fn extended_css_action(name: &str) -> Option<&'static ExtendedCssCapability> {
    ACTION_CAPABILITIES
        .iter()
        .find(|capability| capability.matches_name(name))
}

/// Returns the canonical operator spelling or `None` for an unknown name.
#[must_use]
pub fn normalize_extended_css_operator_name(name: &str) -> Option<&'static str> {
    extended_css_operator(name).map(|capability| capability.canonical_name)
}

/// Returns support for an operator spelling on one concrete built-in target.
#[must_use]
pub fn extended_css_operator_support(platform: SpecificPlatform, name: &str) -> FeatureSupport {
    let capability = extended_css_operator(name);
    if capability.is_some_and(|capability| {
        !capability.admits_source_name(extended_css_platform_dialect(platform), name)
    }) {
        FeatureSupport::Unsupported
    } else {
        extended_css_support(platform, capability)
    }
}

/// Returns support for an action spelling on one concrete built-in target.
#[must_use]
pub fn extended_css_action_support(platform: SpecificPlatform, name: &str) -> FeatureSupport {
    extended_css_support(platform, extended_css_action(name))
}

/// Returns the compatibility row for a typed operator kind.
#[must_use]
pub fn extended_css_operator_by_kind(
    kind: ExtendedCssOperatorKind,
) -> &'static ExtendedCssCapability {
    let name = kind.canonical_name();
    extended_css_operator(name).expect("every public operator kind has a compatibility row")
}

/// Returns the compatibility row for a typed action kind.
#[must_use]
pub fn extended_css_action_by_kind(kind: ExtendedCssActionKind) -> &'static ExtendedCssCapability {
    let name = kind.canonical_name();
    extended_css_action(name).expect("every public action kind has a compatibility row")
}

/// Returns the dialect represented by a concrete built-in target.
///
/// AdGuard content-blocker identities are represented as Safari-limited
/// targets. Unknown future platform variants remain fail-closed at query time.
#[must_use]
pub const fn extended_css_platform_dialect(platform: SpecificPlatform) -> ExtendedCssDialect {
    match platform {
        SpecificPlatform::AdgCbAndroid
        | SpecificPlatform::AdgCbIos
        | SpecificPlatform::AdgCbSafari => ExtendedCssDialect::Safari,
        SpecificPlatform::AdgOsWindows
        | SpecificPlatform::AdgOsMac
        | SpecificPlatform::AdgOsAndroid
        | SpecificPlatform::AdgExtChrome
        | SpecificPlatform::AdgExtOpera
        | SpecificPlatform::AdgExtEdge
        | SpecificPlatform::AdgExtFirefox
        | SpecificPlatform::AdgExtChromeMv3
        | SpecificPlatform::AdgExtOperaMv3
        | SpecificPlatform::AdgExtEdgeMv3
        | SpecificPlatform::AdgExtFirefoxMv3 => ExtendedCssDialect::AdGuard,
        SpecificPlatform::UboExtChrome
        | SpecificPlatform::UboExtOpera
        | SpecificPlatform::UboExtEdge
        | SpecificPlatform::UboExtFirefox
        | SpecificPlatform::UboExtChromeMv3
        | SpecificPlatform::UboExtOperaMv3
        | SpecificPlatform::UboExtEdgeMv3
        | SpecificPlatform::UboExtFirefoxMv3
        | SpecificPlatform::UboExtSafariMv3 => ExtendedCssDialect::UBlockOrigin,
        SpecificPlatform::AbpExtChrome
        | SpecificPlatform::AbpExtOpera
        | SpecificPlatform::AbpExtEdge
        | SpecificPlatform::AbpExtFirefox
        | SpecificPlatform::AbpExtChromeMv3
        | SpecificPlatform::AbpExtOperaMv3
        | SpecificPlatform::AbpExtEdgeMv3
        | SpecificPlatform::AbpExtFirefoxMv3 => ExtendedCssDialect::AdblockPlus,
        SpecificPlatform::BraveOsLinux
        | SpecificPlatform::BraveOsWindows
        | SpecificPlatform::BraveOsMacos
        | SpecificPlatform::BraveOsAndroid
        | SpecificPlatform::BraveOsIos => ExtendedCssDialect::Brave,
        SpecificPlatform::FirefoxOsLinux
        | SpecificPlatform::FirefoxOsWindows
        | SpecificPlatform::FirefoxOsMacos
        | SpecificPlatform::FirefoxOsAndroid => ExtendedCssDialect::UBlockOrigin,
        SpecificPlatform::WblockCbMacos
        | SpecificPlatform::WblockCbIos
        | SpecificPlatform::WblockCbIpados
        | SpecificPlatform::WblockCbVisionos
        | SpecificPlatform::WblockExtSafariMacos
        | SpecificPlatform::WblockExtSafariIos
        | SpecificPlatform::WblockExtSafariIpados
        | SpecificPlatform::WblockExtSafariVisionos => ExtendedCssDialect::WBlock,
    }
}

fn extended_css_support(
    platform: SpecificPlatform,
    capability: Option<&ExtendedCssCapability>,
) -> FeatureSupport {
    let Some(capability) = capability else {
        return FeatureSupport::Unknown;
    };
    if platform.product() == AdblockProduct::Firefox || platform.is_wblock_content_blocker() {
        return FeatureSupport::Unsupported;
    }
    if platform.is_ublock_origin_lite() && capability.canonical_name == "content" {
        return FeatureSupport::Unsupported;
    }
    if platform.availability().is_unavailable() {
        FeatureSupport::Unsupported
    } else {
        capability.support(extended_css_platform_dialect(platform))
    }
}

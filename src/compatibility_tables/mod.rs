//! MIT-derived compatibility metadata for supported adblock products.
//!
//! The tables are generated from the pinned AGTree compatibility data and are
//! embedded as static Rust values. [`PlatformRegistry`] provides the v5-style
//! immutable query context for built-in or custom platform/group definitions;
//! capability support can be queried per concrete member without folding mixed
//! group states into a Boolean. Runtime lookup does not read files, invoke
//! Git, inspect environment variables, or access the network.
//!
//! Names are matched exactly. Aliases select a logical row; retrieval then
//! selects the requested platform variant, while existence checks additionally
//! require the queried alias to belong to that variant. Generic platform masks
//! remain an internal generated-row bridge. Public queries also accept
//! [`Platform`] and [`PlatformQuery`]. A missing name or platform returns no
//! generated result; registry feature queries return a typed error for undefined
//! support rather than fabricating a fallback.

#[rustfmt::skip]
mod generated;
pub mod platform;

pub use platform::{
    DefinitionError, FeatureCategory, FeatureSupport, FeatureSupportResult, Platform,
    PlatformDefinition, PlatformDefinitionError, PlatformExpressionError,
    PlatformExpressionEvaluator, PlatformFeatureSupport, PlatformGroup, PlatformGroupDefinition,
    PlatformQuery, PlatformQueryError, PlatformRegistry, PlatformRegistryBuilder, QueryError,
    RuleFamily, SelectorDialect, SyntaxFeature, SyntaxFeatureCategory, TrustGatedSyntax,
};

use std::borrow::Cow;
use std::fmt;
use std::ops::BitOr;

use crate::nodes::AdblockProduct;

pub use generated::{
    GENERATED_AGGREGATE_SHA256, GENERATED_AT_SOURCE_COMMIT, GENERATED_SCHEMA_VERSION,
    GENERATOR_VERSION, MODIFIER_ENTRY_COUNT, MODIFIER_ROW_COUNT, REDIRECT_ENTRY_COUNT,
    REDIRECT_ROW_COUNT, SCRIPTLET_ENTRY_COUNT, SCRIPTLET_ROW_COUNT, SOURCE_ROW_MANIFEST,
};

/// A single concrete adblock platform.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u32)]
#[non_exhaustive]
pub enum SpecificPlatform {
    /// AdGuard for Windows.
    AdgOsWindows = 1 << 0,
    /// AdGuard for macOS.
    AdgOsMac = 1 << 1,
    /// AdGuard for Android.
    AdgOsAndroid = 1 << 2,
    /// AdGuard Browser Extension for Chrome.
    AdgExtChrome = 1 << 3,
    /// AdGuard Browser Extension for Opera.
    AdgExtOpera = 1 << 4,
    /// AdGuard Browser Extension for Edge.
    AdgExtEdge = 1 << 5,
    /// AdGuard Browser Extension for Firefox.
    AdgExtFirefox = 1 << 6,
    /// AdGuard Content Blocker for Android.
    AdgCbAndroid = 1 << 7,
    /// AdGuard Content Blocker for iOS.
    AdgCbIos = 1 << 8,
    /// AdGuard Content Blocker for Safari.
    AdgCbSafari = 1 << 9,
    /// uBlock Origin extension for Chrome.
    UboExtChrome = 1 << 10,
    /// uBlock Origin extension for Opera.
    UboExtOpera = 1 << 11,
    /// uBlock Origin extension for Edge.
    UboExtEdge = 1 << 12,
    /// uBlock Origin extension for Firefox.
    UboExtFirefox = 1 << 13,
    /// Adblock Plus extension for Chrome.
    AbpExtChrome = 1 << 14,
    /// Adblock Plus extension for Opera.
    AbpExtOpera = 1 << 15,
    /// Adblock Plus extension for Edge.
    AbpExtEdge = 1 << 16,
    /// Adblock Plus extension for Firefox.
    AbpExtFirefox = 1 << 17,
}

impl SpecificPlatform {
    /// All specific platforms in deterministic bit order.
    pub const ALL: &'static [Self] = &[
        Self::AdgOsWindows,
        Self::AdgOsMac,
        Self::AdgOsAndroid,
        Self::AdgExtChrome,
        Self::AdgExtOpera,
        Self::AdgExtEdge,
        Self::AdgExtFirefox,
        Self::AdgCbAndroid,
        Self::AdgCbIos,
        Self::AdgCbSafari,
        Self::UboExtChrome,
        Self::UboExtOpera,
        Self::UboExtEdge,
        Self::UboExtFirefox,
        Self::AbpExtChrome,
        Self::AbpExtOpera,
        Self::AbpExtEdge,
        Self::AbpExtFirefox,
    ];

    /// Returns the canonical AGTree platform spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdgOsWindows => "adg_os_windows",
            Self::AdgOsMac => "adg_os_mac",
            Self::AdgOsAndroid => "adg_os_android",
            Self::AdgExtChrome => "adg_ext_chrome",
            Self::AdgExtOpera => "adg_ext_opera",
            Self::AdgExtEdge => "adg_ext_edge",
            Self::AdgExtFirefox => "adg_ext_firefox",
            Self::AdgCbAndroid => "adg_cb_android",
            Self::AdgCbIos => "adg_cb_ios",
            Self::AdgCbSafari => "adg_cb_safari",
            Self::UboExtChrome => "ubo_ext_chrome",
            Self::UboExtOpera => "ubo_ext_opera",
            Self::UboExtEdge => "ubo_ext_edge",
            Self::UboExtFirefox => "ubo_ext_firefox",
            Self::AbpExtChrome => "abp_ext_chrome",
            Self::AbpExtOpera => "abp_ext_opera",
            Self::AbpExtEdge => "abp_ext_edge",
            Self::AbpExtFirefox => "abp_ext_firefox",
        }
    }

    /// Parses a canonical or case-variant specific platform name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|platform| platform.as_str().eq_ignore_ascii_case(name.trim()))
    }

    /// Converts this specific platform to a one-bit mask.
    #[must_use]
    pub const fn mask(self) -> PlatformMask {
        PlatformMask::from_bits_unchecked(self as u32)
    }

    /// Returns the product that owns this concrete platform.
    #[must_use]
    pub const fn product(self) -> AdblockProduct {
        use SpecificPlatform as S;
        match self {
            S::AdgOsWindows
            | S::AdgOsMac
            | S::AdgOsAndroid
            | S::AdgExtChrome
            | S::AdgExtOpera
            | S::AdgExtEdge
            | S::AdgExtFirefox
            | S::AdgCbAndroid
            | S::AdgCbIos
            | S::AdgCbSafari => AdblockProduct::AdGuard,
            S::UboExtChrome | S::UboExtOpera | S::UboExtEdge | S::UboExtFirefox => {
                AdblockProduct::UBlockOrigin
            }
            S::AbpExtChrome | S::AbpExtOpera | S::AbpExtEdge | S::AbpExtFirefox => {
                AdblockProduct::AdblockPlus
            }
        }
    }

    pub(crate) const fn supports_domain_regex(self) -> bool {
        use SpecificPlatform as S;
        matches!(
            self,
            S::AdgOsWindows
                | S::AdgOsMac
                | S::AdgOsAndroid
                | S::AdgExtChrome
                | S::AdgExtOpera
                | S::AdgExtEdge
                | S::AdgExtFirefox
                | S::UboExtChrome
                | S::UboExtOpera
                | S::UboExtEdge
                | S::UboExtFirefox
        )
    }
}

/// A named group of specific platforms.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GenericPlatform {
    /// Any AdGuard desktop or mobile operating-system product.
    AdgOsAny,
    /// AdGuard iOS and Safari content blockers.
    AdgSafariAny,
    /// AdGuard Chromium-based extensions.
    AdgExtChromium,
    /// Any AdGuard browser extension.
    AdgExtAny,
    /// Any AdGuard platform.
    AdgAny,
    /// uBlock Origin Chromium-based extensions.
    UboExtChromium,
    /// Any uBlock Origin extension.
    UboExtAny,
    /// Any uBlock Origin platform.
    UboAny,
    /// Adblock Plus Chromium-based extensions.
    AbpExtChromium,
    /// Any Adblock Plus extension.
    AbpExtAny,
    /// Any Adblock Plus platform.
    AbpAny,
    /// Any supported platform.
    Any,
}

impl GenericPlatform {
    /// All generic platforms in AGTree declaration order.
    pub const ALL: &'static [Self] = &[
        Self::AdgOsAny,
        Self::AdgSafariAny,
        Self::AdgExtChromium,
        Self::AdgExtAny,
        Self::AdgAny,
        Self::UboExtChromium,
        Self::UboExtAny,
        Self::UboAny,
        Self::AbpExtChromium,
        Self::AbpExtAny,
        Self::AbpAny,
        Self::Any,
    ];

    /// Returns the canonical AGTree platform spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdgOsAny => "adg_os_any",
            Self::AdgSafariAny => "adg_safari_any",
            Self::AdgExtChromium => "adg_ext_chromium",
            Self::AdgExtAny => "adg_ext_any",
            Self::AdgAny => "adg_any",
            Self::UboExtChromium => "ubo_ext_chromium",
            Self::UboExtAny => "ubo_ext_any",
            Self::UboAny => "ubo_any",
            Self::AbpExtChromium => "abp_ext_chromium",
            Self::AbpExtAny => "abp_ext_any",
            Self::AbpAny => "abp_any",
            Self::Any => "any",
        }
    }

    /// Parses a canonical or case-variant generic platform name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|platform| platform.as_str().eq_ignore_ascii_case(name.trim()))
    }

    /// Returns the concrete bit mask represented by this group.
    #[must_use]
    pub const fn mask(self) -> PlatformMask {
        use GenericPlatform as G;
        use SpecificPlatform as S;

        let bits = match self {
            G::AdgOsAny => S::AdgOsWindows as u32 | S::AdgOsMac as u32 | S::AdgOsAndroid as u32,
            G::AdgSafariAny => S::AdgCbSafari as u32 | S::AdgCbIos as u32,
            G::AdgExtChromium => {
                S::AdgExtChrome as u32 | S::AdgExtOpera as u32 | S::AdgExtEdge as u32
            }
            G::AdgExtAny => {
                S::AdgExtChrome as u32
                    | S::AdgExtOpera as u32
                    | S::AdgExtEdge as u32
                    | S::AdgExtFirefox as u32
            }
            G::AdgAny => 0b00_0011_1111_1111,
            G::UboExtChromium => {
                S::UboExtChrome as u32 | S::UboExtOpera as u32 | S::UboExtEdge as u32
            }
            G::UboExtAny => {
                S::UboExtChrome as u32
                    | S::UboExtOpera as u32
                    | S::UboExtEdge as u32
                    | S::UboExtFirefox as u32
            }
            G::UboAny => 0b_0011_1100_0000_0000,
            G::AbpExtChromium => {
                S::AbpExtChrome as u32 | S::AbpExtOpera as u32 | S::AbpExtEdge as u32
            }
            G::AbpExtAny => {
                S::AbpExtChrome as u32
                    | S::AbpExtOpera as u32
                    | S::AbpExtEdge as u32
                    | S::AbpExtFirefox as u32
            }
            G::AbpAny => 0b_0011_1100_0000_0000_0000,
            G::Any => (1 << 18) - 1,
        };
        PlatformMask::from_bits_unchecked(bits)
    }

    /// Returns the sole product represented by this group.
    ///
    /// [`Self::Any`] spans all products and therefore returns `None`.
    #[must_use]
    pub const fn product(self) -> Option<AdblockProduct> {
        match self {
            Self::AdgOsAny
            | Self::AdgSafariAny
            | Self::AdgExtChromium
            | Self::AdgExtAny
            | Self::AdgAny => Some(AdblockProduct::AdGuard),
            Self::UboExtChromium | Self::UboExtAny | Self::UboAny => {
                Some(AdblockProduct::UBlockOrigin)
            }
            Self::AbpExtChromium | Self::AbpExtAny | Self::AbpAny => {
                Some(AdblockProduct::AdblockPlus)
            }
            Self::Any => None,
        }
    }
}

/// A non-empty set of supported specific platforms.
#[derive(Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PlatformMask(u32);

impl PlatformMask {
    const ALL_BITS: u32 = (1 << 18) - 1;

    /// Creates a mask, returning `None` for zero or unknown platform bits.
    #[must_use]
    pub const fn new(bits: u32) -> Option<Self> {
        if bits == 0 || bits & !Self::ALL_BITS != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// Returns the underlying known platform bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns whether this mask contains every known bit of `other`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns whether two masks overlap.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Returns whether this mask contains at least one platform of `product`.
    #[must_use]
    pub fn contains_product(self, product: AdblockProduct) -> bool {
        self.specific_platforms()
            .any(|platform| platform.product() == product)
    }

    /// Returns whether this is exactly one specific platform.
    #[must_use]
    pub const fn is_specific(self) -> bool {
        self.0.is_power_of_two()
    }

    const fn from_bits_unchecked(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the specific platforms in deterministic bit order.
    pub fn specific_platforms(self) -> impl Iterator<Item = SpecificPlatform> {
        SpecificPlatform::ALL
            .iter()
            .copied()
            .filter(move |platform| self.contains(platform.mask()))
    }
}

impl fmt::Debug for PlatformMask {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("PlatformMask")
            .field(&format_args!("{:#020b}", self.0))
            .finish()
    }
}

impl From<SpecificPlatform> for PlatformMask {
    fn from(value: SpecificPlatform) -> Self {
        value.mask()
    }
}

impl From<GenericPlatform> for PlatformMask {
    fn from(value: GenericPlatform) -> Self {
        value.mask()
    }
}

impl BitOr<SpecificPlatform> for SpecificPlatform {
    type Output = PlatformMask;

    fn bitor(self, rhs: SpecificPlatform) -> Self::Output {
        PlatformMask::from_bits_unchecked(self as u32 | rhs as u32)
    }
}

impl BitOr<SpecificPlatform> for GenericPlatform {
    type Output = PlatformMask;

    fn bitor(self, rhs: SpecificPlatform) -> Self::Output {
        PlatformMask::from_bits_unchecked(self.mask().bits() | rhs as u32)
    }
}

impl BitOr<GenericPlatform> for SpecificPlatform {
    type Output = PlatformMask;

    fn bitor(self, rhs: GenericPlatform) -> Self::Output {
        PlatformMask::from_bits_unchecked(self as u32 | rhs.mask().bits())
    }
}

impl BitOr<Self> for GenericPlatform {
    type Output = PlatformMask;

    fn bitor(self, rhs: Self) -> Self::Output {
        PlatformMask::from_bits_unchecked(self.mask().bits() | rhs.mask().bits())
    }
}

impl BitOr<SpecificPlatform> for PlatformMask {
    type Output = Self;

    fn bitor(self, rhs: SpecificPlatform) -> Self::Output {
        Self::from_bits_unchecked(self.bits() | rhs as u32)
    }
}

impl BitOr<GenericPlatform> for PlatformMask {
    type Output = Self;

    fn bitor(self, rhs: GenericPlatform) -> Self::Output {
        Self::from_bits_unchecked(self.bits() | rhs.mask().bits())
    }
}

impl BitOr<Self> for PlatformMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self::from_bits_unchecked(self.bits() | rhs.bits())
    }
}

/// Parses an AGTree platform expression.
///
/// Specific and generic names are case-insensitive. A pipe combines names and a
/// leading `~` subtracts a platform mask, as in
/// `adg_any|~adg_cb_android`. Unknown names or an empty result return `None`.
#[must_use]
pub fn parse_platform_mask(expression: &str) -> Option<PlatformMask> {
    let mut bits = 0_u32;
    for raw in expression.split('|') {
        let raw = raw.trim();
        let (negated, name) = raw
            .strip_prefix('~')
            .map_or((false, raw), |name| (true, name.trim()));
        let mask = SpecificPlatform::from_name(name)
            .map(SpecificPlatform::mask)
            .or_else(|| GenericPlatform::from_name(name).map(GenericPlatform::mask))?;
        if negated {
            bits &= !mask.bits();
        } else {
            bits |= mask.bits();
        }
    }
    PlatformMask::new(bits)
}

/// How one generated metadata fragment entered the project.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProvenanceKind {
    /// Data copied or transformed from the admitted MIT AGTree source.
    CopiedMitData,
    /// A project-authored factual annotation that does not copy reference code.
    IndependentlyAuthoredFactualMetadata,
    /// GPL-derived material intentionally excluded from the Apache-2.0 crate.
    ExcludedGplDerivedMaterial,
}

/// The compatibility-data category represented by a source row.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompatibilityCategory {
    /// Platform definitions or schema metadata.
    Schema,
    /// Network modifier compatibility.
    Modifier,
    /// Redirect compatibility.
    Redirect,
    /// Scriptlet compatibility.
    Scriptlet,
}

/// Source provenance attached to each generated logical row.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Provenance {
    /// Repository containing the admitted source.
    pub repository: &'static str,
    /// Exact source commit.
    pub commit: &'static str,
    /// Repository-relative source path.
    pub path: &'static str,
    /// Git blob SHA of the exact copied metadata source.
    pub blob_sha: &'static str,
    /// SPDX license identifier for the copied metadata.
    pub license: &'static str,
    /// Provenance/license disposition for this source row.
    pub kind: ProvenanceKind,
    /// Compatibility-data category represented by this row.
    pub category: CompatibilityCategory,
}

/// An entry in the complete generated source-row manifest.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SourceRowManifest {
    /// Stable identity derived from the YAML file path.
    pub identity: &'static str,
    /// Exact source metadata.
    pub provenance: Provenance,
    /// Number of platform-specific records in this logical row.
    pub entry_count: usize,
}

/// Base metadata shared by modifiers, redirects, and scriptlets.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilityMetadata {
    /// Product-specific canonical name, preserved from AGTree.
    pub name: &'static str,
    /// Copied alternative spellings for this platform variant.
    pub aliases: &'static [&'static str],
    /// Short description when supplied by the source.
    pub description: Option<&'static str>,
    /// Documentation URL when supplied by the source.
    pub docs: Option<&'static str>,
    /// Version in which support was added.
    pub version_added: Option<&'static str>,
    /// Version in which support was removed.
    pub version_removed: Option<&'static str>,
    /// Whether this entry is deprecated.
    pub deprecated: bool,
    /// Source explanation for deprecation.
    pub deprecation_message: Option<&'static str>,
    /// Whether this entry has been removed.
    pub removed: bool,
    /// Source explanation for removal.
    pub removal_message: Option<&'static str>,
}

/// Known semantic validators accepted by modifier metadata.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ModifierValueValidator {
    /// Content Security Policy value.
    CspValue,
    /// One domain.
    Domain,
    /// Browser permissions expression.
    PermissionsValue,
    /// Pipe-separated application names.
    PipeSeparatedApps,
    /// Pipe-separated denied or allowed domains.
    PipeSeparatedDenyallowDomains,
    /// Pipe-separated domains.
    PipeSeparatedDomains,
    /// Pipe-separated HTTP methods.
    PipeSeparatedMethods,
    /// Pipe-separated stealth options.
    PipeSeparatedStealthOptions,
    /// Regular-expression source text.
    Regexp,
    /// URL.
    Url,
}

impl ModifierValueValidator {
    /// Parses the exact validator spelling used by generated source metadata.
    #[must_use]
    pub fn from_name(raw: &str) -> Option<Self> {
        Some(match raw {
            "csp_value" => Self::CspValue,
            "domain" => Self::Domain,
            "permissions_value" => Self::PermissionsValue,
            "pipe_separated_apps" => Self::PipeSeparatedApps,
            "pipe_separated_denyallow_domains" => Self::PipeSeparatedDenyallowDomains,
            "pipe_separated_domains" => Self::PipeSeparatedDomains,
            "pipe_separated_methods" => Self::PipeSeparatedMethods,
            "pipe_separated_stealth_options" => Self::PipeSeparatedStealthOptions,
            "regexp" => Self::Regexp,
            "url" => Self::Url,
            _ => return None,
        })
    }
}

/// One modifier compatibility variant.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ModifierData {
    /// Shared descriptive and lifecycle metadata.
    pub metadata: CompatibilityMetadata,
    /// Modifiers incompatible with this modifier.
    pub conflicts: &'static [&'static str],
    /// Whether every modifier except `conflicts` is incompatible.
    pub inverse_conflicts: bool,
    /// Whether `=` assignment is supported.
    pub assignable: bool,
    /// Whether a leading negation marker is supported.
    pub negatable: bool,
    /// Whether use is restricted to blocking rules.
    pub block_only: bool,
    /// Whether use is restricted to exception rules.
    pub exception_only: bool,
    /// Whether an assigned value may be omitted.
    pub value_optional: bool,
    /// Whether omission is permitted only for exception rules.
    pub value_optional_exception_only: bool,
    /// Exact copied value format, either validator syntax or regex source.
    pub value_format: Option<&'static str>,
    /// Semantic validator name when `value_format` is a known validator.
    pub value_validator: Option<ModifierValueValidator>,
    /// Exact copied regex flag text.
    pub value_format_flags: Option<&'static str>,
}

/// Supported redirect resource categories.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResourceType {
    /// Top-level document request.
    MainFrame,
    /// Sub-frame request.
    SubFrame,
    /// Stylesheet.
    Stylesheet,
    /// Script.
    Script,
    /// Image.
    Image,
    /// Font.
    Font,
    /// Plug-in object.
    Object,
    /// XMLHttpRequest/fetch-compatible request.
    XmlHttpRequest,
    /// Ping request.
    Ping,
    /// Media request.
    Media,
    /// WebSocket request.
    WebSocket,
    /// Other resource.
    Other,
}

impl ResourceType {
    /// Returns the canonical source spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MainFrame => "main_frame",
            Self::SubFrame => "sub_frame",
            Self::Stylesheet => "stylesheet",
            Self::Script => "script",
            Self::Image => "image",
            Self::Font => "font",
            Self::Object => "object",
            Self::XmlHttpRequest => "xmlhttprequest",
            Self::Ping => "ping",
            Self::Media => "media",
            Self::WebSocket => "websocket",
            Self::Other => "other",
        }
    }
}

/// One redirect compatibility variant.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RedirectData {
    /// Shared descriptive and lifecycle metadata.
    pub metadata: CompatibilityMetadata,
    /// Whether the redirect blocks rather than replacing the response.
    pub is_blocking: bool,
    /// Resource categories to which this redirect applies.
    pub resource_types: &'static [ResourceType],
}

/// Semantic role of a scriptlet argument for future validation/conversion.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ArgumentRole {
    /// No special interpretation is recorded.
    Value,
    /// A JSONPath-like expression selecting values to remove.
    JsonPath,
    /// A JSONPath-like expression that must also match.
    JsonPathNeedle,
    /// A mode or behavior selector.
    Mode,
    /// An XML XPath or CSS selector.
    Selector,
    /// Stack trace matching text.
    Stack,
}

/// JSONPath expression family represented by a scriptlet parameter.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JsonPathDialect {
    /// AdGuard scriptlet JSONPath syntax.
    AdGuard,
    /// uBlock Origin scriptlet JSONPath syntax.
    UBlockOrigin,
    /// Adblock Plus scriptlet JSONPath syntax.
    AdblockPlus,
}

/// Metadata for one positional scriptlet parameter.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScriptletParameter {
    /// Parameter name from the compatibility source.
    pub name: &'static str,
    /// Whether a non-empty value is required.
    pub required: bool,
    /// Parameter description when supplied.
    pub description: Option<&'static str>,
    /// Source regular expression for the value.
    pub pattern: Option<&'static str>,
    /// Default semantic value when supplied.
    pub default: Option<&'static str>,
    /// Whether this parameter is debugging-only.
    pub debug: bool,
    /// Semantic argument role; expressions are not parsed here.
    pub role: ArgumentRole,
    /// JSONPath dialect when `role` is path or needle.
    pub json_path_dialect: Option<JsonPathDialect>,
    /// Provenance disposition for the semantic `role` annotation.
    pub role_provenance: ProvenanceKind,
}

/// One scriptlet compatibility variant.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScriptletData {
    /// Shared descriptive and lifecycle metadata.
    pub metadata: CompatibilityMetadata,
    /// Ordered positional parameters.
    pub parameters: &'static [ScriptletParameter],
    /// Whether the source specifies an arity/position contract.
    ///
    /// An empty slice with `parameters_known == false` represents omitted
    /// metadata, not a declaration that zero arguments are the only valid use.
    pub parameters_known: bool,
    /// Whether the canonical product-specific scriptlet requires a trusted context.
    pub requires_trust: bool,
    /// Provenance disposition for the `requires_trust` annotation.
    pub trust_provenance: ProvenanceKind,
}

/// One generated platform variant inside a logical compatibility row.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PlatformData<T> {
    /// Generic or combined mask for which this data was copied.
    pub platforms: PlatformMask,
    /// Data for this platform variant.
    pub data: T,
}

/// A logical YAML row whose platform variants share aliases and provenance.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CompatibilityRow<T: 'static> {
    /// Stable generated identity, independent of canonical names and aliases.
    pub identity: &'static str,
    /// Exact source provenance for the complete row.
    pub provenance: Provenance,
    /// Sorted union of canonical names and aliases in this row.
    pub names: &'static [&'static str],
    /// Platform-specific variants, in deterministic platform-mask order.
    pub entries: &'static [PlatformData<T>],
}

/// A concrete match returned for a one- or many-platform query.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PlatformMatch<'a, T> {
    /// Specific platform contained by the requested mask and variant.
    pub platform: SpecificPlatform,
    /// Matched platform variant.
    pub data: &'a T,
}

/// Compatibility data resolved through a built-in/custom platform registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPlatformMatch<'a, T> {
    /// Canonical concrete public platform identity.
    pub platform: Platform,
    /// Matched generated compatibility variant.
    pub data: &'a T,
}

/// Shared metadata access implemented by every generated record type.
pub trait CompatibilityRecord {
    /// Returns the base metadata used by lookup.
    fn metadata(&self) -> &CompatibilityMetadata;
}

impl CompatibilityRecord for ModifierData {
    fn metadata(&self) -> &CompatibilityMetadata {
        &self.metadata
    }
}

impl CompatibilityRecord for RedirectData {
    fn metadata(&self) -> &CompatibilityMetadata {
        &self.metadata
    }
}

impl CompatibilityRecord for ScriptletData {
    fn metadata(&self) -> &CompatibilityMetadata {
        &self.metadata
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NameNormalizer {
    Modifier,
    Redirect,
    Plain,
}

/// A query facade over generated modifier, redirect, or scriptlet rows.
#[derive(Copy, Clone, Debug)]
pub struct CompatibilityTable<T: 'static> {
    rows: &'static [CompatibilityRow<T>],
    normalizer: NameNormalizer,
}

impl<T: CompatibilityRecord + 'static> CompatibilityTable<T> {
    /// Returns whether a normalized name or alias exists on any platform.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.exists_any(name)
    }

    /// Gets generated compatibility data for one concrete built-in platform.
    ///
    /// Custom platforms must first be resolved through
    /// [`PlatformRegistry::specific_platform`] or queried with [`Self::query`].
    #[must_use]
    pub fn get(&self, name: &str, platform: &Platform) -> Option<&T> {
        self.single(name, platform.specific()?)
    }

    /// Returns whether the feature is present on one concrete platform.
    #[must_use]
    pub fn supports(&self, name: &str, platform: &Platform) -> bool {
        self.get(name, platform).is_some()
    }

    /// Returns the first generated match for a concrete or grouped registry
    /// query in deterministic platform order.
    ///
    /// # Errors
    ///
    /// Returns a platform query error for an unresolved custom query.
    pub fn query(
        &self,
        name: &str,
        query: impl Into<PlatformQuery>,
        registry: &PlatformRegistry,
    ) -> Result<Option<&T>, PlatformQueryError> {
        Ok(self.query_all(name, query, registry)?.into_iter().next())
    }

    /// Returns every concrete generated match for a registry query.
    ///
    /// Duplicate generated variants shared by multiple platform paths are
    /// returned once, matching v5 `queryAll` semantics.
    ///
    /// # Errors
    ///
    /// Returns a platform query error for an unresolved custom query.
    pub fn query_all(
        &self,
        name: &str,
        query: impl Into<PlatformQuery>,
        registry: &PlatformRegistry,
    ) -> Result<Vec<&T>, PlatformQueryError> {
        let mut matches = Vec::new();
        for platform in registry.concrete_platforms(query)? {
            let specific = registry.specific_platform(platform)?;
            let Some(data) = self.single(name, specific) else {
                continue;
            };
            if matches
                .iter()
                .all(|existing: &&T| !std::ptr::eq(*existing, data))
            {
                matches.push(data);
            }
        }
        Ok(matches)
    }

    /// Returns whether a normalized name or alias exists on any platform.
    #[must_use]
    pub fn exists_any(&self, name: &str) -> bool {
        self.find_row(name).is_some()
    }

    /// Returns whether a name exists on at least one platform in `platforms`.
    #[must_use]
    pub fn exists(&self, name: &str, platforms: PlatformMask) -> bool {
        let Some(row) = self.find_row(name) else {
            return false;
        };
        let normalized = self.normalize(name);
        row.entries.iter().any(|entry| {
            entry.platforms.overlaps(platforms)
                && metadata_matches(entry.data.metadata(), normalized.as_ref())
        })
    }

    /// Returns whether a name or alias exists for the specified platform mask.
    ///
    /// This is an explicit-vocabulary alias of [`Self::exists`].
    #[must_use]
    pub fn exists_for_platform(&self, name: &str, platforms: PlatformMask) -> bool {
        self.exists(name, platforms)
    }

    /// Exact lookup by a concrete platform and canonical name or alias.
    #[must_use]
    pub fn single(&self, name: &str, platform: SpecificPlatform) -> Option<&T> {
        self.multiple(name, platform.mask())
            .into_iter()
            .find(|matched| matched.platform == platform)
            .map(|matched| matched.data)
    }

    /// Alias for [`Self::single`] matching the AGTree API vocabulary.
    #[must_use]
    pub fn get_single(&self, name: &str, platform: SpecificPlatform) -> Option<&T> {
        self.single(name, platform)
    }

    /// Returns every matching specific-platform variant in deterministic order.
    #[must_use]
    pub fn multiple(&self, name: &str, platforms: PlatformMask) -> Vec<PlatformMatch<'static, T>> {
        let Some(row) = self.find_row(name) else {
            return Vec::new();
        };
        row.entries
            .iter()
            .filter(|entry| entry.platforms.overlaps(platforms))
            .flat_map(|entry| {
                entry
                    .platforms
                    .specific_platforms()
                    .filter(move |platform| platforms.contains(platform.mask()))
                    .map(move |platform| PlatformMatch {
                        platform,
                        data: &entry.data,
                    })
            })
            .collect()
    }

    /// Alias for [`Self::multiple`] matching the AGTree API vocabulary.
    #[must_use]
    pub fn get_multiple(
        &self,
        name: &str,
        platforms: PlatformMask,
    ) -> Vec<PlatformMatch<'static, T>> {
        self.multiple(name, platforms)
    }

    /// Returns the first matching variant in platform-bit order.
    #[must_use]
    pub fn first(&self, name: &str, platforms: PlatformMask) -> Option<&T> {
        self.multiple(name, platforms)
            .into_iter()
            .next()
            .map(|matched| matched.data)
    }

    /// Alias for [`Self::first`] matching the AGTree API vocabulary.
    #[must_use]
    pub fn get_first(&self, name: &str, platforms: PlatformMask) -> Option<&T> {
        self.first(name, platforms)
    }

    /// Returns the complete logical row selected by canonical name or alias.
    #[must_use]
    pub fn row(&self, name: &str) -> Option<&CompatibilityRow<T>> {
        self.find_row(name)
    }

    /// Returns all platform variants for the logical row selected by name.
    #[must_use]
    pub fn get_row(&self, name: &str) -> &[PlatformData<T>] {
        self.row(name).map_or(&[], |row| row.entries)
    }

    /// Returns all generated logical rows.
    #[must_use]
    pub const fn rows(&self) -> &[CompatibilityRow<T>] {
        self.rows
    }

    /// Returns all matching platform variants for `platforms`, by row order.
    #[must_use]
    pub fn all(&self, platforms: PlatformMask) -> Vec<PlatformMatch<'static, T>> {
        self.rows
            .iter()
            .flat_map(|row| {
                row.entries.iter().flat_map(move |entry| {
                    entry
                        .platforms
                        .specific_platforms()
                        .filter(move |platform| platforms.contains(platform.mask()))
                        .map(move |platform| PlatformMatch {
                            platform,
                            data: &entry.data,
                        })
                })
            })
            .collect()
    }

    /// Returns matching variants for several names, preserving input-name and
    /// platform order.
    #[must_use]
    pub fn many<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
        platforms: PlatformMask,
    ) -> Vec<PlatformMatch<'static, T>> {
        names
            .into_iter()
            .flat_map(|name| self.multiple(name, platforms))
            .collect()
    }

    /// Exact lookup alias for a single name.
    #[must_use]
    pub fn one(&self, name: &str, platform: SpecificPlatform) -> Option<&T> {
        self.single(name, platform)
    }

    fn find_row(&self, name: &str) -> Option<&CompatibilityRow<T>> {
        let normalized = self.normalize(name);
        self.rows
            .iter()
            .find(|row| names_contain(row.names, normalized.as_ref()))
    }

    fn normalize<'a>(&self, name: &'a str) -> Cow<'a, str> {
        match self.normalizer {
            NameNormalizer::Modifier => normalize_modifier_name(name),
            NameNormalizer::Redirect => normalize_redirect_name(name),
            NameNormalizer::Plain => Cow::Borrowed(name),
        }
    }
}

fn names_contain(names: &[&str], query: &str) -> bool {
    names.contains(&query)
}

fn metadata_matches(metadata: &CompatibilityMetadata, query: &str) -> bool {
    metadata.name == query || metadata.aliases.contains(&query)
}

/// Normalizes modifier lookup names.
///
/// Any non-empty sequence made only of `_` denotes the canonical noop
/// modifier. Other names are retained; lookup otherwise remains exact.
#[must_use]
pub fn normalize_modifier_name(name: &str) -> Cow<'_, str> {
    if !name.is_empty() && name.bytes().all(|byte| byte == b'_') {
        Cow::Borrowed("_")
    } else {
        Cow::Borrowed(name)
    }
}

/// Normalizes a redirect name for compatibility lookup.
///
/// An `abp-resource:` prefix is removed and takes precedence over priority
/// parsing, matching the AGTree normalizer. Otherwise, a trailing colon followed
/// by an integer, including a negative integer, is treated as a priority suffix
/// and removed. Other colons and malformed suffixes are retained.
#[must_use]
pub fn normalize_redirect_name(name: &str) -> Cow<'_, str> {
    let prefix = "abp-resource:";
    if let Some(stripped) = name.strip_prefix(prefix) {
        return Cow::Borrowed(stripped);
    }
    if let Some((base, suffix)) = name.rsplit_once(':') {
        let integer = suffix
            .strip_prefix('-')
            .map_or(suffix, |without_sign| without_sign);
        if !integer.is_empty() && integer.bytes().all(|byte| byte.is_ascii_digit()) {
            return Cow::Owned(base.to_owned());
        }
    }
    Cow::Borrowed(name)
}

/// Parsed redirect-priority spelling.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RedirectPriority<'a> {
    /// Exact trailing integer, retaining a leading minus sign.
    pub raw: &'a str,
    /// Whether the integer is negative.
    pub negative: bool,
}

/// Redirect normalization details, including signed priority information.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct NormalizedRedirectName<'a> {
    /// Redirect identifier after removal of supported wrapper syntax.
    pub name: &'a str,
    /// Whether an `abp-resource:` prefix was present.
    pub abp_resource: bool,
    /// Parsed trailing integer priority, when present.
    pub priority: Option<RedirectPriority<'a>>,
}

/// Splits redirect wrapper/prefix syntax without parsing an expression body.
///
/// Unknown behavior returns the remaining text unchanged and `priority: None`.
#[must_use]
pub fn parse_redirect_name(name: &str) -> NormalizedRedirectName<'_> {
    let prefix = "abp-resource:";
    if let Some(stripped) = name.strip_prefix(prefix) {
        return NormalizedRedirectName {
            name: stripped,
            abp_resource: true,
            priority: None,
        };
    }
    if let Some((base, suffix)) = name.rsplit_once(':') {
        let digits = suffix.strip_prefix('-').unwrap_or(suffix);
        if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return NormalizedRedirectName {
                name: base,
                abp_resource: false,
                priority: Some(RedirectPriority {
                    raw: suffix,
                    negative: suffix.starts_with('-'),
                }),
            };
        }
    }
    NormalizedRedirectName {
        name,
        abp_resource: false,
        priority: None,
    }
}

static MODIFIERS: CompatibilityTable<ModifierData> = CompatibilityTable {
    rows: generated::MODIFIER_ROWS,
    normalizer: NameNormalizer::Modifier,
};

static REDIRECTS: CompatibilityTable<RedirectData> = CompatibilityTable {
    rows: generated::REDIRECT_ROWS,
    normalizer: NameNormalizer::Redirect,
};

static SCRIPTLETS: CompatibilityTable<ScriptletData> = CompatibilityTable {
    rows: generated::SCRIPTLET_ROWS,
    normalizer: NameNormalizer::Plain,
};

/// Returns the complete static modifier table.
#[must_use]
pub const fn modifiers() -> &'static CompatibilityTable<ModifierData> {
    &MODIFIERS
}

/// Returns the complete static redirect table.
#[must_use]
pub const fn redirects() -> &'static CompatibilityTable<RedirectData> {
    &REDIRECTS
}

/// Returns the complete static scriptlet table.
#[must_use]
pub const fn scriptlets() -> &'static CompatibilityTable<ScriptletData> {
    &SCRIPTLETS
}

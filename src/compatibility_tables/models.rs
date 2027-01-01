use super::{Platform, PlatformMask, SpecificPlatform};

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
    /// Git blob SHA of the exact copied metadata or behavior-evidence source.
    pub blob_sha: &'static str,
    /// SPDX license identifier for the source.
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

/// Consumer whose modifier parser and delivery stage are modeled separately.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ModifierConsumer {
    /// uBlock Origin's source and extension runtime.
    UBlockOrigin,
    /// uBlock Origin Lite's declarative-network compiler.
    UBlockOriginLite,
    /// Brave's pinned adblock-rust consumer.
    Brave,
    /// Firefox's pinned in-tree ETP consumer.
    Firefox,
    /// wBlock's parser and WebKit compiler.
    WBlock,
    /// wBlock's Safari WebExtension declarative-network compiler.
    WBlockSafariDnr,
}

/// One independently reviewed network-modifier processing stage.
///
/// These tags describe exact static admissions in a stage family; they do not
/// mean that this crate executes the stage. Consumer queries use `Source` with
/// `Mv2`, `Dnr`, `WebKit`, or the wBlock-specific `SafariDnr` lane. The
/// aggregate is supported only when every required stage retains the spelling.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ModifierStage {
    /// Recognition of the filter-list spelling.
    Source,
    /// MV2-style or native consumer request-processing admission.
    ///
    /// This family is used by uBlock Origin MV2, Brave, and Firefox, but the
    /// tag does not claim a running extension, browser, Gecko, or Chromium
    /// process.
    Mv2,
    /// Manifest V3 declarative network request compilation.
    Dnr,
    /// Native WebKit content-blocker translation.
    WebKit,
    /// wBlock Safari WebExtension DNR translation for admitted actions.
    ///
    /// Exact current admission is limited to `redirect` and `removeparam`.
    SafariDnr,
}

/// Exact modifier spellings admitted by one consumer at one processing stage.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConsumerModifierSet {
    /// Stable independently authored identity.
    pub identity: &'static str,
    /// Exact source evidence for this set.
    pub provenance: Provenance,
    /// Consumer represented by this set.
    pub consumer: ModifierConsumer,
    /// Processing stage represented by this set.
    pub stage: ModifierStage,
    /// Exact normalized spellings retained through this stage.
    pub names: &'static [&'static str],
}

/// Current consumer modifier shape absent from the generated MIT catalog.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConsumerModifierShape {
    /// Stable independently authored identity.
    pub identity: &'static str,
    /// Exact source evidence for this shape.
    pub provenance: Provenance,
    /// Consumer whose exact parser reviewed this shape.
    pub consumer: ModifierConsumer,
    /// Canonical spelling and aliases represented by this shape.
    pub names: &'static [&'static str],
    /// Modifier assignment, negation, and scope shape.
    pub data: ModifierData,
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
    /// Whether the resource requires a trusted filter-list and eligible resource context.
    pub requires_trust: bool,
    /// Provenance disposition for the `requires_trust` annotation.
    pub trust_provenance: ProvenanceKind,
}

/// Semantic role of a scriptlet argument for validation and conversion.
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
    /// A complete slash-delimited regular expression when regex syntax is used.
    RegularExpression,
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

/// Generated independently authored limited-value facts for scriptlet parameters.
pub(crate) struct ScriptletValueContract {
    pub identity: &'static str,
    pub syntax: &'static str,
    pub parameter: &'static str,
    pub cookie_scriptlets: &'static [&'static str],
    pub storage_scriptlets: &'static [&'static str],
    pub shared_keywords: &'static [&'static str],
    pub storage_keywords: &'static [&'static str],
    pub empty_array_keyword: &'static str,
    pub empty_object_keyword: &'static str,
    pub remove_keyword: &'static str,
    pub minimum_integer: i32,
    pub maximum_integer: i32,
    pub double_quoted_values: bool,
    pub ascii_case_folding: bool,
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
    /// Whether additional positional parameters are admitted after `parameters`.
    pub parameters_variadic: bool,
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

    /// Whether `platform` is governed by a consumer-specific resource catalog.
    #[doc(hidden)]
    fn uses_consumer_catalog(_platform: SpecificPlatform) -> bool
    where
        Self: Sized,
    {
        false
    }

    /// Resolves one exact consumer-resource name for `platform`.
    #[doc(hidden)]
    fn consumer_single(_name: &str, _platform: SpecificPlatform) -> Option<&'static Self>
    where
        Self: Sized,
    {
        None
    }

    /// Whether a consumer-specific catalog recognizes `name`, including names
    /// known to be resource payloads in another category.
    #[doc(hidden)]
    fn consumer_name_known(_name: &str, _platform: SpecificPlatform) -> bool
    where
        Self: Sized,
    {
        false
    }

    /// Whether `name` exists in any consumer-specific catalog for this record.
    #[doc(hidden)]
    fn consumer_exists(_name: &str) -> bool
    where
        Self: Sized,
    {
        false
    }

    /// Returns the complete consumer-specific catalog for `platform`.
    #[doc(hidden)]
    fn consumer_all(_platform: SpecificPlatform) -> &'static [Self]
    where
        Self: Sized,
    {
        &[]
    }

    /// Allocates the exact consumer records when generation cannot expose one
    /// homogeneous static slice for the selected platform.
    #[doc(hidden)]
    fn consumer_all_owned(_platform: SpecificPlatform) -> Vec<&'static Self>
    where
        Self: Sized,
    {
        Self::consumer_all(_platform).iter().collect()
    }
}

impl CompatibilityRecord for ModifierData {
    fn metadata(&self) -> &CompatibilityMetadata {
        &self.metadata
    }

    fn uses_consumer_catalog(platform: SpecificPlatform) -> bool {
        super::consumer_modifiers::is_exact_consumer(platform)
    }

    fn consumer_single(name: &str, platform: SpecificPlatform) -> Option<&'static Self> {
        matches!(
            super::consumer_modifiers::exact_support(platform, name),
            super::consumer_modifiers::ExactModifierSupport::Supported
        )
        .then(|| super::consumer_modifiers::exact_data(platform, name))
        .flatten()
    }

    fn consumer_name_known(name: &str, platform: SpecificPlatform) -> bool {
        super::consumer_modifiers::exact_support(platform, name)
            != super::consumer_modifiers::ExactModifierSupport::Unknown
    }

    fn consumer_exists(name: &str) -> bool {
        super::generated::CONSUMER_MODIFIER_SETS.iter().any(|set| {
            set.names
                .contains(&super::normalize_modifier_name(name).as_ref())
        })
    }

    fn consumer_all_owned(platform: SpecificPlatform) -> Vec<&'static Self> {
        let Some(consumer) = super::consumer_modifiers::shape_consumer_public(platform) else {
            return Vec::new();
        };
        super::generated::CONSUMER_MODIFIER_SHAPES
            .iter()
            .filter(|shape| {
                shape.consumer == consumer
                    && super::consumer_modifiers::exact_support(platform, shape.data.metadata.name)
                        == super::consumer_modifiers::ExactModifierSupport::Supported
            })
            .map(|shape| &shape.data)
            .collect()
    }
}

impl CompatibilityRecord for RedirectData {
    fn metadata(&self) -> &CompatibilityMetadata {
        &self.metadata
    }

    fn uses_consumer_catalog(platform: SpecificPlatform) -> bool {
        matches!(
            platform.product(),
            crate::nodes::AdblockProduct::UBlockOrigin
                | crate::nodes::AdblockProduct::Brave
                | crate::nodes::AdblockProduct::WBlock
        )
    }

    fn consumer_single(name: &str, platform: SpecificPlatform) -> Option<&'static Self> {
        if platform.product() == crate::nodes::AdblockProduct::UBlockOrigin {
            return Self::consumer_all(platform)
                .iter()
                .find(|data| consumer_resource_matches(data.metadata(), name, false));
        }
        // wBlock lowercases the token before looking up its lowercase catalog.
        let ignore_case = platform.product() == crate::nodes::AdblockProduct::WBlock;
        Self::consumer_all(platform).iter().find(|data| {
            data.metadata.name == name
                || (ignore_case && data.metadata.name.eq_ignore_ascii_case(name))
        })
    }

    fn consumer_name_known(name: &str, platform: SpecificPlatform) -> bool {
        Self::consumer_single(name, platform).is_some()
    }

    fn consumer_exists(name: &str) -> bool {
        super::generated::UBO_REDIRECT_DATA
            .iter()
            .chain(super::generated::BRAVE_REDIRECT_DATA.iter())
            .chain(super::generated::WBLOCK_REDIRECT_DATA)
            .any(|data| consumer_resource_matches(data.metadata(), name, false))
    }

    fn consumer_all(platform: SpecificPlatform) -> &'static [Self] {
        match platform.product() {
            crate::nodes::AdblockProduct::UBlockOrigin => super::generated::UBO_REDIRECT_DATA,
            crate::nodes::AdblockProduct::Brave => super::generated::BRAVE_REDIRECT_DATA,
            crate::nodes::AdblockProduct::WBlock => super::generated::WBLOCK_REDIRECT_DATA,
            _ => &[],
        }
    }
}

impl CompatibilityRecord for ScriptletData {
    fn metadata(&self) -> &CompatibilityMetadata {
        &self.metadata
    }

    fn uses_consumer_catalog(platform: SpecificPlatform) -> bool {
        matches!(
            platform.product(),
            crate::nodes::AdblockProduct::UBlockOrigin
                | crate::nodes::AdblockProduct::Brave
                | crate::nodes::AdblockProduct::WBlock
        )
    }

    fn consumer_name_known(name: &str, platform: SpecificPlatform) -> bool {
        Self::consumer_single(name, platform).is_some()
    }

    fn consumer_single(name: &str, platform: SpecificPlatform) -> Option<&'static Self> {
        if platform.product() == crate::nodes::AdblockProduct::UBlockOrigin {
            return Self::consumer_all(platform)
                .iter()
                .find(|data| consumer_resource_matches(data.metadata(), name, true));
        }
        if platform.product() == crate::nodes::AdblockProduct::WBlock {
            let exact = super::wblock_scriptlet_name(name)?;
            return super::WBLOCK_SCRIPTLET_DATA
                .iter()
                .find(|data| data.metadata.name == exact);
        }
        let catalog = Self::consumer_all(platform);
        if let Some(exact) = catalog.iter().find(|data| data.metadata.name == name) {
            return Some(exact);
        }
        if name.ends_with(".js") {
            return None;
        }
        catalog
            .iter()
            .find(|data| data.metadata.name.strip_suffix(".js") == Some(name))
    }

    fn consumer_exists(name: &str) -> bool {
        let ubo = super::generated::UBO_SCRIPTLET_DATA
            .iter()
            .any(|data| consumer_resource_matches(data.metadata(), name, true));
        let brave = super::generated::BRAVE_SCRIPTLET_DATA.iter().any(|data| {
            data.metadata.name == name
                || (!name.ends_with(".js") && data.metadata.name.strip_suffix(".js") == Some(name))
        });
        ubo || brave || super::wblock_scriptlet_name(name).is_some()
    }

    fn consumer_all(platform: SpecificPlatform) -> &'static [Self] {
        match platform.product() {
            crate::nodes::AdblockProduct::UBlockOrigin => super::generated::UBO_SCRIPTLET_DATA,
            crate::nodes::AdblockProduct::Brave => super::generated::BRAVE_SCRIPTLET_DATA,
            crate::nodes::AdblockProduct::WBlock => super::WBLOCK_SCRIPTLET_DATA,
            _ => &[],
        }
    }
}

fn consumer_resource_matches(
    metadata: &CompatibilityMetadata,
    name: &str,
    extensionless: bool,
) -> bool {
    std::iter::once(metadata.name)
        .chain(metadata.aliases.iter().copied())
        .any(|candidate| {
            candidate == name
                || (extensionless
                    && !name.ends_with(".js")
                    && candidate.strip_suffix(".js") == Some(name))
        })
}

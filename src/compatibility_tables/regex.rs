//! Explicit platform and context mapping for regular-expression pipelines.
//!
//! These descriptors record admitted processing stages without compiling or
//! executing a regular expression. A pipeline is deliberately ordered: a
//! source syntax may be valid before a later browser or native stage rejects
//! one of its capabilities. The catalog does not infer engine behavior from a
//! platform's legacy compatibility mask or output syntax.

use super::{Platform, PlatformAvailability, SpecificPlatform};
use crate::regex::{CapabilitySupport, RegexCapability, RegexContext, RegexProfile};

/// A regex implementation or syntax family used by one processing stage.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexEngine {
    /// JavaScript's ECMAScript regular-expression syntax.
    JavaScript,
    /// RE2-compatible syntax.
    Re2,
    /// Go's `regexp` syntax family.
    Go,
    /// The Rust `regex` syntax family.
    Rust,
    /// WebKit or Safari content-blocker regex handling.
    WebKit,
    /// AdGuard's proprietary CoreLibrary runtime.
    CoreLibrary,
    /// An unmodeled implementation.
    Opaque,
}

/// One ordered place where regex syntax is parsed, lowered, or evaluated.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexStage {
    /// Initial JavaScript-oriented source syntax.
    SourceJavaScript,
    /// Browser declarative network request lowering.
    DeclarativeNetwork,
    /// Consumer-native declarative network regex validation.
    NativeRegexValidation,
    /// WebKit or Safari content-blocker lowering.
    WebKitContentBlocker,
    /// JavaScript extension, scriptlet, or procedural runtime.
    RuntimeJavaScript,
    /// Rust parser or matcher runtime.
    RuntimeRust,
    /// AdGuard CoreLibrary native runtime.
    CoreLibraryRuntime,
    /// A deliberately unverified runtime.
    OpaqueRuntime,
}

/// Availability of the evidence represented by one regex stage.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexStageAvailability {
    /// The stage's syntax and stated capability bounds are statically modeled.
    Static,
    /// Native capacity or application is external to the static validator.
    CapacityUnverified,
}

/// The engine profile assigned to one ordered regex processing stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexStageProfile {
    stage: RegexStage,
    engine: RegexEngine,
    profile: RegexProfile,
    availability: RegexStageAvailability,
}

impl RegexStageProfile {
    /// Creates one stage with an independently owned static profile.
    #[must_use]
    pub const fn new(stage: RegexStage, engine: RegexEngine, profile: RegexProfile) -> Self {
        Self {
            stage,
            engine,
            profile,
            availability: RegexStageAvailability::Static,
        }
    }

    /// Creates one stage and records an external native-capacity boundary.
    #[must_use]
    pub const fn with_availability(mut self, availability: RegexStageAvailability) -> Self {
        self.availability = availability;
        self
    }

    /// Returns the processing stage represented by this profile.
    #[must_use]
    pub const fn stage(&self) -> RegexStage {
        self.stage
    }

    /// Returns the implementation family for this stage.
    #[must_use]
    pub const fn engine(&self) -> RegexEngine {
        self.engine
    }

    /// Returns the static syntax profile used by this stage.
    #[must_use]
    pub const fn profile(&self) -> &RegexProfile {
        &self.profile
    }

    /// Returns the evidence availability represented by this stage.
    #[must_use]
    pub const fn availability(&self) -> RegexStageAvailability {
        self.availability
    }
}

/// The admitted processing contract for one regex-bearing context.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegexContextBehavior {
    /// A present literal must be accepted by every profile in order.
    Pipeline(Vec<RegexStageProfile>),
    /// The target does not admit regular expressions in this context.
    Unsupported,
}

impl RegexContextBehavior {
    /// Creates an ordered pipeline.
    #[must_use]
    pub fn pipeline(profiles: impl IntoIterator<Item = RegexStageProfile>) -> Self {
        Self::Pipeline(profiles.into_iter().collect())
    }

    /// Creates a behavior that rejects a present regex.
    #[must_use]
    pub const fn unsupported() -> Self {
        Self::Unsupported
    }

    /// Returns the pipeline profiles, or `None` when the context is unsupported.
    #[must_use]
    pub fn stages(&self) -> Option<&[RegexStageProfile]> {
        match self {
            Self::Pipeline(stages) => Some(stages),
            Self::Unsupported => None,
        }
    }

    /// Returns whether a pipeline was declared for this context.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        matches!(self, Self::Pipeline(_))
    }
}

/// One concrete target's resolved behavior for a regex-bearing context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformRegexBehavior {
    platform: Platform,
    context: RegexContext,
    behavior: RegexContextBehavior,
}

impl PlatformRegexBehavior {
    /// Creates a resolved target and context behavior.
    #[must_use]
    pub fn new(
        platform: impl Into<Platform>,
        context: RegexContext,
        behavior: RegexContextBehavior,
    ) -> Self {
        Self {
            platform: platform.into(),
            context,
            behavior,
        }
    }

    /// Returns the concrete target represented by this result.
    #[must_use]
    pub const fn platform(&self) -> &Platform {
        &self.platform
    }

    /// Returns the concrete built-in identity for a built-in result.
    ///
    /// Custom query results retain their registered name and may still expose
    /// their inherited built-in compatibility identity through the registry.
    #[must_use]
    pub const fn specific_platform(&self) -> Option<SpecificPlatform> {
        self.platform.specific()
    }

    /// Returns the context represented by this result.
    #[must_use]
    pub const fn context(&self) -> RegexContext {
        self.context
    }

    /// Returns the admitted or unsupported context behavior.
    #[must_use]
    pub const fn behavior(&self) -> &RegexContextBehavior {
        &self.behavior
    }
}

fn javascript_stage(stage: RegexStage) -> RegexStageProfile {
    RegexStageProfile::new(
        stage,
        RegexEngine::JavaScript,
        RegexProfile::ecmascript_legacy(),
    )
}

fn javascript_runtime() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([javascript_stage(RegexStage::RuntimeJavaScript)])
}

fn procedural_selector_runtime() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([RegexStageProfile::new(
        RegexStage::RuntimeJavaScript,
        RegexEngine::JavaScript,
        RegexProfile::procedural_selector(),
    )])
}

fn declarative_network() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([
        javascript_stage(RegexStage::SourceJavaScript),
        RegexStageProfile::new(
            RegexStage::DeclarativeNetwork,
            RegexEngine::Re2,
            RegexProfile::re2(),
        ),
    ])
}

fn abp_declarative_network() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([
        javascript_stage(RegexStage::SourceJavaScript),
        RegexStageProfile::new(
            RegexStage::NativeRegexValidation,
            RegexEngine::Re2,
            RegexProfile::abp2dnr(),
        )
        .with_availability(RegexStageAvailability::CapacityUnverified),
    ])
}

fn declarative_transform(source: RegexStageProfile) -> RegexContextBehavior {
    RegexContextBehavior::pipeline([
        source,
        RegexStageProfile::new(
            RegexStage::DeclarativeNetwork,
            RegexEngine::Re2,
            RegexProfile::re2()
                .with_allowed_flags("gimuy")
                .with_capability_support(
                    RegexCapability::ReplacementCapture,
                    CapabilitySupport::Supported,
                )
                .with_capability_support(
                    RegexCapability::ReplacementMultiDigitCapture,
                    CapabilitySupport::Unsupported,
                )
                .with_capability_support(
                    RegexCapability::ReplacementNamedCapture,
                    CapabilitySupport::Unsupported,
                )
                .with_capability_support(
                    RegexCapability::ReplacementSpecialCapture,
                    CapabilitySupport::Unsupported,
                ),
        ),
    ])
}

fn wblock_declarative_network() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([
        RegexStageProfile::new(
            RegexStage::SourceJavaScript,
            RegexEngine::JavaScript,
            RegexProfile::wblock_source(),
        ),
        RegexStageProfile::new(
            RegexStage::RuntimeRust,
            RegexEngine::Rust,
            RegexProfile::wblock_runtime().with_allowed_flags("gimuy"),
        ),
        RegexStageProfile::new(
            RegexStage::DeclarativeNetwork,
            RegexEngine::Re2,
            RegexProfile::re2()
                .with_allowed_flags("gimuy")
                .with_capability_support(
                    RegexCapability::ReplacementCapture,
                    CapabilitySupport::Supported,
                )
                .with_capability_support(
                    RegexCapability::ReplacementMultiDigitCapture,
                    CapabilitySupport::Unsupported,
                )
                .with_capability_support(
                    RegexCapability::ReplacementNamedCapture,
                    CapabilitySupport::Unsupported,
                )
                .with_capability_support(
                    RegexCapability::ReplacementSpecialCapture,
                    CapabilitySupport::Unsupported,
                ),
        ),
    ])
}

fn adguard_declarative_transform() -> RegexContextBehavior {
    declarative_transform(javascript_stage(RegexStage::SourceJavaScript))
}

fn webkit_network() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([RegexStageProfile::new(
        RegexStage::WebKitContentBlocker,
        RegexEngine::WebKit,
        RegexProfile::webkit(),
    )])
}

fn brave_network() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([RegexStageProfile::new(
        RegexStage::RuntimeRust,
        RegexEngine::Rust,
        RegexProfile::brave_runtime(),
    )])
}

fn firefox_network() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([RegexStageProfile::new(
        RegexStage::RuntimeRust,
        RegexEngine::Rust,
        RegexProfile::firefox_etp_runtime(),
    )])
}

fn wblock_content_blocker_network() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([
        RegexStageProfile::new(
            RegexStage::SourceJavaScript,
            RegexEngine::JavaScript,
            RegexProfile::wblock_source(),
        ),
        RegexStageProfile::new(
            RegexStage::WebKitContentBlocker,
            RegexEngine::WebKit,
            RegexProfile::wblock_webkit(),
        ),
    ])
}

fn wblock_extension_network() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([
        RegexStageProfile::new(
            RegexStage::SourceJavaScript,
            RegexEngine::JavaScript,
            RegexProfile::wblock_source(),
        ),
        RegexStageProfile::new(
            RegexStage::WebKitContentBlocker,
            RegexEngine::WebKit,
            RegexProfile::wblock_webkit(),
        ),
        RegexStageProfile::new(
            RegexStage::RuntimeRust,
            RegexEngine::Rust,
            RegexProfile::wblock_runtime(),
        ),
    ])
}

fn wblock_remove_param() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([
        RegexStageProfile::new(
            RegexStage::SourceJavaScript,
            RegexEngine::JavaScript,
            RegexProfile::wblock_source(),
        ),
        RegexStageProfile::new(
            RegexStage::RuntimeRust,
            RegexEngine::Rust,
            RegexProfile::wblock_runtime(),
        ),
        RegexStageProfile::new(
            RegexStage::OpaqueRuntime,
            RegexEngine::Opaque,
            RegexProfile::opaque(),
        ),
    ])
}

fn opaque_core() -> RegexContextBehavior {
    RegexContextBehavior::pipeline([RegexStageProfile::new(
        RegexStage::CoreLibraryRuntime,
        RegexEngine::CoreLibrary,
        RegexProfile::opaque(),
    )])
}

#[derive(Copy, Clone)]
enum PlatformRegexFamily {
    AdgCore,
    AdgAndroidContentBlocker,
    AdgAppleContentBlocker,
    AdgLegacyExtension { firefox: bool },
    AdgMv3Extension,
    UboLegacyExtension { firefox: bool },
    UboMv3Extension,
    AbpLegacyExtension,
    AbpMv3Extension,
    WblockContentBlocker,
    WblockExtension,
    BraveNative,
    BraveIos,
    FirefoxEtp,
}

impl PlatformRegexFamily {
    const fn for_platform(platform: SpecificPlatform) -> Option<Self> {
        use SpecificPlatform as P;
        Some(match platform {
            P::AdgOsWindows | P::AdgOsMac | P::AdgOsAndroid => Self::AdgCore,
            P::AdgCbAndroid => Self::AdgAndroidContentBlocker,
            P::AdgCbIos | P::AdgCbSafari => Self::AdgAppleContentBlocker,
            P::AdgExtChrome | P::AdgExtOpera | P::AdgExtEdge => {
                Self::AdgLegacyExtension { firefox: false }
            }
            P::AdgExtFirefox => Self::AdgLegacyExtension { firefox: true },
            P::AdgExtChromeMv3 | P::AdgExtOperaMv3 | P::AdgExtEdgeMv3 => Self::AdgMv3Extension,
            P::UboExtChrome | P::UboExtOpera | P::UboExtEdge => {
                Self::UboLegacyExtension { firefox: false }
            }
            P::UboExtFirefox => Self::UboLegacyExtension { firefox: true },
            P::UboExtChromeMv3 | P::UboExtOperaMv3 | P::UboExtEdgeMv3 | P::UboExtSafariMv3 => {
                Self::UboMv3Extension
            }
            P::UboExtFirefoxMv3 => Self::UboMv3Extension,
            P::AbpExtChrome | P::AbpExtOpera | P::AbpExtEdge | P::AbpExtFirefox => {
                Self::AbpLegacyExtension
            }
            P::AbpExtChromeMv3 | P::AbpExtOperaMv3 | P::AbpExtEdgeMv3 => Self::AbpMv3Extension,
            P::WblockCbMacos | P::WblockCbIos | P::WblockCbIpados | P::WblockCbVisionos => {
                Self::WblockContentBlocker
            }
            P::WblockExtSafariMacos
            | P::WblockExtSafariIos
            | P::WblockExtSafariIpados
            | P::WblockExtSafariVisionos => Self::WblockExtension,
            P::BraveOsLinux | P::BraveOsWindows | P::BraveOsMacos | P::BraveOsAndroid => {
                Self::BraveNative
            }
            P::BraveOsIos => Self::BraveIos,
            P::FirefoxOsLinux | P::FirefoxOsWindows | P::FirefoxOsMacos | P::FirefoxOsAndroid => {
                Self::FirefoxEtp
            }
            P::AdgExtFirefoxMv3 | P::AbpExtFirefoxMv3 => return None,
        })
    }

    fn behavior(self, context: RegexContext) -> RegexContextBehavior {
        use RegexContext as C;
        match self {
            Self::AdgCore => match context {
                C::NetworkPattern
                | C::DomainItem
                | C::CosmeticDomainItem
                | C::HeaderValue
                | C::HlsValue
                | C::RemoveParamValue
                | C::ReplaceValue
                | C::UrlTransformValue
                | C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument
                | C::ProceduralSelector => opaque_core(),
                C::MatchesPath => RegexContextBehavior::Unsupported,
            },
            Self::AdgAndroidContentBlocker => RegexContextBehavior::Unsupported,
            Self::AdgAppleContentBlocker => match context {
                C::NetworkPattern => webkit_network(),
                C::DomainItem
                | C::CosmeticDomainItem
                | C::HeaderValue
                | C::HlsValue
                | C::RemoveParamValue
                | C::ReplaceValue
                | C::UrlTransformValue
                | C::MatchesPath
                | C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument
                | C::ProceduralSelector => RegexContextBehavior::Unsupported,
            },
            Self::AdgLegacyExtension { firefox } => match context {
                C::NetworkPattern
                | C::DomainItem
                | C::CosmeticDomainItem
                | C::HeaderValue
                | C::RemoveParamValue
                | C::UrlTransformValue
                | C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument
                | C::ProceduralSelector => javascript_runtime(),
                C::ReplaceValue if firefox => javascript_runtime(),
                C::HlsValue | C::MatchesPath | C::ReplaceValue => RegexContextBehavior::Unsupported,
            },
            Self::AdgMv3Extension => match context {
                C::NetworkPattern => declarative_network(),
                C::UrlTransformValue => adguard_declarative_transform(),
                C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument
                | C::ProceduralSelector => javascript_runtime(),
                C::HeaderValue
                | C::RemoveParamValue
                | C::DomainItem
                | C::CosmeticDomainItem
                | C::HlsValue
                | C::ReplaceValue
                | C::MatchesPath => RegexContextBehavior::Unsupported,
            },
            Self::UboLegacyExtension { firefox } => match context {
                C::NetworkPattern
                | C::DomainItem
                | C::CosmeticDomainItem
                | C::HeaderValue
                | C::RemoveParamValue
                | C::MatchesPath
                | C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument => javascript_runtime(),
                C::ProceduralSelector => procedural_selector_runtime(),
                C::ReplaceValue if firefox => javascript_runtime(),
                C::HlsValue | C::UrlTransformValue | C::ReplaceValue => {
                    RegexContextBehavior::Unsupported
                }
            },
            Self::UboMv3Extension => match context {
                C::NetworkPattern => declarative_network(),
                C::MatchesPath | C::JsonPathInline | C::JsonPathNeedle | C::ScriptletArgument => {
                    javascript_runtime()
                }
                C::ProceduralSelector => procedural_selector_runtime(),
                C::HeaderValue
                | C::RemoveParamValue
                | C::ReplaceValue
                | C::DomainItem
                | C::CosmeticDomainItem
                | C::HlsValue
                | C::UrlTransformValue => RegexContextBehavior::Unsupported,
            },
            Self::AbpLegacyExtension => match context {
                C::NetworkPattern
                | C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument
                | C::ProceduralSelector => javascript_runtime(),
                C::DomainItem
                | C::CosmeticDomainItem
                | C::HeaderValue
                | C::HlsValue
                | C::RemoveParamValue
                | C::ReplaceValue
                | C::UrlTransformValue
                | C::MatchesPath => RegexContextBehavior::Unsupported,
            },
            Self::AbpMv3Extension => match context {
                C::NetworkPattern => abp_declarative_network(),
                C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument
                | C::ProceduralSelector => javascript_runtime(),
                C::DomainItem
                | C::CosmeticDomainItem
                | C::HeaderValue
                | C::HlsValue
                | C::RemoveParamValue
                | C::ReplaceValue
                | C::UrlTransformValue
                | C::MatchesPath => RegexContextBehavior::Unsupported,
            },
            Self::WblockContentBlocker => match context {
                C::NetworkPattern | C::DomainItem => wblock_content_blocker_network(),
                C::CosmeticDomainItem
                | C::HeaderValue
                | C::HlsValue
                | C::RemoveParamValue
                | C::ReplaceValue
                | C::UrlTransformValue
                | C::MatchesPath
                | C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument
                | C::ProceduralSelector => RegexContextBehavior::Unsupported,
            },
            Self::WblockExtension => match context {
                C::NetworkPattern | C::DomainItem => wblock_content_blocker_network(),
                C::CosmeticDomainItem => wblock_extension_network(),
                C::RemoveParamValue => wblock_remove_param(),
                C::UrlTransformValue => wblock_declarative_network(),
                C::MatchesPath
                | C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument
                | C::ProceduralSelector => javascript_runtime(),
                C::HeaderValue | C::HlsValue | C::ReplaceValue => RegexContextBehavior::Unsupported,
            },
            Self::BraveNative | Self::BraveIos => match context {
                C::NetworkPattern => brave_network(),
                C::MatchesPath => RegexContextBehavior::Unsupported,
                C::ScriptletArgument => javascript_runtime(),
                C::DomainItem
                | C::CosmeticDomainItem
                | C::HeaderValue
                | C::HlsValue
                | C::RemoveParamValue
                | C::ReplaceValue
                | C::UrlTransformValue
                | C::JsonPathInline
                | C::JsonPathNeedle
                | C::ProceduralSelector => RegexContextBehavior::Unsupported,
            },
            Self::FirefoxEtp => match context {
                C::NetworkPattern => firefox_network(),
                C::DomainItem
                | C::CosmeticDomainItem
                | C::HeaderValue
                | C::HlsValue
                | C::RemoveParamValue
                | C::ReplaceValue
                | C::UrlTransformValue
                | C::MatchesPath
                | C::JsonPathInline
                | C::JsonPathNeedle
                | C::ScriptletArgument
                | C::ProceduralSelector => RegexContextBehavior::Unsupported,
            },
        }
    }
}

/// Resolves the explicit built-in behavior for `platform` and `context`.
///
/// `None` is reserved for an impossible catalog gap. Available catalog
/// entries always resolve. Known unavailable entries are deliberately returned
/// as [`RegexContextBehavior::Unsupported`] rather than inheriting a base
/// product's behavior.
#[must_use]
pub fn built_in_regex_behavior(
    platform: SpecificPlatform,
    context: RegexContext,
) -> Option<PlatformRegexBehavior> {
    let behavior = if platform.availability() != PlatformAvailability::Available {
        RegexContextBehavior::Unsupported
    } else {
        PlatformRegexFamily::for_platform(platform)?.behavior(context)
    };
    Some(PlatformRegexBehavior::new(
        Platform::from(platform),
        context,
        behavior,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_context_resolves() {
        for platform in SpecificPlatform::KNOWN_ALL {
            for context in RegexContext::ALL {
                assert!(
                    built_in_regex_behavior(*platform, *context).is_some(),
                    "{platform:?} {context:?}"
                );
            }
        }
    }

    #[test]
    fn unavailable_targets_are_never_reactivated() {
        for platform in SpecificPlatform::KNOWN_ALL {
            if platform.availability().is_available() {
                continue;
            }
            for context in RegexContext::ALL {
                assert_eq!(
                    built_in_regex_behavior(*platform, *context)
                        .expect("catalog entry")
                        .behavior(),
                    &RegexContextBehavior::Unsupported
                );
            }
        }
    }

    #[test]
    fn descriptors_are_product_specific() {
        let mv3 = built_in_regex_behavior(
            SpecificPlatform::AdgExtChromeMv3,
            RegexContext::NetworkPattern,
        )
        .expect("MV3 behavior");
        let legacy =
            built_in_regex_behavior(SpecificPlatform::AdgExtChrome, RegexContext::NetworkPattern)
                .expect("legacy behavior");
        assert_eq!(
            mv3.behavior()
                .stages()
                .expect("MV3 pipeline")
                .iter()
                .map(RegexStageProfile::engine)
                .collect::<Vec<_>>(),
            [RegexEngine::JavaScript, RegexEngine::Re2]
        );
        assert_eq!(
            legacy
                .behavior()
                .stages()
                .expect("legacy pipeline")
                .iter()
                .map(RegexStageProfile::stage)
                .collect::<Vec<_>>(),
            [RegexStage::RuntimeJavaScript]
        );
        assert_eq!(
            SpecificPlatform::WblockExtSafariMacos.product(),
            crate::nodes::AdblockProduct::WBlock
        );

        let abp = built_in_regex_behavior(
            SpecificPlatform::AbpExtChromeMv3,
            RegexContext::NetworkPattern,
        )
        .expect("ABP MV3 behavior");
        let abp_stages = abp.behavior().stages().expect("ABP MV3 pipeline");
        assert_eq!(abp_stages.len(), 2);
        assert_eq!(abp_stages[1].stage(), RegexStage::NativeRegexValidation);
        assert_eq!(
            abp_stages[1].availability(),
            RegexStageAvailability::CapacityUnverified
        );
    }

    #[test]
    fn wblock_orders_source_translation_and_consumer_runtime_stages() {
        let content_blocker = built_in_regex_behavior(
            SpecificPlatform::WblockCbMacos,
            RegexContext::NetworkPattern,
        )
        .expect("wBlock content blocker");
        assert_eq!(
            content_blocker
                .behavior()
                .stages()
                .expect("content-blocker pipeline")
                .iter()
                .map(|stage| (stage.stage(), stage.engine()))
                .collect::<Vec<_>>(),
            [
                (RegexStage::SourceJavaScript, RegexEngine::JavaScript),
                (RegexStage::WebKitContentBlocker, RegexEngine::WebKit),
            ]
        );

        let extension = built_in_regex_behavior(
            SpecificPlatform::WblockExtSafariMacos,
            RegexContext::NetworkPattern,
        )
        .expect("wBlock extension");
        assert_eq!(
            extension
                .behavior()
                .stages()
                .expect("extension pipeline")
                .iter()
                .map(|stage| (stage.stage(), stage.engine()))
                .collect::<Vec<_>>(),
            [
                (RegexStage::SourceJavaScript, RegexEngine::JavaScript),
                (RegexStage::WebKitContentBlocker, RegexEngine::WebKit),
            ]
        );
        let cosmetic_domain = built_in_regex_behavior(
            SpecificPlatform::WblockExtSafariMacos,
            RegexContext::CosmeticDomainItem,
        )
        .expect("wBlock extension cosmetic scope");
        assert_eq!(
            cosmetic_domain
                .behavior()
                .stages()
                .expect("extension cosmetic-domain pipeline")
                .iter()
                .map(|stage| (stage.stage(), stage.engine()))
                .collect::<Vec<_>>(),
            [
                (RegexStage::SourceJavaScript, RegexEngine::JavaScript),
                (RegexStage::WebKitContentBlocker, RegexEngine::WebKit),
                (RegexStage::RuntimeRust, RegexEngine::Rust),
            ]
        );
    }

    #[test]
    fn brave_uses_paired_runtime_boundaries() {
        for platform in [
            SpecificPlatform::BraveOsLinux,
            SpecificPlatform::BraveOsWindows,
            SpecificPlatform::BraveOsMacos,
            SpecificPlatform::BraveOsAndroid,
            SpecificPlatform::BraveOsIos,
        ] {
            let network = built_in_regex_behavior(platform, RegexContext::NetworkPattern)
                .expect("Brave network regex behavior");
            assert_eq!(
                network
                    .behavior()
                    .stages()
                    .expect("Brave runtime pipeline")
                    .iter()
                    .map(RegexStageProfile::engine)
                    .collect::<Vec<_>>(),
                [RegexEngine::Rust]
            );
            let matches_path = built_in_regex_behavior(platform, RegexContext::MatchesPath)
                .expect("Brave matches-path boundary");
            assert!(matches_path.behavior().stages().is_none());
            let scriptlet = built_in_regex_behavior(platform, RegexContext::ScriptletArgument)
                .expect("Brave scriptlet behavior");
            assert_eq!(
                scriptlet
                    .behavior()
                    .stages()
                    .expect("Brave scriptlet pipeline")
                    .iter()
                    .map(RegexStageProfile::engine)
                    .collect::<Vec<_>>(),
                [RegexEngine::JavaScript]
            );
            for context in [
                RegexContext::DomainItem,
                RegexContext::RemoveParamValue,
                RegexContext::ReplaceValue,
            ] {
                assert!(
                    built_in_regex_behavior(platform, context)
                        .expect("Brave unsupported context")
                        .behavior()
                        .stages()
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn firefox_uses_only_the_etp_rust_network_boundary() {
        for platform in [
            SpecificPlatform::FirefoxOsLinux,
            SpecificPlatform::FirefoxOsWindows,
            SpecificPlatform::FirefoxOsMacos,
            SpecificPlatform::FirefoxOsAndroid,
        ] {
            let network = built_in_regex_behavior(platform, RegexContext::NetworkPattern)
                .expect("Firefox network behavior");
            assert_eq!(
                network
                    .behavior()
                    .stages()
                    .expect("Firefox ETP pipeline")
                    .iter()
                    .map(RegexStageProfile::engine)
                    .collect::<Vec<_>>(),
                [RegexEngine::Rust]
            );
            for context in [
                RegexContext::DomainItem,
                RegexContext::RemoveParamValue,
                RegexContext::MatchesPath,
                RegexContext::ScriptletArgument,
            ] {
                assert!(
                    built_in_regex_behavior(platform, context)
                        .expect("Firefox unsupported context")
                        .behavior()
                        .stages()
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn mv3_modifier_pipelines_match_each_declared_engine_boundary() {
        for platform in [
            SpecificPlatform::AdgExtChromeMv3,
            SpecificPlatform::AdgExtOperaMv3,
            SpecificPlatform::AdgExtEdgeMv3,
        ] {
            assert!(
                built_in_regex_behavior(platform, RegexContext::HeaderValue)
                    .expect("header behavior")
                    .behavior()
                    .stages()
                    .is_none()
            );
            assert!(
                built_in_regex_behavior(platform, RegexContext::RemoveParamValue)
                    .expect("removeparam behavior")
                    .behavior()
                    .stages()
                    .is_none()
            );
            let transform =
                built_in_regex_behavior(platform, RegexContext::UrlTransformValue).expect("DNR");
            assert_eq!(
                transform
                    .behavior()
                    .stages()
                    .expect("urltransform pipeline")
                    .iter()
                    .map(RegexStageProfile::engine)
                    .collect::<Vec<_>>(),
                [RegexEngine::JavaScript, RegexEngine::Re2]
            );
        }

        for platform in [
            SpecificPlatform::UboExtChromeMv3,
            SpecificPlatform::UboExtOperaMv3,
            SpecificPlatform::UboExtEdgeMv3,
            SpecificPlatform::UboExtFirefoxMv3,
            SpecificPlatform::UboExtSafariMv3,
        ] {
            for context in [
                RegexContext::HeaderValue,
                RegexContext::RemoveParamValue,
                RegexContext::ReplaceValue,
            ] {
                assert!(
                    built_in_regex_behavior(platform, context)
                        .expect("uBOL context")
                        .behavior()
                        .stages()
                        .is_none(),
                    "{platform:?} {context:?}"
                );
            }
        }
    }

    #[test]
    fn wblock_modifier_pipelines_keep_runtime_and_dnr_stages_distinct() {
        let remove_param = built_in_regex_behavior(
            SpecificPlatform::WblockExtSafariMacos,
            RegexContext::RemoveParamValue,
        )
        .expect("wBlock removeparam");
        assert_eq!(
            remove_param
                .behavior()
                .stages()
                .expect("removeparam pipeline")
                .iter()
                .map(RegexStageProfile::engine)
                .collect::<Vec<_>>(),
            [
                RegexEngine::JavaScript,
                RegexEngine::Rust,
                RegexEngine::Opaque
            ]
        );

        let transform = built_in_regex_behavior(
            SpecificPlatform::WblockExtSafariMacos,
            RegexContext::UrlTransformValue,
        )
        .expect("wBlock URL transform");
        assert_eq!(
            transform
                .behavior()
                .stages()
                .expect("urltransform pipeline")
                .iter()
                .map(RegexStageProfile::engine)
                .collect::<Vec<_>>(),
            [RegexEngine::JavaScript, RegexEngine::Rust, RegexEngine::Re2]
        );
    }
}

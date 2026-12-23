use std::borrow::Cow;
use std::fmt;

use super::{
    ConsumerModifierSet, FeatureSupport, GenericPlatform, ModifierConsumer, ModifierData,
    ModifierStage, Platform, PlatformQueryError, SpecificPlatform, generated, modifiers,
    normalize_modifier_name,
};
use crate::nodes::AdblockProduct;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct StagePlan {
    consumer: ModifierConsumer,
    stage: ModifierStage,
}

const UBO_MV2: [StagePlan; 2] = [
    StagePlan {
        consumer: ModifierConsumer::UBlockOrigin,
        stage: ModifierStage::Source,
    },
    StagePlan {
        consumer: ModifierConsumer::UBlockOrigin,
        stage: ModifierStage::Mv2,
    },
];
const UBO_DNR: [StagePlan; 2] = [
    StagePlan {
        consumer: ModifierConsumer::UBlockOrigin,
        stage: ModifierStage::Source,
    },
    StagePlan {
        consumer: ModifierConsumer::UBlockOriginLite,
        stage: ModifierStage::Dnr,
    },
];
const BRAVE_MV2: [StagePlan; 2] = [
    StagePlan {
        consumer: ModifierConsumer::Brave,
        stage: ModifierStage::Source,
    },
    StagePlan {
        consumer: ModifierConsumer::Brave,
        stage: ModifierStage::Mv2,
    },
];
const FIREFOX_MV2: [StagePlan; 2] = [
    StagePlan {
        consumer: ModifierConsumer::Firefox,
        stage: ModifierStage::Source,
    },
    StagePlan {
        consumer: ModifierConsumer::Firefox,
        stage: ModifierStage::Mv2,
    },
];
const WBLOCK_WEBKIT: [StagePlan; 2] = [
    StagePlan {
        consumer: ModifierConsumer::WBlock,
        stage: ModifierStage::Source,
    },
    StagePlan {
        consumer: ModifierConsumer::WBlock,
        stage: ModifierStage::WebKit,
    },
];
const WBLOCK_SAFARI_DNR: [StagePlan; 2] = [
    StagePlan {
        consumer: ModifierConsumer::WBlock,
        stage: ModifierStage::Source,
    },
    StagePlan {
        consumer: ModifierConsumer::WBlockSafariDnr,
        stage: ModifierStage::SafariDnr,
    },
];

impl fmt::Display for ModifierStage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Source => "source",
            Self::Mv2 => "MV2",
            Self::Dnr => "DNR",
            Self::WebKit => "WebKit",
            Self::SafariDnr => "Safari DNR",
        })
    }
}

/// One exact static stage result in a consumer modifier pipeline.
///
/// The result records reviewed source spelling/delivery evidence, not execution
/// by a browser, WebKit, Gecko, or Chromium installation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ModifierStageSupport {
    stage: ModifierStage,
    support: FeatureSupport,
}

impl ModifierStageSupport {
    /// Returns the processing stage.
    #[must_use]
    pub const fn stage(self) -> ModifierStage {
        self.stage
    }

    /// Returns support at this stage.
    #[must_use]
    pub const fn support(self) -> FeatureSupport {
        self.support
    }

    /// Returns whether the spelling is retained through this stage.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        self.support.is_supported()
    }
}

/// Exact stage-by-stage support for one concrete consumer platform.
///
/// The stage families are consumer-specific: uBlock Origin MV2, Brave, and
/// Firefox use source then `Mv2`; uBlock Origin Lite uses source then `Dnr`;
/// wBlock normally uses source then `WebKit`; only wBlock Safari-extension
/// `redirect` and `removeparam` use source then `SafariDnr`. Aggregate support
/// requires both stages, so recognition alone cannot become delivery support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformModifierSupport {
    platform: Platform,
    modifier: Box<str>,
    stages: Vec<ModifierStageSupport>,
    support: FeatureSupport,
}

impl PlatformModifierSupport {
    /// Returns the concrete platform represented by this result.
    #[must_use]
    pub const fn platform(&self) -> &Platform {
        &self.platform
    }

    /// Returns the exact normalized modifier spelling.
    #[must_use]
    pub fn modifier(&self) -> &str {
        &self.modifier
    }

    /// Returns the ordered source and delivery-stage evidence results.
    #[must_use]
    pub fn stages(&self) -> &[ModifierStageSupport] {
        &self.stages
    }

    /// Returns the aggregate static state: every required stage must be usable.
    #[must_use]
    pub const fn support(&self) -> FeatureSupport {
        self.support
    }

    /// Returns whether the modifier survives every required stage.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        self.support.is_supported()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExactModifierSupport {
    Supported,
    Unsupported(ModifierStage),
    Unknown,
    Ambiguous(ModifierStage, usize),
}

fn pipeline(platform: SpecificPlatform, modifier: Option<&str>) -> Option<&'static [StagePlan]> {
    use SpecificPlatform as S;

    match platform {
        S::UboExtChrome | S::UboExtOpera | S::UboExtEdge | S::UboExtFirefox => Some(&UBO_MV2),
        S::UboExtChromeMv3
        | S::UboExtOperaMv3
        | S::UboExtEdgeMv3
        | S::UboExtFirefoxMv3
        | S::UboExtSafariMv3 => Some(&UBO_DNR),
        S::BraveOsLinux
        | S::BraveOsWindows
        | S::BraveOsMacos
        | S::BraveOsAndroid
        | S::BraveOsIos => Some(&BRAVE_MV2),
        S::FirefoxOsLinux | S::FirefoxOsWindows | S::FirefoxOsMacos | S::FirefoxOsAndroid => {
            Some(&FIREFOX_MV2)
        }
        S::WblockCbMacos | S::WblockCbIos | S::WblockCbIpados | S::WblockCbVisionos => {
            Some(&WBLOCK_WEBKIT)
        }
        S::WblockExtSafariMacos
        | S::WblockExtSafariIos
        | S::WblockExtSafariIpados
        | S::WblockExtSafariVisionos => Some(
            if modifier
                .is_some_and(|name| matches!(name, "redirect" | "removeparam" | "uritransform"))
            {
                &WBLOCK_SAFARI_DNR
            } else {
                &WBLOCK_WEBKIT
            },
        ),
        _ => None,
    }
}

pub(crate) fn is_exact_consumer(platform: SpecificPlatform) -> bool {
    pipeline(platform, None).is_some()
}

fn normalized(name: &str) -> Cow<'_, str> {
    normalize_modifier_name(name)
}

fn matching_sets(plan: StagePlan, name: &str) -> Vec<&'static ConsumerModifierSet> {
    let name = normalized(name);
    generated::CONSUMER_MODIFIER_SETS
        .iter()
        .filter(|set| set.consumer == plan.consumer && set.stage == plan.stage)
        .filter(|set| set.names.contains(&name.as_ref()))
        .collect()
}

fn known_consumer_name(name: &str) -> bool {
    let name = normalized(name);
    modifiers().exists_any(name.as_ref())
        || generated::CONSUMER_MODIFIER_SHAPES
            .iter()
            .any(|shape| shape.names.contains(&name.as_ref()))
        || generated::CONSUMER_MODIFIER_SETS
            .iter()
            .any(|set| set.names.contains(&name.as_ref()))
}

pub(crate) fn known_consumer_name_public(name: &str) -> bool {
    known_consumer_name(name)
}

pub(crate) fn exact_support(platform: SpecificPlatform, name: &str) -> ExactModifierSupport {
    let Some(stages) = pipeline(platform, Some(name)) else {
        return ExactModifierSupport::Unknown;
    };
    for plan in stages {
        if wblock_webkit_semantics_unsupported(platform, plan.stage, name) {
            return ExactModifierSupport::Unsupported(plan.stage);
        }
        let matching = matching_sets(*plan, name);
        if matching.len() > 1 {
            return ExactModifierSupport::Ambiguous(plan.stage, matching.len());
        }
        if matching.is_empty() {
            return if plan.stage == ModifierStage::Source && !known_consumer_name(name) {
                ExactModifierSupport::Unknown
            } else {
                ExactModifierSupport::Unsupported(plan.stage)
            };
        }
    }
    ExactModifierSupport::Supported
}

pub(crate) fn exact_stage_results(
    platform: SpecificPlatform,
    name: &str,
) -> Option<Vec<ModifierStageSupport>> {
    let plans = pipeline(platform, Some(name))?;
    let mut results = Vec::with_capacity(plans.len());
    for plan in plans {
        results.push(ModifierStageSupport {
            stage: plan.stage,
            support: if wblock_webkit_semantics_unsupported(platform, plan.stage, name) {
                FeatureSupport::Unsupported
            } else if matching_sets(*plan, name).len() == 1 {
                FeatureSupport::Supported
            } else {
                FeatureSupport::Unsupported
            },
        });
    }

    Some(results)
}

fn wblock_webkit_semantics_unsupported(
    platform: SpecificPlatform,
    stage: ModifierStage,
    name: &str,
) -> bool {
    platform.is_wblock_content_blocker()
        && stage == ModifierStage::WebKit
        && matches!(name, "redirect" | "redirect-rule" | "rewrite")
}

const fn shape_consumer(platform: SpecificPlatform) -> Option<ModifierConsumer> {
    match platform.product() {
        AdblockProduct::UBlockOrigin => Some(ModifierConsumer::UBlockOrigin),
        AdblockProduct::Brave => Some(ModifierConsumer::Brave),
        AdblockProduct::Firefox => Some(ModifierConsumer::Firefox),
        AdblockProduct::WBlock => Some(ModifierConsumer::WBlock),
        _ => None,
    }
}

pub(crate) const fn shape_consumer_public(platform: SpecificPlatform) -> Option<ModifierConsumer> {
    shape_consumer(platform)
}

fn canonical_lookup_name(name: &str) -> &str {
    match name {
        "beacon" => "ping",
        "queryprune" => "removeparam",
        "strict-first-party" => "strict1p",
        "strict-third-party" => "strict3p",
        _ => name,
    }
}

pub(crate) fn exact_data(platform: SpecificPlatform, name: &str) -> Option<&'static ModifierData> {
    if !is_exact_consumer(platform) {
        return None;
    }
    let name = normalized(name);
    if let Some(consumer) = shape_consumer(platform)
        && let Some(shape) = generated::CONSUMER_MODIFIER_SHAPES
            .iter()
            .find(|shape| shape.consumer == consumer && shape.names.contains(&name.as_ref()))
    {
        return Some(&shape.data);
    }
    modifiers()
        .multiple(
            canonical_lookup_name(name.as_ref()),
            GenericPlatform::UboAny.mask(),
        )
        .into_iter()
        .next()
        .map(|matched| matched.data)
}

pub(crate) fn exact_identity(platform: SpecificPlatform, name: &str) -> Option<&'static str> {
    if !is_exact_consumer(platform) {
        return None;
    }
    let name = normalized(name);
    let consumer = shape_consumer(platform)?;
    if let Some(shape) = generated::CONSUMER_MODIFIER_SHAPES
        .iter()
        .find(|shape| shape.consumer == consumer && shape.names.contains(&name.as_ref()))
    {
        return Some(shape.identity);
    }
    modifiers()
        .row(canonical_lookup_name(name.as_ref()))
        .map(|row| row.identity)
}

pub(crate) fn platform_result(
    platform: Platform,
    specific: SpecificPlatform,
    name: &str,
) -> Result<PlatformModifierSupport, PlatformQueryError> {
    let stages = exact_stage_results(specific, name).ok_or_else(|| {
        PlatformQueryError::UndefinedSupport {
            platform: platform.clone(),
            feature: super::SyntaxFeature::network_modifier(name),
        }
    })?;
    let support = match exact_support(specific, name) {
        ExactModifierSupport::Supported => FeatureSupport::Supported,
        ExactModifierSupport::Unsupported(_) => FeatureSupport::Unsupported,
        ExactModifierSupport::Unknown => {
            return Err(PlatformQueryError::UndefinedSupport {
                platform: platform.clone(),
                feature: super::SyntaxFeature::network_modifier(name),
            });
        }
        ExactModifierSupport::Ambiguous(stage, matches) => {
            return Err(PlatformQueryError::AmbiguousModifier {
                platform,
                modifier: name.into(),
                stage,
                matches,
            });
        }
    };
    Ok(PlatformModifierSupport {
        platform,
        modifier: normalized(name).into_owned().into_boxed_str(),
        stages,
        support,
    })
}

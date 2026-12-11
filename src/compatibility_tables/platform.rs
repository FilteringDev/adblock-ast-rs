//! Explicitly injected platform definitions and fail-closed feature support.
//!
//! [`PlatformRegistry`] snapshots all registrations at build time. It contains
//! no mutable global state and leaves existing mask and generated-table
//! behavior unchanged.

use std::collections::{HashMap, HashSet};
use std::fmt;

use super::{
    CompatibilityRecord, CompatibilityTable, GenericPlatform, JsonPathDialect,
    PlatformAvailability, PlatformRegexBehavior, RegexContextBehavior, SpecificPlatform,
    built_in_regex_behavior, modifiers, redirects, reserved_platform_availability, scriptlets,
};
use crate::nodes::AdblockProduct;
use crate::regex::RegexContext;

const PLATFORM_NAME_ERROR: &str = "name must start with a lowercase ASCII letter and contain only lowercase ASCII letters, digits, '_' or '-'";

/// A concrete platform identity.
///
/// Built-in variants preserve the v5 vocabulary and extend it with the
/// descriptor-backed runtime catalog. They map one-to-one to
/// [`SpecificPlatform`]. `Custom` is a registry reference; callers should
/// register its definition before querying support.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Platform {
    /// AdGuard for Windows.
    AdgOsWindows,
    /// AdGuard for macOS.
    AdgOsMac,
    /// AdGuard for Android.
    AdgOsAndroid,
    /// AdGuard Browser Extension for Chrome.
    AdgExtChrome,
    /// AdGuard Browser Extension for Opera.
    AdgExtOpera,
    /// AdGuard Browser Extension for Edge.
    AdgExtEdge,
    /// AdGuard Browser Extension for Firefox.
    AdgExtFirefox,
    /// AdGuard Content Blocker for Android.
    AdgCbAndroid,
    /// AdGuard Content Blocker for iOS.
    AdgCbIos,
    /// AdGuard Content Blocker for Safari.
    AdgCbSafari,
    /// uBlock Origin extension for Chrome.
    UboExtChrome,
    /// uBlock Origin extension for Opera.
    UboExtOpera,
    /// uBlock Origin extension for Edge.
    UboExtEdge,
    /// uBlock Origin extension for Firefox.
    UboExtFirefox,
    /// Adblock Plus extension for Chrome.
    AbpExtChrome,
    /// Adblock Plus extension for Opera.
    AbpExtOpera,
    /// Adblock Plus extension for Edge.
    AbpExtEdge,
    /// Adblock Plus extension for Firefox.
    AbpExtFirefox,
    /// AdGuard Browser Extension for Chrome using Manifest V3.
    AdgExtChromeMv3,
    /// AdGuard Browser Extension for Opera using Manifest V3.
    AdgExtOperaMv3,
    /// AdGuard Browser Extension for Edge using Manifest V3.
    AdgExtEdgeMv3,
    /// Known AdGuard Browser Extension for Firefox using Manifest V3.
    AdgExtFirefoxMv3,
    /// uBlock Origin extension for Chrome using Manifest V3.
    UboExtChromeMv3,
    /// uBlock Origin extension for Opera using Manifest V3.
    UboExtOperaMv3,
    /// uBlock Origin extension for Edge using Manifest V3.
    UboExtEdgeMv3,
    /// uBlock Origin extension for Firefox using Manifest V3.
    UboExtFirefoxMv3,
    /// uBlock Origin extension for Safari using Manifest V3.
    UboExtSafariMv3,
    /// Adblock Plus extension for Chrome using Manifest V3.
    AbpExtChromeMv3,
    /// Adblock Plus extension for Opera using Manifest V3.
    AbpExtOperaMv3,
    /// Adblock Plus extension for Edge using Manifest V3.
    AbpExtEdgeMv3,
    /// Known Adblock Plus extension for Firefox using Manifest V3.
    AbpExtFirefoxMv3,
    /// wBlock Content Blocker for macOS.
    WblockCbMacos,
    /// wBlock Content Blocker for iOS.
    WblockCbIos,
    /// wBlock Content Blocker for iPadOS.
    WblockCbIpados,
    /// wBlock Content Blocker for visionOS.
    WblockCbVisionos,
    /// wBlock Safari extension for macOS.
    WblockExtSafariMacos,
    /// wBlock Safari extension for iOS.
    WblockExtSafariIos,
    /// wBlock Safari extension for iPadOS.
    WblockExtSafariIpados,
    /// wBlock Safari extension for visionOS.
    WblockExtSafariVisionos,
    /// A concrete custom platform registered by canonical name.
    Custom(Box<str>),
}

impl Platform {
    /// Creates an unchecked custom-platform reference.
    ///
    /// Names are validated when a definition registry is built. Use
    /// [`Self::try_custom`] to validate immediately.
    #[must_use]
    pub fn custom(name: impl Into<Box<str>>) -> Self {
        Self::Custom(name.into())
    }

    /// Creates and validates a custom-platform reference.
    pub fn try_custom(name: impl Into<Box<str>>) -> Result<Self, PlatformDefinitionError> {
        let name = name.into();
        validate_platform_name(&name)?;
        reject_custom_platform_name(&name)?;
        Ok(Self::Custom(name))
    }

    /// Parses a built-in platform name without resolving custom definitions.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        SpecificPlatform::from_name(name).map(Self::from)
    }

    /// Parses a built-in or valid custom platform name.
    pub fn parse(name: &str) -> Result<Self, PlatformDefinitionError> {
        Self::from_name(name).map_or_else(|| Self::try_custom(name), Ok)
    }

    /// Returns the canonical built-in spelling or the custom registry name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Custom(name) => name,
            _ => self
                .specific()
                .expect("non-custom platform has a built-in representation")
                .as_str(),
        }
    }

    /// Returns the existing concrete platform representation for a built-in.
    #[must_use]
    pub const fn specific(&self) -> Option<SpecificPlatform> {
        Some(match self {
            Self::AdgOsWindows => SpecificPlatform::AdgOsWindows,
            Self::AdgOsMac => SpecificPlatform::AdgOsMac,
            Self::AdgOsAndroid => SpecificPlatform::AdgOsAndroid,
            Self::AdgExtChrome => SpecificPlatform::AdgExtChrome,
            Self::AdgExtOpera => SpecificPlatform::AdgExtOpera,
            Self::AdgExtEdge => SpecificPlatform::AdgExtEdge,
            Self::AdgExtFirefox => SpecificPlatform::AdgExtFirefox,
            Self::AdgCbAndroid => SpecificPlatform::AdgCbAndroid,
            Self::AdgCbIos => SpecificPlatform::AdgCbIos,
            Self::AdgCbSafari => SpecificPlatform::AdgCbSafari,
            Self::UboExtChrome => SpecificPlatform::UboExtChrome,
            Self::UboExtOpera => SpecificPlatform::UboExtOpera,
            Self::UboExtEdge => SpecificPlatform::UboExtEdge,
            Self::UboExtFirefox => SpecificPlatform::UboExtFirefox,
            Self::AbpExtChrome => SpecificPlatform::AbpExtChrome,
            Self::AbpExtOpera => SpecificPlatform::AbpExtOpera,
            Self::AbpExtEdge => SpecificPlatform::AbpExtEdge,
            Self::AbpExtFirefox => SpecificPlatform::AbpExtFirefox,
            Self::AdgExtChromeMv3 => SpecificPlatform::AdgExtChromeMv3,
            Self::AdgExtOperaMv3 => SpecificPlatform::AdgExtOperaMv3,
            Self::AdgExtEdgeMv3 => SpecificPlatform::AdgExtEdgeMv3,
            Self::AdgExtFirefoxMv3 => SpecificPlatform::AdgExtFirefoxMv3,
            Self::UboExtChromeMv3 => SpecificPlatform::UboExtChromeMv3,
            Self::UboExtOperaMv3 => SpecificPlatform::UboExtOperaMv3,
            Self::UboExtEdgeMv3 => SpecificPlatform::UboExtEdgeMv3,
            Self::UboExtFirefoxMv3 => SpecificPlatform::UboExtFirefoxMv3,
            Self::UboExtSafariMv3 => SpecificPlatform::UboExtSafariMv3,
            Self::AbpExtChromeMv3 => SpecificPlatform::AbpExtChromeMv3,
            Self::AbpExtOperaMv3 => SpecificPlatform::AbpExtOperaMv3,
            Self::AbpExtEdgeMv3 => SpecificPlatform::AbpExtEdgeMv3,
            Self::AbpExtFirefoxMv3 => SpecificPlatform::AbpExtFirefoxMv3,
            Self::WblockCbMacos => SpecificPlatform::WblockCbMacos,
            Self::WblockCbIos => SpecificPlatform::WblockCbIos,
            Self::WblockCbIpados => SpecificPlatform::WblockCbIpados,
            Self::WblockCbVisionos => SpecificPlatform::WblockCbVisionos,
            Self::WblockExtSafariMacos => SpecificPlatform::WblockExtSafariMacos,
            Self::WblockExtSafariIos => SpecificPlatform::WblockExtSafariIos,
            Self::WblockExtSafariIpados => SpecificPlatform::WblockExtSafariIpados,
            Self::WblockExtSafariVisionos => SpecificPlatform::WblockExtSafariVisionos,
            Self::Custom(_) => return None,
        })
    }

    /// Returns the product for a built-in platform.
    ///
    /// Use [`PlatformRegistry::product`] to resolve inherited custom
    /// platforms.
    #[must_use]
    pub const fn product(&self) -> Option<AdblockProduct> {
        match self.specific() {
            Some(platform) => Some(platform.product()),
            None => None,
        }
    }

    /// Returns the availability of a built-in concrete target.
    ///
    /// Custom references require a [`PlatformRegistry`] to resolve inherited
    /// availability.
    #[must_use]
    pub const fn availability(&self) -> Option<PlatformAvailability> {
        match self.specific() {
            Some(platform) => Some(platform.availability()),
            None => None,
        }
    }

    /// Returns whether this is a built-in platform.
    #[must_use]
    pub const fn is_built_in(&self) -> bool {
        self.specific().is_some()
    }
}

impl From<SpecificPlatform> for Platform {
    fn from(value: SpecificPlatform) -> Self {
        match value {
            SpecificPlatform::AdgOsWindows => Self::AdgOsWindows,
            SpecificPlatform::AdgOsMac => Self::AdgOsMac,
            SpecificPlatform::AdgOsAndroid => Self::AdgOsAndroid,
            SpecificPlatform::AdgExtChrome => Self::AdgExtChrome,
            SpecificPlatform::AdgExtOpera => Self::AdgExtOpera,
            SpecificPlatform::AdgExtEdge => Self::AdgExtEdge,
            SpecificPlatform::AdgExtFirefox => Self::AdgExtFirefox,
            SpecificPlatform::AdgCbAndroid => Self::AdgCbAndroid,
            SpecificPlatform::AdgCbIos => Self::AdgCbIos,
            SpecificPlatform::AdgCbSafari => Self::AdgCbSafari,
            SpecificPlatform::UboExtChrome => Self::UboExtChrome,
            SpecificPlatform::UboExtOpera => Self::UboExtOpera,
            SpecificPlatform::UboExtEdge => Self::UboExtEdge,
            SpecificPlatform::UboExtFirefox => Self::UboExtFirefox,
            SpecificPlatform::AbpExtChrome => Self::AbpExtChrome,
            SpecificPlatform::AbpExtOpera => Self::AbpExtOpera,
            SpecificPlatform::AbpExtEdge => Self::AbpExtEdge,
            SpecificPlatform::AbpExtFirefox => Self::AbpExtFirefox,
            SpecificPlatform::AdgExtChromeMv3 => Self::AdgExtChromeMv3,
            SpecificPlatform::AdgExtOperaMv3 => Self::AdgExtOperaMv3,
            SpecificPlatform::AdgExtEdgeMv3 => Self::AdgExtEdgeMv3,
            SpecificPlatform::AdgExtFirefoxMv3 => Self::AdgExtFirefoxMv3,
            SpecificPlatform::UboExtChromeMv3 => Self::UboExtChromeMv3,
            SpecificPlatform::UboExtOperaMv3 => Self::UboExtOperaMv3,
            SpecificPlatform::UboExtEdgeMv3 => Self::UboExtEdgeMv3,
            SpecificPlatform::UboExtFirefoxMv3 => Self::UboExtFirefoxMv3,
            SpecificPlatform::UboExtSafariMv3 => Self::UboExtSafariMv3,
            SpecificPlatform::AbpExtChromeMv3 => Self::AbpExtChromeMv3,
            SpecificPlatform::AbpExtOperaMv3 => Self::AbpExtOperaMv3,
            SpecificPlatform::AbpExtEdgeMv3 => Self::AbpExtEdgeMv3,
            SpecificPlatform::AbpExtFirefoxMv3 => Self::AbpExtFirefoxMv3,
            SpecificPlatform::WblockCbMacos => Self::WblockCbMacos,
            SpecificPlatform::WblockCbIos => Self::WblockCbIos,
            SpecificPlatform::WblockCbIpados => Self::WblockCbIpados,
            SpecificPlatform::WblockCbVisionos => Self::WblockCbVisionos,
            SpecificPlatform::WblockExtSafariMacos => Self::WblockExtSafariMacos,
            SpecificPlatform::WblockExtSafariIos => Self::WblockExtSafariIos,
            SpecificPlatform::WblockExtSafariIpados => Self::WblockExtSafariIpados,
            SpecificPlatform::WblockExtSafariVisionos => Self::WblockExtSafariVisionos,
        }
    }
}

impl From<&str> for Platform {
    fn from(value: &str) -> Self {
        Self::from_name(value).unwrap_or_else(|| Self::custom(value))
    }
}

impl From<String> for Platform {
    fn from(value: String) -> Self {
        Self::from_name(&value).unwrap_or_else(|| Self::Custom(value.into_boxed_str()))
    }
}

impl From<Box<str>> for Platform {
    fn from(value: Box<str>) -> Self {
        Self::from_name(&value).unwrap_or(Self::Custom(value))
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A named group of concrete platforms.
///
/// The original v5 variants map one-to-one to [`GenericPlatform`]; runtime
/// catalog groups expand descriptor identities directly. Custom groups are
/// registered by [`PlatformGroupDefinition`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PlatformGroup {
    /// AdGuard operating-system applications.
    AdgOsAny,
    /// AdGuard iOS and Safari content blockers.
    AdgSafariAny,
    /// AdGuard Chromium-based extensions.
    AdgExtChromium,
    /// Any AdGuard extension.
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
    /// Every original AGTree concrete platform.
    Any,
    /// Available AdGuard Chromium Manifest V3 extensions.
    AdgExtChromiumMv3,
    /// Available AdGuard Manifest V3 extensions.
    AdgExtMv3,
    /// Available uBlock Origin Chromium Manifest V3 extensions.
    UboExtChromiumMv3,
    /// Available uBlock Origin Manifest V3 extensions.
    UboExtMv3,
    /// Available Adblock Plus Chromium Manifest V3 extensions.
    AbpExtChromiumMv3,
    /// Available Adblock Plus Manifest V3 extensions.
    AbpExtMv3,
    /// All currently available Adblock Plus extension targets.
    AbpExtCurrent,
    /// All wBlock Content Blocker targets.
    WblockCbAny,
    /// All wBlock Safari extension targets.
    WblockExtSafariAny,
    /// All wBlock targets.
    WblockAny,
    /// All available Manifest V3 targets.
    Mv3Any,
    /// Every available built-in concrete target.
    AllAvailableBuiltins,
    /// Every known built-in concrete target, including unavailable identities.
    AllKnownBuiltins,
    /// A custom group registered by canonical name.
    Custom(Box<str>),
}

impl PlatformGroup {
    /// Every built-in group in deterministic declaration order.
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
        Self::AdgExtChromiumMv3,
        Self::AdgExtMv3,
        Self::UboExtChromiumMv3,
        Self::UboExtMv3,
        Self::AbpExtChromiumMv3,
        Self::AbpExtMv3,
        Self::AbpExtCurrent,
        Self::WblockCbAny,
        Self::WblockExtSafariAny,
        Self::WblockAny,
        Self::Mv3Any,
        Self::AllAvailableBuiltins,
        Self::AllKnownBuiltins,
    ];

    /// Creates an unchecked custom-group reference.
    #[must_use]
    pub fn custom(name: impl Into<Box<str>>) -> Self {
        Self::Custom(name.into())
    }

    /// Creates and validates a custom-group reference.
    pub fn try_custom(name: impl Into<Box<str>>) -> Result<Self, PlatformDefinitionError> {
        let name = name.into();
        validate_platform_name(&name)?;
        reject_custom_platform_name(&name)?;
        Ok(Self::Custom(name))
    }

    /// Parses a built-in group name without resolving custom definitions.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        let name = name.trim();
        if let Some(generic) = GenericPlatform::from_name(name) {
            return Some(Self::from(generic));
        }
        Self::ALL
            .iter()
            .find(|group| group.as_str().eq_ignore_ascii_case(name))
            .cloned()
    }

    /// Parses a built-in or valid custom group name.
    pub fn parse(name: &str) -> Result<Self, PlatformDefinitionError> {
        Self::from_name(name).map_or_else(|| Self::try_custom(name), Ok)
    }

    /// Creates a custom group definition from this group vocabulary.
    #[must_use]
    pub fn definition<I, M>(name: impl Into<Box<str>>, members: I) -> PlatformGroupDefinition
    where
        I: IntoIterator<Item = M>,
        M: Into<PlatformQuery>,
    {
        PlatformGroupDefinition::new(name, members)
    }

    /// Returns the canonical built-in spelling or custom registry name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Custom(name) => name,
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
            Self::AdgExtChromiumMv3 => "adg_ext_chromium_mv3",
            Self::AdgExtMv3 => "adg_ext_mv3",
            Self::UboExtChromiumMv3 => "ubo_ext_chromium_mv3",
            Self::UboExtMv3 => "ubo_ext_mv3",
            Self::AbpExtChromiumMv3 => "abp_ext_chromium_mv3",
            Self::AbpExtMv3 => "abp_ext_mv3",
            Self::AbpExtCurrent => "abp_ext_current",
            Self::WblockCbAny => "wblock_cb_any",
            Self::WblockExtSafariAny => "wblock_ext_safari_any",
            Self::WblockAny => "wblock_any",
            Self::Mv3Any => "mv3_any",
            Self::AllAvailableBuiltins => "all_available_builtins",
            Self::AllKnownBuiltins => "all_known_builtins",
        }
    }

    /// Returns the existing generic platform representation for a built-in.
    #[must_use]
    pub const fn generic(&self) -> Option<GenericPlatform> {
        Some(match self {
            Self::AdgOsAny => GenericPlatform::AdgOsAny,
            Self::AdgSafariAny => GenericPlatform::AdgSafariAny,
            Self::AdgExtChromium => GenericPlatform::AdgExtChromium,
            Self::AdgExtAny => GenericPlatform::AdgExtAny,
            Self::AdgAny => GenericPlatform::AdgAny,
            Self::UboExtChromium => GenericPlatform::UboExtChromium,
            Self::UboExtAny => GenericPlatform::UboExtAny,
            Self::UboAny => GenericPlatform::UboAny,
            Self::AbpExtChromium => GenericPlatform::AbpExtChromium,
            Self::AbpExtAny => GenericPlatform::AbpExtAny,
            Self::AbpAny => GenericPlatform::AbpAny,
            Self::Any => GenericPlatform::Any,
            Self::AdgExtChromiumMv3
            | Self::AdgExtMv3
            | Self::UboExtChromiumMv3
            | Self::UboExtMv3
            | Self::AbpExtChromiumMv3
            | Self::AbpExtMv3
            | Self::AbpExtCurrent
            | Self::WblockCbAny
            | Self::WblockExtSafariAny
            | Self::WblockAny
            | Self::Mv3Any
            | Self::AllAvailableBuiltins
            | Self::AllKnownBuiltins
            | Self::Custom(_) => return None,
        })
    }

    /// Returns the sole product represented by a built-in group.
    #[must_use]
    pub const fn product(&self) -> Option<AdblockProduct> {
        match self.generic() {
            Some(group) => group.product(),
            None => match self {
                Self::AdgExtChromiumMv3 | Self::AdgExtMv3 => Some(AdblockProduct::AdGuard),
                Self::UboExtChromiumMv3 | Self::UboExtMv3 => Some(AdblockProduct::UBlockOrigin),
                Self::AbpExtChromiumMv3 | Self::AbpExtMv3 | Self::AbpExtCurrent => {
                    Some(AdblockProduct::AdblockPlus)
                }
                Self::WblockCbAny | Self::WblockExtSafariAny | Self::WblockAny => {
                    Some(AdblockProduct::WBlock)
                }
                _ => None,
            },
        }
    }

    /// Expands a built-in group to concrete targets in deterministic order.
    ///
    /// New catalog groups are expanded from target descriptors rather than
    /// synthesized from legacy compatibility masks.
    #[must_use]
    pub fn specific_platforms(&self) -> Option<Vec<SpecificPlatform>> {
        if let Some(generic) = self.generic() {
            return Some(generic.mask().specific_platforms().collect());
        }
        Some(match self {
            Self::AdgExtChromiumMv3 | Self::AdgExtMv3 => vec![
                SpecificPlatform::AdgExtChromeMv3,
                SpecificPlatform::AdgExtOperaMv3,
                SpecificPlatform::AdgExtEdgeMv3,
            ],
            Self::UboExtChromiumMv3 => vec![
                SpecificPlatform::UboExtChromeMv3,
                SpecificPlatform::UboExtOperaMv3,
                SpecificPlatform::UboExtEdgeMv3,
            ],
            Self::UboExtMv3 => vec![
                SpecificPlatform::UboExtChromeMv3,
                SpecificPlatform::UboExtOperaMv3,
                SpecificPlatform::UboExtEdgeMv3,
                SpecificPlatform::UboExtFirefoxMv3,
                SpecificPlatform::UboExtSafariMv3,
            ],
            Self::AbpExtChromiumMv3 | Self::AbpExtMv3 => vec![
                SpecificPlatform::AbpExtChromeMv3,
                SpecificPlatform::AbpExtOperaMv3,
                SpecificPlatform::AbpExtEdgeMv3,
            ],
            Self::AbpExtCurrent => vec![
                SpecificPlatform::AbpExtChromeMv3,
                SpecificPlatform::AbpExtOperaMv3,
                SpecificPlatform::AbpExtEdgeMv3,
                SpecificPlatform::AbpExtFirefox,
            ],
            Self::WblockCbAny => vec![
                SpecificPlatform::WblockCbMacos,
                SpecificPlatform::WblockCbIos,
                SpecificPlatform::WblockCbIpados,
                SpecificPlatform::WblockCbVisionos,
            ],
            Self::WblockExtSafariAny => vec![
                SpecificPlatform::WblockExtSafariMacos,
                SpecificPlatform::WblockExtSafariIos,
                SpecificPlatform::WblockExtSafariIpados,
                SpecificPlatform::WblockExtSafariVisionos,
            ],
            Self::WblockAny => vec![
                SpecificPlatform::WblockCbMacos,
                SpecificPlatform::WblockCbIos,
                SpecificPlatform::WblockCbIpados,
                SpecificPlatform::WblockCbVisionos,
                SpecificPlatform::WblockExtSafariMacos,
                SpecificPlatform::WblockExtSafariIos,
                SpecificPlatform::WblockExtSafariIpados,
                SpecificPlatform::WblockExtSafariVisionos,
            ],
            Self::Mv3Any => [
                SpecificPlatform::AdgExtChromeMv3,
                SpecificPlatform::AdgExtOperaMv3,
                SpecificPlatform::AdgExtEdgeMv3,
                SpecificPlatform::UboExtChromeMv3,
                SpecificPlatform::UboExtOperaMv3,
                SpecificPlatform::UboExtEdgeMv3,
                SpecificPlatform::UboExtFirefoxMv3,
                SpecificPlatform::UboExtSafariMv3,
                SpecificPlatform::AbpExtChromeMv3,
                SpecificPlatform::AbpExtOperaMv3,
                SpecificPlatform::AbpExtEdgeMv3,
            ]
            .to_vec(),
            Self::AllAvailableBuiltins => SpecificPlatform::ALL.to_vec(),
            Self::AllKnownBuiltins => SpecificPlatform::KNOWN_ALL.to_vec(),
            Self::Custom(_) => return None,
            _ => return None,
        })
    }

    /// Returns whether this is a built-in group.
    #[must_use]
    pub const fn is_built_in(&self) -> bool {
        !matches!(self, Self::Custom(_))
    }
}

impl From<GenericPlatform> for PlatformGroup {
    fn from(value: GenericPlatform) -> Self {
        match value {
            GenericPlatform::AdgOsAny => Self::AdgOsAny,
            GenericPlatform::AdgSafariAny => Self::AdgSafariAny,
            GenericPlatform::AdgExtChromium => Self::AdgExtChromium,
            GenericPlatform::AdgExtAny => Self::AdgExtAny,
            GenericPlatform::AdgAny => Self::AdgAny,
            GenericPlatform::UboExtChromium => Self::UboExtChromium,
            GenericPlatform::UboExtAny => Self::UboExtAny,
            GenericPlatform::UboAny => Self::UboAny,
            GenericPlatform::AbpExtChromium => Self::AbpExtChromium,
            GenericPlatform::AbpExtAny => Self::AbpExtAny,
            GenericPlatform::AbpAny => Self::AbpAny,
            GenericPlatform::Any => Self::Any,
        }
    }
}

impl From<&str> for PlatformGroup {
    fn from(value: &str) -> Self {
        Self::from_name(value).unwrap_or_else(|| Self::custom(value))
    }
}

impl From<String> for PlatformGroup {
    fn from(value: String) -> Self {
        Self::from_name(&value).unwrap_or_else(|| Self::Custom(value.into_boxed_str()))
    }
}

impl From<Box<str>> for PlatformGroup {
    fn from(value: Box<str>) -> Self {
        Self::from_name(&value).unwrap_or(Self::Custom(value))
    }
}

impl fmt::Display for PlatformGroup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A query selecting a concrete platform or a group.
///
/// A named query resolves against custom platforms and groups after exact
/// built-in matching. Group results are always expanded per concrete platform.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PlatformQuery {
    /// One concrete platform.
    Platform(Platform),
    /// One built-in or custom group.
    Group(PlatformGroup),
    /// A custom name or a built-in platform/group spelling.
    Name(Box<str>),
}

impl PlatformQuery {
    /// Queries one concrete platform.
    #[must_use]
    pub fn platform(platform: impl Into<Platform>) -> Self {
        Self::Platform(platform.into())
    }

    /// Queries one platform group.
    #[must_use]
    pub fn group(group: impl Into<PlatformGroup>) -> Self {
        Self::Group(group.into())
    }

    /// Queries a canonical platform or group name.
    #[must_use]
    pub fn named(name: impl Into<Box<str>>) -> Self {
        Self::Name(name.into())
    }

    /// Queries a custom concrete platform.
    #[must_use]
    pub fn custom_platform(name: impl Into<Box<str>>) -> Self {
        Self::Platform(Platform::custom(name))
    }

    /// Queries a custom platform group.
    #[must_use]
    pub fn custom_group(name: impl Into<Box<str>>) -> Self {
        Self::Group(PlatformGroup::custom(name))
    }
}

impl From<Platform> for PlatformQuery {
    fn from(value: Platform) -> Self {
        Self::Platform(value)
    }
}

impl From<&Platform> for PlatformQuery {
    fn from(value: &Platform) -> Self {
        Self::Platform(value.clone())
    }
}

impl From<SpecificPlatform> for PlatformQuery {
    fn from(value: SpecificPlatform) -> Self {
        Self::Platform(value.into())
    }
}

impl From<PlatformGroup> for PlatformQuery {
    fn from(value: PlatformGroup) -> Self {
        Self::Group(value)
    }
}

impl From<&PlatformGroup> for PlatformQuery {
    fn from(value: &PlatformGroup) -> Self {
        Self::Group(value.clone())
    }
}

impl From<GenericPlatform> for PlatformQuery {
    fn from(value: GenericPlatform) -> Self {
        Self::Group(value.into())
    }
}

impl From<&PlatformQuery> for PlatformQuery {
    fn from(value: &PlatformQuery) -> Self {
        value.clone()
    }
}

impl From<&str> for PlatformQuery {
    fn from(value: &str) -> Self {
        Self::Name(value.into())
    }
}

impl From<String> for PlatformQuery {
    fn from(value: String) -> Self {
        Self::Name(value.into_boxed_str())
    }
}

impl fmt::Display for PlatformQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Platform(platform) => fmt::Display::fmt(platform, formatter),
            Self::Group(group) => fmt::Display::fmt(group, formatter),
            Self::Name(name) => formatter.write_str(name),
        }
    }
}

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
            Self::JsonPathDialect(dialect) => write!(formatter, "jsonpath-dialect:{dialect:?}"),
            Self::TrustGatedSyntax(syntax) => match syntax {
                TrustGatedSyntax::Scriptlet(name) => {
                    write!(formatter, "trust-gated-scriptlet:{name}")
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

/// A custom concrete platform definition.
///
/// A custom platform always inherits support from one concrete built-in or
/// custom platform. Its own overrides replace inherited support only for
/// exactly matching feature keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformDefinition {
    name: Box<str>,
    base: Platform,
    overrides: Vec<(SyntaxFeature, FeatureSupport)>,
    regex_overrides: Vec<(RegexContext, RegexContextBehavior)>,
}

impl PlatformDefinition {
    /// Creates a concrete custom-platform definition.
    #[must_use]
    pub fn new(name: impl Into<Box<str>>, base: impl Into<Platform>) -> Self {
        Self {
            name: name.into(),
            base: base.into(),
            overrides: Vec::new(),
            regex_overrides: Vec::new(),
        }
    }

    /// Returns the custom platform's canonical name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the concrete platform used as the inherited base.
    #[must_use]
    pub const fn base(&self) -> &Platform {
        &self.base
    }

    /// Returns declared feature overrides in insertion order.
    #[must_use]
    pub fn overrides(&self) -> &[(SyntaxFeature, FeatureSupport)] {
        &self.overrides
    }

    /// Adds a per-feature override and returns the definition.
    #[must_use]
    pub fn with_override(mut self, feature: SyntaxFeature, support: FeatureSupport) -> Self {
        self.overrides.push((feature, support));
        self
    }

    /// Adds a per-feature override in place.
    pub fn add_override(&mut self, feature: SyntaxFeature, support: FeatureSupport) -> &mut Self {
        self.overrides.push((feature, support));
        self
    }

    /// Alias for [`Self::with_override`].
    #[must_use]
    pub fn with_support(self, feature: SyntaxFeature, support: FeatureSupport) -> Self {
        self.with_override(feature, support)
    }

    /// Returns declared regex overrides in insertion order.
    #[must_use]
    pub fn regex_overrides(&self) -> &[(RegexContext, RegexContextBehavior)] {
        &self.regex_overrides
    }

    /// Returns the regex override for `context`, when one is declared.
    #[must_use]
    pub fn get_regex_override(&self, context: RegexContext) -> Option<&RegexContextBehavior> {
        self.regex_overrides
            .iter()
            .rev()
            .find_map(|(candidate, behavior)| (*candidate == context).then_some(behavior))
    }

    /// Adds a per-context regex override and returns the definition.
    #[must_use]
    pub fn with_regex_override(
        mut self,
        context: RegexContext,
        behavior: RegexContextBehavior,
    ) -> Self {
        self.regex_overrides.push((context, behavior));
        self
    }

    /// Adds a per-context regex override in place.
    pub fn add_regex_override(
        &mut self,
        context: RegexContext,
        behavior: RegexContextBehavior,
    ) -> &mut Self {
        self.regex_overrides.push((context, behavior));
        self
    }
}

/// A custom group definition.
///
/// Members may refer to concrete platforms or other groups. Each group
/// override applies to every distinct concrete platform in its expansion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformGroupDefinition {
    name: Box<str>,
    members: Vec<PlatformQuery>,
    overrides: Vec<(SyntaxFeature, FeatureSupport)>,
    regex_overrides: Vec<(RegexContext, RegexContextBehavior)>,
}

impl PlatformGroupDefinition {
    /// Creates a custom group definition.
    #[must_use]
    pub fn new<I, M>(name: impl Into<Box<str>>, members: I) -> Self
    where
        I: IntoIterator<Item = M>,
        M: Into<PlatformQuery>,
    {
        Self {
            name: name.into(),
            members: members.into_iter().map(Into::into).collect(),
            overrides: Vec::new(),
            regex_overrides: Vec::new(),
        }
    }

    /// Creates an empty definition for incremental construction.
    #[must_use]
    pub fn builder(name: impl Into<Box<str>>) -> Self {
        Self::new(name, std::iter::empty::<PlatformQuery>())
    }

    /// Returns the custom group's canonical name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns member queries in declaration order.
    #[must_use]
    pub fn members(&self) -> &[PlatformQuery] {
        &self.members
    }

    /// Returns declared feature overrides in insertion order.
    #[must_use]
    pub fn overrides(&self) -> &[(SyntaxFeature, FeatureSupport)] {
        &self.overrides
    }

    /// Adds a concrete platform or group member.
    #[must_use]
    pub fn with_member(mut self, member: impl Into<PlatformQuery>) -> Self {
        self.members.push(member.into());
        self
    }

    /// Adds a concrete platform or group member in place.
    pub fn add_member(&mut self, member: impl Into<PlatformQuery>) -> &mut Self {
        self.members.push(member.into());
        self
    }

    /// Adds a per-feature override and returns the definition.
    #[must_use]
    pub fn with_override(mut self, feature: SyntaxFeature, support: FeatureSupport) -> Self {
        self.overrides.push((feature, support));
        self
    }

    /// Adds a per-feature override in place.
    pub fn add_override(&mut self, feature: SyntaxFeature, support: FeatureSupport) -> &mut Self {
        self.overrides.push((feature, support));
        self
    }

    /// Returns declared regex overrides in insertion order.
    #[must_use]
    pub fn regex_overrides(&self) -> &[(RegexContext, RegexContextBehavior)] {
        &self.regex_overrides
    }

    /// Returns the regex override for `context`, when one is declared.
    #[must_use]
    pub fn get_regex_override(&self, context: RegexContext) -> Option<&RegexContextBehavior> {
        self.regex_overrides
            .iter()
            .rev()
            .find_map(|(candidate, behavior)| (*candidate == context).then_some(behavior))
    }

    /// Adds a per-context regex override and returns the definition.
    #[must_use]
    pub fn with_regex_override(
        mut self,
        context: RegexContext,
        behavior: RegexContextBehavior,
    ) -> Self {
        self.regex_overrides.push((context, behavior));
        self
    }

    /// Adds a per-context regex override in place.
    pub fn add_regex_override(
        &mut self,
        context: RegexContext,
        behavior: RegexContextBehavior,
    ) -> &mut Self {
        self.regex_overrides.push((context, behavior));
        self
    }
}

/// Short alias for the type emitted while defining a group.
pub type GroupDefinition = PlatformGroupDefinition;

/// An error found while validating platform definitions.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformDefinitionError {
    /// A custom platform or group name is not canonical.
    InvalidName {
        /// Invalid spelling.
        name: String,
        /// Validation requirement.
        reason: &'static str,
    },
    /// A custom name is reserved for a planned built-in target.
    ReservedName {
        /// Reserved canonical spelling.
        name: String,
        /// Availability state that reserves the spelling.
        availability: PlatformAvailability,
    },
    /// A custom name collides with another platform or group.
    DuplicateName {
        /// Conflicting name.
        name: String,
    },
    /// A custom group has no members.
    EmptyGroup {
        /// Group name.
        group: String,
    },
    /// A member reference cannot be resolved to a concrete platform or group.
    UnknownMember {
        /// Owning group.
        group: String,
        /// Unresolved member spelling.
        member: String,
    },
    /// A custom concrete platform base is not a registered concrete platform.
    UnknownBase {
        /// Custom platform name.
        platform: String,
        /// Unresolved base spelling.
        base: String,
    },
    /// Custom platform inheritance contains a cycle.
    InheritanceCycle {
        /// Deterministic cycle path.
        cycle: Vec<String>,
    },
    /// Group membership contains a cycle.
    GroupCycle {
        /// Deterministic cycle path.
        cycle: Vec<String>,
    },
    /// Two declarations assign different support states to the same feature.
    ConflictingOverride {
        /// Platform or group definition containing the conflict.
        owner: String,
        /// Concrete member affected by the conflict, when group expansion
        /// detected it.
        platform: Option<String>,
        /// Conflicting feature key.
        feature: SyntaxFeature,
        /// Previously declared state.
        previous: FeatureSupport,
        /// Conflicting state.
        current: FeatureSupport,
    },
    /// Two declarations assign different behavior to the same regex context.
    ConflictingRegexOverride {
        /// Platform or group definition containing the conflict.
        owner: String,
        /// Concrete member affected by the conflict, when group expansion
        /// detected it.
        platform: Option<String>,
        /// Regex-bearing context with conflicting declarations.
        context: RegexContext,
        /// Previously declared behavior.
        previous: RegexContextBehavior,
        /// Conflicting behavior.
        current: RegexContextBehavior,
    },
    /// A group member is declared more than once without a separate group path.
    DuplicateMember {
        /// Group name.
        group: String,
        /// Duplicate member spelling.
        member: String,
    },
}

impl fmt::Display for PlatformDefinitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName { name, reason } => {
                write!(
                    formatter,
                    "invalid platform definition name {name:?}: {reason}"
                )
            }
            Self::ReservedName { name, availability } => {
                write!(
                    formatter,
                    "platform definition name {name:?} is reserved for a future target ({availability:?})"
                )
            }
            Self::DuplicateName { name } => {
                write!(formatter, "duplicate platform or group name {name:?}")
            }
            Self::EmptyGroup { group } => {
                write!(formatter, "platform group {group:?} has no members")
            }
            Self::UnknownMember { group, member } => {
                write!(
                    formatter,
                    "platform group {group:?} has unknown member {member:?}"
                )
            }
            Self::UnknownBase { platform, base } => {
                write!(
                    formatter,
                    "custom platform {platform:?} has unknown concrete base {base:?}"
                )
            }
            Self::InheritanceCycle { cycle } => {
                write!(
                    formatter,
                    "custom platform inheritance cycle: {}",
                    cycle.join(" -> ")
                )
            }
            Self::GroupCycle { cycle } => {
                write!(
                    formatter,
                    "custom platform group cycle: {}",
                    cycle.join(" -> ")
                )
            }
            Self::ConflictingOverride {
                owner,
                platform,
                feature,
                previous,
                current,
            } => {
                let target = platform.as_deref().map_or_else(String::new, |platform| {
                    format!(" for platform {platform:?}")
                });
                write!(
                    formatter,
                    "conflicting {feature} override in {owner:?}{target}: {previous:?} versus {current:?}"
                )
            }
            Self::ConflictingRegexOverride {
                owner,
                platform,
                context,
                previous,
                current,
            } => {
                let target = platform.as_deref().map_or_else(String::new, |platform| {
                    format!(" for platform {platform:?}")
                });
                write!(
                    formatter,
                    "conflicting {context:?} regex override in {owner:?}{target}: {previous:?} versus {current:?}"
                )
            }
            Self::DuplicateMember { group, member } => {
                write!(
                    formatter,
                    "platform group {group:?} repeats member {member:?}"
                )
            }
        }
    }
}

impl std::error::Error for PlatformDefinitionError {}

/// Short alias for [`PlatformDefinitionError`].
pub type DefinitionError = PlatformDefinitionError;

/// An error returned by a registry platform or feature query.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformQueryError {
    /// A query used an invalid custom name.
    InvalidName {
        /// Invalid query spelling.
        name: String,
        /// Validation requirement.
        reason: &'static str,
    },
    /// A concrete custom platform is not registered.
    UnknownPlatform {
        /// Missing platform name.
        name: String,
    },
    /// A custom group is not registered.
    UnknownGroup {
        /// Missing group name.
        name: String,
    },
    /// A name resolves to neither a platform nor a group.
    UnknownName {
        /// Missing name.
        name: String,
    },
    /// Support is undefined for this platform and feature.
    ///
    /// Returning this error instead of treating [`FeatureSupport::Unknown`]
    /// as supported is the registry's fail-closed contract.
    UndefinedSupport {
        /// Concrete platform whose support is undefined.
        platform: Platform,
        /// Feature with undefined support.
        feature: SyntaxFeature,
    },
    /// Regex behavior is undefined for this platform and context.
    UndefinedRegexBehavior {
        /// Concrete platform whose behavior is undefined.
        platform: Platform,
        /// Regex-bearing context without an explicit behavior.
        context: RegexContext,
    },
}

impl fmt::Display for PlatformQueryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName { name, reason } => {
                write!(formatter, "invalid platform query name {name:?}: {reason}")
            }
            Self::UnknownPlatform { name } => {
                write!(formatter, "unknown concrete platform {name:?}")
            }
            Self::UnknownGroup { name } => {
                write!(formatter, "unknown platform group {name:?}")
            }
            Self::UnknownName { name } => {
                write!(formatter, "unknown platform or group name {name:?}")
            }
            Self::UndefinedSupport { platform, feature } => {
                write!(
                    formatter,
                    "support for {feature} is undefined on platform {platform}; refusing the feature"
                )
            }
            Self::UndefinedRegexBehavior { platform, context } => {
                write!(
                    formatter,
                    "regex behavior for {context:?} is undefined on platform {platform}; refusing the expression"
                )
            }
        }
    }
}

impl std::error::Error for PlatformQueryError {}

/// Short alias for [`PlatformQueryError`].
pub type QueryError = PlatformQueryError;

/// Mutable construction facade for an immutable [`PlatformRegistry`].
#[derive(Clone, Debug, Default)]
pub struct PlatformRegistryBuilder {
    platforms: Vec<PlatformDefinition>,
    groups: Vec<PlatformGroupDefinition>,
}

impl PlatformRegistryBuilder {
    /// Creates an empty builder containing the built-in platform universe.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            platforms: Vec::new(),
            groups: Vec::new(),
        }
    }

    /// Adds a custom concrete platform and returns the builder.
    #[must_use]
    pub fn platform(mut self, definition: PlatformDefinition) -> Self {
        self.platforms.push(definition);
        self
    }

    /// Adds a custom platform in place.
    pub fn add_platform(&mut self, definition: PlatformDefinition) -> &mut Self {
        self.platforms.push(definition);
        self
    }

    /// Alias for [`Self::platform`].
    #[must_use]
    pub fn with_platform(self, definition: PlatformDefinition) -> Self {
        self.platform(definition)
    }

    /// Adds a custom group and returns the builder.
    #[must_use]
    pub fn group(mut self, definition: PlatformGroupDefinition) -> Self {
        self.groups.push(definition);
        self
    }

    /// Adds a custom group in place.
    pub fn add_group(&mut self, definition: PlatformGroupDefinition) -> &mut Self {
        self.groups.push(definition);
        self
    }

    /// Alias for [`Self::group`].
    #[must_use]
    pub fn with_group(self, definition: PlatformGroupDefinition) -> Self {
        self.group(definition)
    }

    /// Validates every definition and snapshots them into an immutable
    /// registry.
    pub fn build(self) -> Result<PlatformRegistry, PlatformDefinitionError> {
        PlatformRegistry::from_builder(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegisteredPlatform {
    value: Platform,
    specific: SpecificPlatform,
    overrides: HashMap<SyntaxFeature, FeatureSupport>,
    regex_overrides: HashMap<RegexContext, RegexContextBehavior>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExpandedGroupMember {
    platform: Platform,
    overrides: HashMap<SyntaxFeature, FeatureSupport>,
    regex_overrides: HashMap<RegexContext, RegexContextBehavior>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegisteredGroup {
    members: Vec<ExpandedGroupMember>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawPlatformDefinition {
    base: Platform,
    overrides: HashMap<SyntaxFeature, FeatureSupport>,
    regex_overrides: HashMap<RegexContext, RegexContextBehavior>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawGroupDefinition {
    members: Vec<PlatformQuery>,
    overrides: HashMap<SyntaxFeature, FeatureSupport>,
    regex_overrides: HashMap<RegexContext, RegexContextBehavior>,
}

/// Immutable platform and feature-support registry.
///
/// Construction validates names, references, inheritance, group graphs, and
/// conflicting overrides. Queries never read process-global mutable state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformRegistry {
    platforms: HashMap<String, RegisteredPlatform>,
    groups: HashMap<String, RegisteredGroup>,
}

impl PlatformRegistry {
    /// Starts a registry builder.
    #[must_use]
    pub const fn builder() -> PlatformRegistryBuilder {
        PlatformRegistryBuilder::new()
    }

    /// Creates a registry containing every known built-in platform and group.
    #[must_use]
    pub fn builtins() -> Self {
        Self::builder()
            .build()
            .expect("the built-in platform registry is internally valid")
    }

    /// Creates a registry containing every known built-in platform and group.
    #[must_use]
    pub fn new() -> Self {
        Self::builtins()
    }

    /// Returns whether a concrete platform name is registered.
    #[must_use]
    pub fn contains_platform(&self, name: &str) -> bool {
        self.platforms.contains_key(name) || Platform::from_name(name).is_some()
    }

    /// Returns whether a group name is registered.
    #[must_use]
    pub fn contains_group(&self, name: &str) -> bool {
        self.groups.contains_key(name) || PlatformGroup::from_name(name).is_some()
    }

    /// Resolves a platform to the existing concrete platform used by
    /// generated compatibility tables.
    pub fn specific_platform(
        &self,
        platform: impl Into<Platform>,
    ) -> Result<SpecificPlatform, PlatformQueryError> {
        let platform = platform.into();
        let key = self.platform_key(&platform)?;
        self.platforms
            .get(&key)
            .map(|registered| registered.specific)
            .ok_or(PlatformQueryError::UnknownPlatform { name: key })
    }

    /// Resolves a platform's inherited adblock product.
    pub fn product(
        &self,
        platform: impl Into<Platform>,
    ) -> Result<AdblockProduct, PlatformQueryError> {
        Ok(self.specific_platform(platform)?.product())
    }

    /// Resolves the availability of one built-in or custom concrete target.
    ///
    /// Custom platforms inherit the availability of their concrete base.
    pub fn availability(
        &self,
        platform: impl Into<Platform>,
    ) -> Result<PlatformAvailability, PlatformQueryError> {
        Ok(self.specific_platform(platform)?.availability())
    }

    /// Returns whether one built-in or custom concrete target is available.
    pub fn is_available(&self, platform: impl Into<Platform>) -> Result<bool, PlatformQueryError> {
        Ok(self.availability(platform)?.is_available())
    }

    /// Expands a concrete or grouped query into distinct concrete platforms.
    pub fn concrete_platforms(
        &self,
        query: impl Into<PlatformQuery>,
    ) -> Result<Vec<Platform>, PlatformQueryError> {
        Ok(self
            .expand_query(&query.into())?
            .into_iter()
            .map(|member| member.platform)
            .collect())
    }

    /// Resolves per-platform feature support.
    ///
    /// Group queries return one result for each distinct concrete platform;
    /// mixed states are never folded into a Boolean or a synthetic status.
    pub fn support<Q, F>(
        &self,
        query: Q,
        feature: F,
    ) -> Result<Vec<PlatformFeatureSupport>, PlatformQueryError>
    where
        Q: Into<PlatformQuery>,
        F: Into<SyntaxFeature>,
    {
        self.query_support(query.into(), feature.into())
    }

    /// Resolves per-platform feature support for borrowed query and feature
    /// values.
    pub fn query_support(
        &self,
        query: impl Into<PlatformQuery>,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<Vec<PlatformFeatureSupport>, PlatformQueryError> {
        let feature = feature.into();
        let members = self.expand_query(&query.into())?;
        let mut results = Vec::with_capacity(members.len());
        for member in members {
            let registered = self
                .platforms
                .get(member.platform.as_str())
                .expect("expanded registry member is registered");
            let support = if registered.specific.availability().is_available() {
                member
                    .overrides
                    .get(&feature)
                    .or_else(|| registered.overrides.get(&feature))
                    .copied()
                    .unwrap_or_else(|| built_in_support(registered.specific, &feature))
            } else {
                FeatureSupport::Unsupported
            };
            if support == FeatureSupport::Unknown {
                return Err(PlatformQueryError::UndefinedSupport {
                    platform: member.platform,
                    feature,
                });
            }
            results.push(PlatformFeatureSupport {
                platform: member.platform,
                support,
            });
        }
        Ok(results)
    }

    /// Resolves support for one concrete platform.
    pub fn concrete_support(
        &self,
        platform: impl Into<Platform>,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<FeatureSupport, PlatformQueryError> {
        let mut results = self.support(PlatformQuery::Platform(platform.into()), feature)?;
        debug_assert_eq!(results.len(), 1);
        Ok(results
            .pop()
            .expect("a concrete platform query has one result")
            .support)
    }

    /// Resolves per-platform regular-expression behavior.
    ///
    /// Group queries produce one result per distinct concrete member. Group
    /// overrides take precedence over registered custom-platform overrides,
    /// and custom definitions take precedence over their inherited built-in
    /// behavior. Availability is never overridable.
    pub fn regex_behavior(
        &self,
        query: impl Into<PlatformQuery>,
        context: RegexContext,
    ) -> Result<Vec<PlatformRegexBehavior>, PlatformQueryError> {
        self.query_regex_behavior(query, context)
    }

    /// Resolves per-platform regular-expression behavior for a query.
    pub fn query_regex_behavior(
        &self,
        query: impl Into<PlatformQuery>,
        context: RegexContext,
    ) -> Result<Vec<PlatformRegexBehavior>, PlatformQueryError> {
        let members = self.expand_query(&query.into())?;
        let mut results = Vec::with_capacity(members.len());
        for member in members {
            let registered = self
                .platforms
                .get(member.platform.as_str())
                .expect("expanded registry member is registered");
            let behavior = if registered.specific.availability().is_available() {
                member
                    .regex_overrides
                    .get(&context)
                    .or_else(|| registered.regex_overrides.get(&context))
                    .cloned()
                    .or_else(|| {
                        built_in_regex_behavior(registered.specific, context)
                            .map(|result| result.behavior().clone())
                    })
                    .ok_or_else(|| PlatformQueryError::UndefinedRegexBehavior {
                        platform: member.platform.clone(),
                        context,
                    })?
            } else {
                RegexContextBehavior::Unsupported
            };
            results.push(PlatformRegexBehavior::new(
                member.platform,
                context,
                behavior,
            ));
        }
        Ok(results)
    }

    /// Resolves regex behavior for one concrete platform.
    pub fn concrete_regex_behavior(
        &self,
        platform: impl Into<Platform>,
        context: RegexContext,
    ) -> Result<PlatformRegexBehavior, PlatformQueryError> {
        let mut results =
            self.query_regex_behavior(PlatformQuery::Platform(platform.into()), context)?;
        debug_assert_eq!(results.len(), 1);
        Ok(results
            .pop()
            .expect("a concrete platform query has one result"))
    }

    /// Returns whether one concrete platform has a presently usable feature.
    ///
    /// Deprecated support is usable. Removed, unsupported, and undefined
    /// states return `false` or a query error, respectively.
    pub fn is_supported(
        &self,
        platform: impl Into<Platform>,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<bool, PlatformQueryError> {
        Ok(self.concrete_support(platform, feature)?.is_usable())
    }

    /// Expands a pipe/negation platform expression against this registry.
    ///
    /// Positive terms add concrete members and `~term` removes members. The
    /// expression must contain at least one concrete member after expansion.
    pub fn evaluate_expression(
        &self,
        expression: &str,
    ) -> Result<Vec<Platform>, PlatformExpressionError> {
        PlatformExpressionEvaluator::evaluate(self, expression)
    }

    /// Resolves feature support for every platform selected by an expression.
    pub fn support_expression(
        &self,
        expression: &str,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<Vec<PlatformFeatureSupport>, PlatformExpressionError> {
        let feature = feature.into();
        if expression.trim().is_empty() {
            return Err(PlatformExpressionError::Empty);
        }
        let mut selected: Vec<PlatformFeatureSupport> = Vec::new();
        for raw_term in expression.split('|') {
            let raw_term = raw_term.trim();
            if raw_term.is_empty() {
                return Err(PlatformExpressionError::EmptyTerm);
            }
            let (negated, name) = raw_term
                .strip_prefix('~')
                .map_or((false, raw_term), |name| (true, name.trim()));
            if name.is_empty() {
                return Err(PlatformExpressionError::EmptyTerm);
            }
            if negated {
                let excluded = self
                    .concrete_platforms(PlatformQuery::named(name))
                    .map_err(PlatformExpressionError::Query)?;
                selected.retain(|result| !excluded.contains(&result.platform));
                continue;
            }
            let incoming = self
                .query_support(PlatformQuery::named(name), feature.clone())
                .map_err(PlatformExpressionError::Query)?;
            for result in incoming {
                if let Some(existing) = selected
                    .iter()
                    .find(|existing| existing.platform == result.platform)
                {
                    if existing.support != result.support {
                        return Err(PlatformExpressionError::ConflictingSupport {
                            platform: result.platform,
                            feature: feature.clone(),
                            previous: existing.support,
                            current: result.support,
                        });
                    }
                } else {
                    selected.push(result);
                }
            }
        }
        if selected.is_empty() {
            return Err(PlatformExpressionError::EmptyResult);
        }
        Ok(selected)
    }

    fn from_builder(builder: PlatformRegistryBuilder) -> Result<Self, PlatformDefinitionError> {
        let mut claimed_names = HashMap::new();
        let mut platforms = HashMap::new();

        for specific in SpecificPlatform::KNOWN_ALL {
            let key = specific.as_str().to_owned();
            let platform = Platform::from(*specific);
            claimed_names.insert(key.clone(), "platform");
            platforms.insert(
                key,
                RegisteredPlatform {
                    value: platform,
                    specific: *specific,
                    overrides: HashMap::new(),
                    regex_overrides: HashMap::new(),
                },
            );
        }

        let mut groups = HashMap::new();
        for group in PlatformGroup::ALL {
            let key = group.as_str().to_owned();
            claimed_names.insert(key.clone(), "group");
            groups.insert(
                key,
                RegisteredGroup {
                    members: group
                        .specific_platforms()
                        .expect("built-in group expansion")
                        .into_iter()
                        .map(|specific| ExpandedGroupMember {
                            platform: Platform::from(specific),
                            overrides: HashMap::new(),
                            regex_overrides: HashMap::new(),
                        })
                        .collect(),
                },
            );
        }

        let mut raw_platforms = HashMap::new();
        for definition in builder.platforms {
            validate_platform_name(&definition.name)?;
            claim_name(&mut claimed_names, definition.name.as_ref())?;
            let overrides = compile_overrides(definition.name.as_ref(), definition.overrides)?;
            let regex_overrides =
                compile_regex_overrides(definition.name.as_ref(), definition.regex_overrides)?;
            let name = definition.name.into_string();
            raw_platforms.insert(
                name,
                RawPlatformDefinition {
                    base: definition.base,
                    overrides,
                    regex_overrides,
                },
            );
        }

        let mut raw_groups = HashMap::new();
        for definition in builder.groups {
            validate_platform_name(&definition.name)?;
            if definition.members.is_empty() {
                return Err(PlatformDefinitionError::EmptyGroup {
                    group: definition.name.to_string(),
                });
            }
            claim_name(&mut claimed_names, definition.name.as_ref())?;
            let overrides = compile_overrides(definition.name.as_ref(), definition.overrides)?;
            let regex_overrides =
                compile_regex_overrides(definition.name.as_ref(), definition.regex_overrides)?;
            reject_duplicate_direct_members(definition.name.as_ref(), &definition.members)?;
            let name = definition.name.into_string();
            raw_groups.insert(
                name,
                RawGroupDefinition {
                    members: definition.members,
                    overrides,
                    regex_overrides,
                },
            );
        }

        let custom_names: Vec<_> = raw_platforms.keys().cloned().collect();
        let mut inheritance = Vec::new();
        for name in custom_names {
            resolve_custom_platform(&name, &raw_platforms, &mut platforms, &mut inheritance)?;
        }

        let custom_group_names: Vec<_> = raw_groups.keys().cloned().collect();
        let mut group_cycle = Vec::new();
        for name in custom_group_names {
            resolve_custom_group(
                &name,
                &raw_platforms,
                &raw_groups,
                &platforms,
                &mut groups,
                &mut group_cycle,
            )?;
        }

        Ok(Self { platforms, groups })
    }

    fn expand_query(
        &self,
        query: &PlatformQuery,
    ) -> Result<Vec<ExpandedGroupMember>, PlatformQueryError> {
        match query {
            PlatformQuery::Platform(platform) => {
                let key = self.platform_key(platform)?;
                self.platforms
                    .get(&key)
                    .map(|registered| {
                        vec![ExpandedGroupMember {
                            platform: registered.value.clone(),
                            overrides: HashMap::new(),
                            regex_overrides: HashMap::new(),
                        }]
                    })
                    .ok_or(PlatformQueryError::UnknownPlatform { name: key })
            }
            PlatformQuery::Group(group) => {
                let key = self.group_key(group)?;
                self.groups
                    .get(&key)
                    .map(|group| group.members.clone())
                    .ok_or(PlatformQueryError::UnknownGroup { name: key })
            }
            PlatformQuery::Name(name) => {
                let key = self.name_query_key(name)?;
                if let Some(platform) = self.platforms.get(&key) {
                    return Ok(vec![ExpandedGroupMember {
                        platform: platform.value.clone(),
                        overrides: HashMap::new(),
                        regex_overrides: HashMap::new(),
                    }]);
                }
                self.groups
                    .get(&key)
                    .map(|group| group.members.clone())
                    .ok_or(PlatformQueryError::UnknownName { name: key })
            }
        }
    }

    fn platform_key(&self, platform: &Platform) -> Result<String, PlatformQueryError> {
        if let Some(specific) = platform.specific() {
            return Ok(specific.as_str().to_owned());
        }
        validate_query_name(platform.as_str())?;
        Ok(platform.as_str().to_owned())
    }

    fn group_key(&self, group: &PlatformGroup) -> Result<String, PlatformQueryError> {
        if let Some(generic) = group.generic() {
            return Ok(generic.as_str().to_owned());
        }
        validate_query_name(group.as_str())?;
        Ok(group.as_str().to_owned())
    }

    fn name_query_key(&self, name: &str) -> Result<String, PlatformQueryError> {
        if let Some(platform) = SpecificPlatform::from_name(name) {
            return Ok(platform.as_str().to_owned());
        }
        if let Some(group) = PlatformGroup::from_name(name) {
            return Ok(group.as_str().to_owned());
        }
        validate_query_name(name)?;
        Ok(name.to_owned())
    }
}

impl Default for PlatformRegistry {
    fn default() -> Self {
        Self::builtins()
    }
}

/// Stateless evaluator for AGTree-style platform expressions.
#[derive(Copy, Clone, Debug, Default)]
pub struct PlatformExpressionEvaluator;

impl PlatformExpressionEvaluator {
    /// Evaluates `name|group|~excluded` against an explicit registry.
    pub fn evaluate(
        registry: &PlatformRegistry,
        expression: &str,
    ) -> Result<Vec<Platform>, PlatformExpressionError> {
        if expression.trim().is_empty() {
            return Err(PlatformExpressionError::Empty);
        }
        let mut selected = Vec::new();
        for raw_term in expression.split('|') {
            let raw_term = raw_term.trim();
            if raw_term.is_empty() {
                return Err(PlatformExpressionError::EmptyTerm);
            }
            let (negated, name) = raw_term
                .strip_prefix('~')
                .map_or((false, raw_term), |name| (true, name.trim()));
            if name.is_empty() {
                return Err(PlatformExpressionError::EmptyTerm);
            }
            let members = registry
                .concrete_platforms(PlatformQuery::named(name))
                .map_err(PlatformExpressionError::Query)?;
            if negated {
                selected.retain(|platform: &Platform| !members.contains(platform));
            } else {
                for member in members {
                    if !selected.contains(&member) {
                        selected.push(member);
                    }
                }
            }
        }
        if selected.is_empty() {
            return Err(PlatformExpressionError::EmptyResult);
        }
        Ok(selected)
    }
}

/// Invalid or unresolved platform-expression diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformExpressionError {
    /// The complete expression is empty.
    Empty,
    /// One pipe-separated term is empty.
    EmptyTerm,
    /// The expression did not retain any concrete platform.
    EmptyResult,
    /// A term could not be resolved by the registry.
    Query(PlatformQueryError),
    /// Overlapping groups assign different support to one concrete platform.
    ConflictingSupport {
        /// Affected concrete platform.
        platform: Platform,
        /// Feature whose support conflicts.
        feature: SyntaxFeature,
        /// Previously selected state.
        previous: FeatureSupport,
        /// Newly selected state.
        current: FeatureSupport,
    },
}

impl fmt::Display for PlatformExpressionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("platform expression is empty"),
            Self::EmptyTerm => formatter.write_str("platform expression contains an empty term"),
            Self::EmptyResult => formatter.write_str("platform expression selects no platforms"),
            Self::Query(error) => fmt::Display::fmt(error, formatter),
            Self::ConflictingSupport {
                platform,
                feature,
                previous,
                current,
            } => write!(
                formatter,
                "platform expression assigns conflicting support to {platform} for {feature}: {previous:?} versus {current:?}"
            ),
        }
    }
}

impl std::error::Error for PlatformExpressionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Query(error) => Some(error),
            _ => None,
        }
    }
}

fn validate_platform_name(name: &str) -> Result<(), PlatformDefinitionError> {
    let mut bytes = name.bytes();
    if !bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        || !bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
    {
        return Err(PlatformDefinitionError::InvalidName {
            name: name.to_owned(),
            reason: PLATFORM_NAME_ERROR,
        });
    }
    Ok(())
}

fn reject_reserved_platform_name(name: &str) -> Result<(), PlatformDefinitionError> {
    if let Some(availability) = reserved_platform_availability(name) {
        return Err(PlatformDefinitionError::ReservedName {
            name: name.to_owned(),
            availability,
        });
    }
    Ok(())
}

fn reject_custom_platform_name(name: &str) -> Result<(), PlatformDefinitionError> {
    if SpecificPlatform::from_name(name).is_some() || PlatformGroup::from_name(name).is_some() {
        return Err(PlatformDefinitionError::DuplicateName {
            name: name.to_owned(),
        });
    }
    reject_reserved_platform_name(name)
}

fn validate_query_name(name: &str) -> Result<(), PlatformQueryError> {
    validate_platform_name(name).map_err(|error| match error {
        PlatformDefinitionError::InvalidName { name, reason } => {
            PlatformQueryError::InvalidName { name, reason }
        }
        _ => unreachable!("platform-name validation only emits InvalidName"),
    })
}

fn claim_name(
    claimed: &mut HashMap<String, &'static str>,
    name: &str,
) -> Result<(), PlatformDefinitionError> {
    if claimed.contains_key(name) {
        return Err(PlatformDefinitionError::DuplicateName {
            name: name.to_owned(),
        });
    }
    reject_custom_platform_name(name)?;
    claimed.insert(name.to_owned(), "custom");
    Ok(())
}

fn compile_overrides(
    owner: &str,
    overrides: Vec<(SyntaxFeature, FeatureSupport)>,
) -> Result<HashMap<SyntaxFeature, FeatureSupport>, PlatformDefinitionError> {
    let mut compiled = HashMap::new();
    for (feature, support) in overrides {
        if let Some(previous) = compiled.insert(feature.clone(), support)
            && previous != support
        {
            return Err(PlatformDefinitionError::ConflictingOverride {
                owner: owner.to_owned(),
                platform: None,
                feature,
                previous,
                current: support,
            });
        }
    }
    Ok(compiled)
}

fn compile_regex_overrides(
    owner: &str,
    overrides: Vec<(RegexContext, RegexContextBehavior)>,
) -> Result<HashMap<RegexContext, RegexContextBehavior>, PlatformDefinitionError> {
    let mut compiled = HashMap::new();
    for (context, behavior) in overrides {
        if let Some(previous) = compiled.insert(context, behavior.clone())
            && previous != behavior
        {
            return Err(PlatformDefinitionError::ConflictingRegexOverride {
                owner: owner.to_owned(),
                platform: None,
                context,
                previous,
                current: behavior,
            });
        }
    }
    Ok(compiled)
}

fn reject_duplicate_direct_members(
    group: &str,
    members: &[PlatformQuery],
) -> Result<(), PlatformDefinitionError> {
    let mut seen = HashSet::new();
    for member in members {
        if !seen.insert(member) {
            return Err(PlatformDefinitionError::DuplicateMember {
                group: group.to_owned(),
                member: member.to_string(),
            });
        }
    }
    Ok(())
}

fn resolve_custom_platform(
    name: &str,
    definitions: &HashMap<String, RawPlatformDefinition>,
    resolved: &mut HashMap<String, RegisteredPlatform>,
    path: &mut Vec<String>,
) -> Result<RegisteredPlatform, PlatformDefinitionError> {
    if let Some(platform) = resolved.get(name) {
        return Ok(platform.clone());
    }

    if let Some(position) = path.iter().position(|item| item == name) {
        let mut cycle = path[position..].to_vec();
        cycle.push(name.to_owned());
        return Err(PlatformDefinitionError::InheritanceCycle { cycle });
    }

    let definition = definitions
        .get(name)
        .expect("custom platform resolver receives a known definition");
    path.push(name.to_owned());
    let base = match &definition.base {
        Platform::Custom(base_name) => {
            let key = base_name.to_string();
            if let Some(platform) = resolved.get(&key) {
                platform.clone()
            } else if definitions.contains_key(&key) {
                resolve_custom_platform(&key, definitions, resolved, path)?
            } else {
                return Err(PlatformDefinitionError::UnknownBase {
                    platform: name.to_owned(),
                    base: key,
                });
            }
        }
        base => {
            let key = base.as_str();
            resolved
                .get(key)
                .expect("all built-in platforms are registered")
                .clone()
        }
    };

    let mut overrides = base.overrides;
    for (feature, support) in &definition.overrides {
        overrides.insert(feature.clone(), *support);
    }
    let mut regex_overrides = base.regex_overrides;
    for (context, behavior) in &definition.regex_overrides {
        regex_overrides.insert(*context, behavior.clone());
    }
    let registered = RegisteredPlatform {
        value: Platform::custom(name),
        specific: base.specific,
        overrides,
        regex_overrides,
    };
    path.pop();
    resolved.insert(name.to_owned(), registered.clone());
    Ok(registered)
}

fn resolve_custom_group(
    name: &str,
    platform_definitions: &HashMap<String, RawPlatformDefinition>,
    group_definitions: &HashMap<String, RawGroupDefinition>,
    platforms: &HashMap<String, RegisteredPlatform>,
    groups: &mut HashMap<String, RegisteredGroup>,
    path: &mut Vec<String>,
) -> Result<RegisteredGroup, PlatformDefinitionError> {
    if let Some(group) = groups.get(name) {
        return Ok(group.clone());
    }
    if let Some(position) = path.iter().position(|item| item == name) {
        let mut cycle = path[position..].to_vec();
        cycle.push(name.to_owned());
        return Err(PlatformDefinitionError::GroupCycle { cycle });
    }

    let definition = group_definitions
        .get(name)
        .expect("custom group resolver receives a known definition");
    path.push(name.to_owned());
    let mut members: Vec<ExpandedGroupMember> = Vec::new();
    for member in &definition.members {
        let expanded = expand_definition_member(
            name,
            member,
            platform_definitions,
            group_definitions,
            platforms,
            groups,
            path,
        )?;
        for candidate in expanded {
            if let Some(position) = members
                .iter()
                .position(|existing| existing.platform == candidate.platform)
            {
                merge_group_overrides(
                    name,
                    &candidate.platform,
                    &mut members[position].overrides,
                    &candidate.overrides,
                )?;
                merge_group_regex_overrides(
                    name,
                    &candidate.platform,
                    &mut members[position].regex_overrides,
                    &candidate.regex_overrides,
                )?;
                continue;
            }
            members.push(candidate);
        }
    }
    for member in &mut members {
        merge_group_overrides(
            name,
            &member.platform,
            &mut member.overrides,
            &definition.overrides,
        )?;
        merge_group_regex_overrides(
            name,
            &member.platform,
            &mut member.regex_overrides,
            &definition.regex_overrides,
        )?;
    }
    path.pop();
    let registered = RegisteredGroup { members };
    groups.insert(name.to_owned(), registered.clone());
    Ok(registered)
}

#[allow(clippy::too_many_arguments)]
fn expand_definition_member(
    owner: &str,
    member: &PlatformQuery,
    platform_definitions: &HashMap<String, RawPlatformDefinition>,
    group_definitions: &HashMap<String, RawGroupDefinition>,
    platforms: &HashMap<String, RegisteredPlatform>,
    groups: &mut HashMap<String, RegisteredGroup>,
    path: &mut Vec<String>,
) -> Result<Vec<ExpandedGroupMember>, PlatformDefinitionError> {
    let (name, forced_kind) = match member {
        PlatformQuery::Platform(platform) => (platform.as_str(), Some(false)),
        PlatformQuery::Group(group) => (group.as_str(), Some(true)),
        PlatformQuery::Name(name) => (name.as_ref(), None),
    };

    let direct_platform = platforms.get(name).map(|platform| ExpandedGroupMember {
        platform: platform.value.clone(),
        overrides: HashMap::new(),
        regex_overrides: HashMap::new(),
    });
    if forced_kind != Some(true)
        && let Some(platform) = direct_platform
    {
        return Ok(vec![platform]);
    }

    if forced_kind != Some(false) {
        if let Some(group) = groups.get(name) {
            return Ok(group.members.clone());
        }
        if group_definitions.contains_key(name) {
            return Ok(resolve_custom_group(
                name,
                platform_definitions,
                group_definitions,
                platforms,
                groups,
                path,
            )?
            .members);
        }
    }

    Err(PlatformDefinitionError::UnknownMember {
        group: owner.to_owned(),
        member: name.to_owned(),
    })
}

fn merge_group_overrides(
    owner: &str,
    platform: &Platform,
    target: &mut HashMap<SyntaxFeature, FeatureSupport>,
    overrides: &HashMap<SyntaxFeature, FeatureSupport>,
) -> Result<(), PlatformDefinitionError> {
    for (feature, support) in overrides {
        if let Some(previous) = target.insert(feature.clone(), *support)
            && previous != *support
        {
            return Err(PlatformDefinitionError::ConflictingOverride {
                owner: owner.to_owned(),
                platform: Some(platform.to_string()),
                feature: feature.clone(),
                previous,
                current: *support,
            });
        }
    }
    Ok(())
}

fn merge_group_regex_overrides(
    owner: &str,
    platform: &Platform,
    target: &mut HashMap<RegexContext, RegexContextBehavior>,
    overrides: &HashMap<RegexContext, RegexContextBehavior>,
) -> Result<(), PlatformDefinitionError> {
    for (context, behavior) in overrides {
        if let Some(previous) = target.insert(*context, behavior.clone())
            && previous != behavior.clone()
        {
            return Err(PlatformDefinitionError::ConflictingRegexOverride {
                owner: owner.to_owned(),
                platform: Some(platform.to_string()),
                context: *context,
                previous,
                current: behavior.clone(),
            });
        }
    }
    Ok(())
}

fn built_in_support(platform: SpecificPlatform, feature: &SyntaxFeature) -> FeatureSupport {
    match feature {
        SyntaxFeature::RuleFamily(family) => rule_family_support(platform, *family),
        SyntaxFeature::NetworkModifier(name) => table_support(modifiers(), name, platform),
        SyntaxFeature::Redirect(name) => table_support(redirects(), name, platform),
        SyntaxFeature::ScriptletInjection(name) => table_support(scriptlets(), name, platform),
        SyntaxFeature::CosmeticModifier(name) => cosmetic_modifier_support(platform, name),
        SyntaxFeature::SelectorDialect(dialect) => selector_dialect_support(platform, *dialect),
        SyntaxFeature::JsonPathDialect(dialect) => json_path_dialect_support(platform, *dialect),
        SyntaxFeature::TrustGatedSyntax(syntax) => trust_gated_support(platform, syntax),
    }
}

fn rule_family_support(platform: SpecificPlatform, family: RuleFamily) -> FeatureSupport {
    use RuleFamily::{
        Comment, Cosmetic, CssInjection, ElementHiding, Host, HtmlFiltering, JsInjection, Network,
        ScriptletInjection,
    };

    let known = match family {
        Network | Host | Cosmetic | Comment | ElementHiding | CssInjection => true,
        HtmlFiltering => {
            platform.accepts_syntax(crate::nodes::AdblockSyntax::AdGuard)
                || platform.accepts_syntax(crate::nodes::AdblockSyntax::UBlockOrigin)
        }
        JsInjection => platform.accepts_syntax(crate::nodes::AdblockSyntax::AdGuard),
        ScriptletInjection => {
            platform.accepts_syntax(crate::nodes::AdblockSyntax::AdGuard)
                || platform.accepts_syntax(crate::nodes::AdblockSyntax::UBlockOrigin)
                || platform.accepts_syntax(crate::nodes::AdblockSyntax::AdblockPlus)
        }
    };
    if known {
        FeatureSupport::Supported
    } else {
        FeatureSupport::Unsupported
    }
}

fn table_support<T: CompatibilityRecord + 'static>(
    table: &CompatibilityTable<T>,
    name: &str,
    platform: SpecificPlatform,
) -> FeatureSupport {
    if platform.product() == AdblockProduct::WBlock {
        let mut lifecycle = FeatureSupport::Unsupported;
        for source in [
            SpecificPlatform::UboExtChrome,
            SpecificPlatform::AdgExtChrome,
            SpecificPlatform::AbpExtChrome,
        ] {
            match direct_table_support(table, name, source) {
                FeatureSupport::Supported => return FeatureSupport::Supported,
                FeatureSupport::Deprecated => lifecycle = FeatureSupport::Deprecated,
                FeatureSupport::Removed => {
                    if lifecycle == FeatureSupport::Unsupported {
                        lifecycle = FeatureSupport::Removed;
                    }
                }
                FeatureSupport::Unsupported | FeatureSupport::Unknown => {}
            }
        }
        return if table.exists_any(name) {
            lifecycle
        } else {
            FeatureSupport::Unknown
        };
    }
    direct_table_support(table, name, platform)
}

fn direct_table_support<T: CompatibilityRecord + 'static>(
    table: &CompatibilityTable<T>,
    name: &str,
    platform: SpecificPlatform,
) -> FeatureSupport {
    if !table.exists(name, platform.mask()) {
        return if table.exists_any(name) {
            FeatureSupport::Unsupported
        } else {
            FeatureSupport::Unknown
        };
    }
    let data = table
        .single(name, platform)
        .expect("an existing exact-name variant has platform data");
    let metadata = data.metadata();
    if metadata.removed {
        FeatureSupport::Removed
    } else if metadata.deprecated {
        FeatureSupport::Deprecated
    } else {
        FeatureSupport::Supported
    }
}

fn cosmetic_modifier_support(platform: SpecificPlatform, name: &str) -> FeatureSupport {
    if name == "matches-path" && platform.accepts_syntax(crate::nodes::AdblockSyntax::UBlockOrigin)
    {
        FeatureSupport::Supported
    } else if platform.accepts_syntax(crate::nodes::AdblockSyntax::AdGuard) {
        table_support(modifiers(), name, platform)
    } else if platform.accepts_syntax(crate::nodes::AdblockSyntax::UBlockOrigin) {
        if modifiers().exists_any(name) {
            FeatureSupport::Unsupported
        } else {
            FeatureSupport::Unknown
        }
    } else {
        match platform.product() {
            AdblockProduct::AdblockPlus => {
                if modifiers().exists_any(name) || name == "matches-path" {
                    FeatureSupport::Unsupported
                } else {
                    FeatureSupport::Unknown
                }
            }
            AdblockProduct::AdGuard | AdblockProduct::UBlockOrigin | AdblockProduct::WBlock => {
                FeatureSupport::Unknown
            }
        }
    }
}

fn selector_dialect_support(
    platform: SpecificPlatform,
    dialect: SelectorDialect,
) -> FeatureSupport {
    let syntax = match dialect {
        SelectorDialect::CommonCss => return FeatureSupport::Supported,
        SelectorDialect::AdGuard => crate::nodes::AdblockSyntax::AdGuard,
        SelectorDialect::UBlockOrigin => crate::nodes::AdblockSyntax::UBlockOrigin,
        SelectorDialect::AdblockPlus => crate::nodes::AdblockSyntax::AdblockPlus,
    };
    if platform.accepts_syntax(syntax) {
        FeatureSupport::Supported
    } else {
        FeatureSupport::Unsupported
    }
}

fn json_path_dialect_support(
    platform: SpecificPlatform,
    dialect: JsonPathDialect,
) -> FeatureSupport {
    let syntax = match dialect {
        JsonPathDialect::AdGuard => crate::nodes::AdblockSyntax::AdGuard,
        JsonPathDialect::UBlockOrigin => crate::nodes::AdblockSyntax::UBlockOrigin,
        JsonPathDialect::AdblockPlus => crate::nodes::AdblockSyntax::AdblockPlus,
    };
    if platform.accepts_syntax(syntax) {
        FeatureSupport::Supported
    } else {
        FeatureSupport::Unsupported
    }
}

fn trust_gated_support(platform: SpecificPlatform, syntax: &TrustGatedSyntax) -> FeatureSupport {
    match syntax {
        TrustGatedSyntax::Scriptlet(name) => {
            if platform.product() == AdblockProduct::WBlock {
                let mut result = FeatureSupport::Unsupported;
                for source in [
                    SpecificPlatform::UboExtChrome,
                    SpecificPlatform::AdgExtChrome,
                    SpecificPlatform::AbpExtChrome,
                ] {
                    if let Some(data) = scriptlets().single(name, source)
                        && scriptlets().exists(name, source.mask())
                    {
                        let candidate = if data.metadata.removed {
                            FeatureSupport::Removed
                        } else if data.metadata.deprecated {
                            FeatureSupport::Deprecated
                        } else if data.requires_trust {
                            FeatureSupport::Supported
                        } else {
                            FeatureSupport::Unsupported
                        };
                        if candidate == FeatureSupport::Supported {
                            return candidate;
                        }
                        if candidate == FeatureSupport::Deprecated
                            || result == FeatureSupport::Unsupported
                        {
                            result = candidate;
                        }
                    }
                }
                return if scriptlets().exists_any(name) {
                    result
                } else {
                    FeatureSupport::Unknown
                };
            }
            if !scriptlets().exists(name, platform.mask()) {
                return table_support(scriptlets(), name, platform);
            }
            let Some(data) = scriptlets().single(name, platform) else {
                return FeatureSupport::Unknown;
            };
            if data.metadata.removed {
                FeatureSupport::Removed
            } else if data.metadata.deprecated {
                FeatureSupport::Deprecated
            } else if data.requires_trust {
                FeatureSupport::Supported
            } else {
                FeatureSupport::Unsupported
            }
        }
        TrustGatedSyntax::JsonPathAssignment(dialect) => {
            json_path_dialect_support(platform, *dialect)
        }
        TrustGatedSyntax::Custom(_) => FeatureSupport::Unknown,
    }
}

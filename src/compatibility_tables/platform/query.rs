use std::fmt;

use crate::compatibility_tables::{GenericPlatform, PlatformAvailability, SpecificPlatform};
use crate::nodes::AdblockProduct;

use super::compile::{reject_custom_platform_name, validate_platform_name};
use super::{PlatformDefinitionError, PlatformGroupDefinition};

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
    /// Brave Browser for Linux.
    BraveOsLinux,
    /// Brave Browser for Windows.
    BraveOsWindows,
    /// Brave Browser for macOS.
    BraveOsMacos,
    /// Brave Browser for Android.
    BraveOsAndroid,
    /// Brave Browser for iOS.
    BraveOsIos,
    /// Firefox for Linux.
    FirefoxOsLinux,
    /// Firefox for Windows.
    FirefoxOsWindows,
    /// Firefox for macOS.
    FirefoxOsMacos,
    /// Firefox for Android.
    FirefoxOsAndroid,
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
            Self::BraveOsLinux => SpecificPlatform::BraveOsLinux,
            Self::BraveOsWindows => SpecificPlatform::BraveOsWindows,
            Self::BraveOsMacos => SpecificPlatform::BraveOsMacos,
            Self::BraveOsAndroid => SpecificPlatform::BraveOsAndroid,
            Self::BraveOsIos => SpecificPlatform::BraveOsIos,
            Self::FirefoxOsLinux => SpecificPlatform::FirefoxOsLinux,
            Self::FirefoxOsWindows => SpecificPlatform::FirefoxOsWindows,
            Self::FirefoxOsMacos => SpecificPlatform::FirefoxOsMacos,
            Self::FirefoxOsAndroid => SpecificPlatform::FirefoxOsAndroid,
            Self::Custom(_) => return None,
        })
    }

    /// Returns the product for a built-in platform.
    ///
    /// Use [`crate::compatibility_tables::PlatformRegistry::product`] to resolve inherited custom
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
    /// Custom references require a [`crate::compatibility_tables::PlatformRegistry`] to resolve inherited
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
            SpecificPlatform::BraveOsLinux => Self::BraveOsLinux,
            SpecificPlatform::BraveOsWindows => Self::BraveOsWindows,
            SpecificPlatform::BraveOsMacos => Self::BraveOsMacos,
            SpecificPlatform::BraveOsAndroid => Self::BraveOsAndroid,
            SpecificPlatform::BraveOsIos => Self::BraveOsIos,
            SpecificPlatform::FirefoxOsLinux => Self::FirefoxOsLinux,
            SpecificPlatform::FirefoxOsWindows => Self::FirefoxOsWindows,
            SpecificPlatform::FirefoxOsMacos => Self::FirefoxOsMacos,
            SpecificPlatform::FirefoxOsAndroid => Self::FirefoxOsAndroid,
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
    /// Brave desktop operating-system targets.
    BraveDesktopAny,
    /// Brave Android and iOS targets.
    BraveMobileAny,
    /// All Brave Browser targets.
    BraveAny,
    /// Firefox desktop operating-system targets.
    FirefoxDesktopAny,
    /// All Firefox targets.
    FirefoxAny,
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
        Self::BraveDesktopAny,
        Self::BraveMobileAny,
        Self::BraveAny,
        Self::FirefoxDesktopAny,
        Self::FirefoxAny,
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
            Self::BraveDesktopAny => "brave_desktop_any",
            Self::BraveMobileAny => "brave_mobile_any",
            Self::BraveAny => "brave_any",
            Self::FirefoxDesktopAny => "firefox_desktop_any",
            Self::FirefoxAny => "firefox_any",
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
            | Self::BraveDesktopAny
            | Self::BraveMobileAny
            | Self::BraveAny
            | Self::FirefoxDesktopAny
            | Self::FirefoxAny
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
                Self::BraveDesktopAny | Self::BraveMobileAny | Self::BraveAny => {
                    Some(AdblockProduct::Brave)
                }
                Self::FirefoxDesktopAny | Self::FirefoxAny => Some(AdblockProduct::Firefox),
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
            Self::BraveDesktopAny => vec![
                SpecificPlatform::BraveOsLinux,
                SpecificPlatform::BraveOsWindows,
                SpecificPlatform::BraveOsMacos,
            ],
            Self::BraveMobileAny => vec![
                SpecificPlatform::BraveOsAndroid,
                SpecificPlatform::BraveOsIos,
            ],
            Self::BraveAny => vec![
                SpecificPlatform::BraveOsLinux,
                SpecificPlatform::BraveOsWindows,
                SpecificPlatform::BraveOsMacos,
                SpecificPlatform::BraveOsAndroid,
                SpecificPlatform::BraveOsIos,
            ],
            Self::FirefoxDesktopAny => vec![
                SpecificPlatform::FirefoxOsLinux,
                SpecificPlatform::FirefoxOsWindows,
                SpecificPlatform::FirefoxOsMacos,
            ],
            Self::FirefoxAny => vec![
                SpecificPlatform::FirefoxOsLinux,
                SpecificPlatform::FirefoxOsWindows,
                SpecificPlatform::FirefoxOsMacos,
                SpecificPlatform::FirefoxOsAndroid,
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

use crate::nodes::{AdblockProduct, AdblockSyntax};

use super::PlatformMask;

/// Availability of a concrete or reserved platform identity.
///
/// Built-in target identities can be available, known but unavailable, or
/// reserved as a spelling without a public [`SpecificPlatform`] variant.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PlatformAvailability {
    /// The target is available for public platform selection.
    Available,
    /// The target is a known identity but is not currently selectable.
    Unavailable,
    /// The target name is reserved and cannot be registered as a custom target.
    Reserved,
}

impl PlatformAvailability {
    /// Returns whether a target with this availability may be selected.
    #[must_use]
    pub const fn is_available(self) -> bool {
        matches!(self, Self::Available)
    }

    /// Returns whether a known target is currently unavailable.
    #[must_use]
    pub const fn is_unavailable(self) -> bool {
        matches!(self, Self::Unavailable)
    }

    /// Returns whether this availability reserves a future built-in name.
    #[must_use]
    pub const fn is_reserved(self) -> bool {
        matches!(self, Self::Reserved)
    }
}

/// Stable identity metadata for one concrete built-in target.
///
/// The target's semantic identity is independent from its legacy AGTree
/// compatibility mask. `legacy_base` is the concrete old target whose
/// generated 18-bit row is used as the compatibility bridge.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PlatformDescriptor {
    platform: SpecificPlatform,
    name: &'static str,
    product: AdblockProduct,
    legacy_base: SpecificPlatform,
    legacy_mask: u32,
    availability: PlatformAvailability,
    accepted_syntaxes: &'static [AdblockSyntax],
    output_syntax: AdblockSyntax,
    supports_domain_regex: bool,
}

impl PlatformDescriptor {
    #[allow(clippy::too_many_arguments)]
    const fn new(
        platform: SpecificPlatform,
        name: &'static str,
        product: AdblockProduct,
        legacy_base: SpecificPlatform,
        legacy_mask: u32,
        availability: PlatformAvailability,
        accepted_syntaxes: &'static [AdblockSyntax],
        output_syntax: AdblockSyntax,
        supports_domain_regex: bool,
    ) -> Self {
        Self {
            platform,
            name,
            product,
            legacy_base,
            legacy_mask,
            availability,
            accepted_syntaxes,
            output_syntax,
            supports_domain_regex,
        }
    }

    /// Returns the public target identity described by this value.
    #[must_use]
    pub const fn platform(self) -> SpecificPlatform {
        self.platform
    }

    /// Returns the canonical target name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// Returns the target's product.
    #[must_use]
    pub const fn product(self) -> AdblockProduct {
        self.product
    }

    /// Returns the old concrete target used for generated-table lookups.
    #[must_use]
    pub const fn legacy_base(self) -> SpecificPlatform {
        self.legacy_base
    }

    /// Returns the target's one-bit legacy AGTree compatibility mask.
    #[must_use]
    pub const fn legacy_mask(self) -> PlatformMask {
        PlatformMask::from_bits_unchecked(self.legacy_mask)
    }

    /// Returns the target's available, unavailable, or reserved state.
    #[must_use]
    pub const fn availability(self) -> PlatformAvailability {
        self.availability
    }

    /// Returns the syntax families accepted natively by this target.
    ///
    /// Common syntax is included because it is accepted by every product.
    #[must_use]
    pub const fn accepted_syntaxes(self) -> &'static [AdblockSyntax] {
        self.accepted_syntaxes
    }

    /// Returns whether this target natively accepts `syntax`.
    #[must_use]
    pub fn accepts_syntax(self, syntax: AdblockSyntax) -> bool {
        self.accepted_syntaxes.contains(&syntax)
    }

    /// Returns the syntax used for generated output.
    #[must_use]
    pub const fn output_syntax(self) -> AdblockSyntax {
        self.output_syntax
    }

    /// Returns whether regex domain restrictions are supported by this exact
    /// target.
    #[must_use]
    pub const fn supports_domain_regex(self) -> bool {
        self.supports_domain_regex
    }
}

const ADGUARD_ACCEPTED_SYNTAXES: &[AdblockSyntax] =
    &[AdblockSyntax::Common, AdblockSyntax::AdGuard];
const UBLOCK_ACCEPTED_SYNTAXES: &[AdblockSyntax] =
    &[AdblockSyntax::Common, AdblockSyntax::UBlockOrigin];
const ABP_ACCEPTED_SYNTAXES: &[AdblockSyntax] =
    &[AdblockSyntax::Common, AdblockSyntax::AdblockPlus];
const WBLOCK_ACCEPTED_SYNTAXES: &[AdblockSyntax] = &[
    AdblockSyntax::Common,
    AdblockSyntax::AdGuard,
    AdblockSyntax::UBlockOrigin,
    AdblockSyntax::AdblockPlus,
];
const BRAVE_ACCEPTED_SYNTAXES: &[AdblockSyntax] = &[
    AdblockSyntax::Common,
    AdblockSyntax::UBlockOrigin,
    AdblockSyntax::AdblockPlus,
];

/// A single concrete adblock target.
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
    /// AdGuard Browser Extension for Chrome using Manifest V3.
    AdgExtChromeMv3 = 1 << 18,
    /// AdGuard Browser Extension for Opera using Manifest V3.
    AdgExtOperaMv3 = (1 << 18) + 1,
    /// AdGuard Browser Extension for Edge using Manifest V3.
    AdgExtEdgeMv3 = (1 << 18) + 2,
    /// Known AdGuard Browser Extension for Firefox using Manifest V3.
    AdgExtFirefoxMv3 = (1 << 18) + 3,
    /// uBlock Origin extension for Chrome using Manifest V3.
    UboExtChromeMv3 = (1 << 18) + 4,
    /// uBlock Origin extension for Opera using Manifest V3.
    UboExtOperaMv3 = (1 << 18) + 5,
    /// uBlock Origin extension for Edge using Manifest V3.
    UboExtEdgeMv3 = (1 << 18) + 6,
    /// uBlock Origin extension for Firefox using Manifest V3.
    UboExtFirefoxMv3 = (1 << 18) + 7,
    /// uBlock Origin extension for Safari using Manifest V3.
    UboExtSafariMv3 = (1 << 18) + 8,
    /// Adblock Plus extension for Chrome using Manifest V3.
    AbpExtChromeMv3 = (1 << 18) + 9,
    /// Adblock Plus extension for Opera using Manifest V3.
    AbpExtOperaMv3 = (1 << 18) + 10,
    /// Adblock Plus extension for Edge using Manifest V3.
    AbpExtEdgeMv3 = (1 << 18) + 11,
    /// Known Adblock Plus extension for Firefox using Manifest V3.
    AbpExtFirefoxMv3 = (1 << 18) + 12,
    /// wBlock Content Blocker for macOS.
    WblockCbMacos = (1 << 18) + 13,
    /// wBlock Content Blocker for iOS.
    WblockCbIos = (1 << 18) + 14,
    /// wBlock Content Blocker for iPadOS.
    WblockCbIpados = (1 << 18) + 15,
    /// wBlock Content Blocker for visionOS.
    WblockCbVisionos = (1 << 18) + 16,
    /// wBlock Safari extension for macOS.
    WblockExtSafariMacos = (1 << 18) + 17,
    /// wBlock Safari extension for iOS.
    WblockExtSafariIos = (1 << 18) + 18,
    /// wBlock Safari extension for iPadOS.
    WblockExtSafariIpados = (1 << 18) + 19,
    /// wBlock Safari extension for visionOS.
    WblockExtSafariVisionos = (1 << 18) + 20,
    /// Brave Browser for Linux.
    BraveOsLinux = (1 << 18) + 21,
    /// Brave Browser for Windows.
    BraveOsWindows = (1 << 18) + 22,
    /// Brave Browser for macOS.
    BraveOsMacos = (1 << 18) + 23,
    /// Brave Browser for Android.
    BraveOsAndroid = (1 << 18) + 24,
    /// Brave Browser for iOS.
    BraveOsIos = (1 << 18) + 25,
}

const SPECIFIC_PLATFORM_DESCRIPTORS: [PlatformDescriptor; 44] = [
    PlatformDescriptor::new(
        SpecificPlatform::AdgOsWindows,
        "adg_os_windows",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgOsWindows,
        1 << 0,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgOsMac,
        "adg_os_mac",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgOsMac,
        1 << 1,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgOsAndroid,
        "adg_os_android",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgOsAndroid,
        1 << 2,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgExtChrome,
        "adg_ext_chrome",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgExtChrome,
        1 << 3,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgExtOpera,
        "adg_ext_opera",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgExtOpera,
        1 << 4,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgExtEdge,
        "adg_ext_edge",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgExtEdge,
        1 << 5,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgExtFirefox,
        "adg_ext_firefox",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgExtFirefox,
        1 << 6,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgCbAndroid,
        "adg_cb_android",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgCbAndroid,
        1 << 7,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgCbIos,
        "adg_cb_ios",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgCbIos,
        1 << 8,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgCbSafari,
        "adg_cb_safari",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgCbSafari,
        1 << 9,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::UboExtChrome,
        "ubo_ext_chrome",
        AdblockProduct::UBlockOrigin,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        UBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::UboExtOpera,
        "ubo_ext_opera",
        AdblockProduct::UBlockOrigin,
        SpecificPlatform::UboExtOpera,
        1 << 11,
        PlatformAvailability::Available,
        UBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::UboExtEdge,
        "ubo_ext_edge",
        AdblockProduct::UBlockOrigin,
        SpecificPlatform::UboExtEdge,
        1 << 12,
        PlatformAvailability::Available,
        UBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::UboExtFirefox,
        "ubo_ext_firefox",
        AdblockProduct::UBlockOrigin,
        SpecificPlatform::UboExtFirefox,
        1 << 13,
        PlatformAvailability::Available,
        UBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AbpExtChrome,
        "abp_ext_chrome",
        AdblockProduct::AdblockPlus,
        SpecificPlatform::AbpExtChrome,
        1 << 14,
        PlatformAvailability::Available,
        ABP_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdblockPlus,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AbpExtOpera,
        "abp_ext_opera",
        AdblockProduct::AdblockPlus,
        SpecificPlatform::AbpExtOpera,
        1 << 15,
        PlatformAvailability::Available,
        ABP_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdblockPlus,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AbpExtEdge,
        "abp_ext_edge",
        AdblockProduct::AdblockPlus,
        SpecificPlatform::AbpExtEdge,
        1 << 16,
        PlatformAvailability::Available,
        ABP_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdblockPlus,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AbpExtFirefox,
        "abp_ext_firefox",
        AdblockProduct::AdblockPlus,
        SpecificPlatform::AbpExtFirefox,
        1 << 17,
        PlatformAvailability::Available,
        ABP_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdblockPlus,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgExtChromeMv3,
        "adg_ext_chrome_mv3",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgExtChrome,
        1 << 3,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgExtOperaMv3,
        "adg_ext_opera_mv3",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgExtOpera,
        1 << 4,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgExtEdgeMv3,
        "adg_ext_edge_mv3",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgExtEdge,
        1 << 5,
        PlatformAvailability::Available,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AdgExtFirefoxMv3,
        "adg_ext_firefox_mv3",
        AdblockProduct::AdGuard,
        SpecificPlatform::AdgExtFirefox,
        1 << 6,
        PlatformAvailability::Unavailable,
        ADGUARD_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdGuard,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::UboExtChromeMv3,
        "ubo_ext_chrome_mv3",
        AdblockProduct::UBlockOrigin,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        UBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::UboExtOperaMv3,
        "ubo_ext_opera_mv3",
        AdblockProduct::UBlockOrigin,
        SpecificPlatform::UboExtOpera,
        1 << 11,
        PlatformAvailability::Available,
        UBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::UboExtEdgeMv3,
        "ubo_ext_edge_mv3",
        AdblockProduct::UBlockOrigin,
        SpecificPlatform::UboExtEdge,
        1 << 12,
        PlatformAvailability::Available,
        UBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::UboExtFirefoxMv3,
        "ubo_ext_firefox_mv3",
        AdblockProduct::UBlockOrigin,
        SpecificPlatform::UboExtFirefox,
        1 << 13,
        PlatformAvailability::Available,
        UBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::UboExtSafariMv3,
        "ubo_ext_safari_mv3",
        AdblockProduct::UBlockOrigin,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        UBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AbpExtChromeMv3,
        "abp_ext_chrome_mv3",
        AdblockProduct::AdblockPlus,
        SpecificPlatform::AbpExtChrome,
        1 << 14,
        PlatformAvailability::Available,
        ABP_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdblockPlus,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AbpExtOperaMv3,
        "abp_ext_opera_mv3",
        AdblockProduct::AdblockPlus,
        SpecificPlatform::AbpExtOpera,
        1 << 15,
        PlatformAvailability::Available,
        ABP_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdblockPlus,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AbpExtEdgeMv3,
        "abp_ext_edge_mv3",
        AdblockProduct::AdblockPlus,
        SpecificPlatform::AbpExtEdge,
        1 << 16,
        PlatformAvailability::Available,
        ABP_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdblockPlus,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::AbpExtFirefoxMv3,
        "abp_ext_firefox_mv3",
        AdblockProduct::AdblockPlus,
        SpecificPlatform::AbpExtFirefox,
        1 << 17,
        PlatformAvailability::Unavailable,
        ABP_ACCEPTED_SYNTAXES,
        AdblockSyntax::AdblockPlus,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::WblockCbMacos,
        "wblock_cb_macos",
        AdblockProduct::WBlock,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        WBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::WblockCbIos,
        "wblock_cb_ios",
        AdblockProduct::WBlock,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        WBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::WblockCbIpados,
        "wblock_cb_ipados",
        AdblockProduct::WBlock,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        WBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::WblockCbVisionos,
        "wblock_cb_visionos",
        AdblockProduct::WBlock,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        WBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::WblockExtSafariMacos,
        "wblock_ext_safari_macos",
        AdblockProduct::WBlock,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        WBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::WblockExtSafariIos,
        "wblock_ext_safari_ios",
        AdblockProduct::WBlock,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        WBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::WblockExtSafariIpados,
        "wblock_ext_safari_ipados",
        AdblockProduct::WBlock,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        WBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::WblockExtSafariVisionos,
        "wblock_ext_safari_visionos",
        AdblockProduct::WBlock,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        WBLOCK_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        true,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::BraveOsLinux,
        "brave_os_linux",
        AdblockProduct::Brave,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        BRAVE_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::BraveOsWindows,
        "brave_os_windows",
        AdblockProduct::Brave,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        BRAVE_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::BraveOsMacos,
        "brave_os_macos",
        AdblockProduct::Brave,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        BRAVE_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::BraveOsAndroid,
        "brave_os_android",
        AdblockProduct::Brave,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        BRAVE_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
    PlatformDescriptor::new(
        SpecificPlatform::BraveOsIos,
        "brave_os_ios",
        AdblockProduct::Brave,
        SpecificPlatform::UboExtChrome,
        1 << 10,
        PlatformAvailability::Available,
        BRAVE_ACCEPTED_SYNTAXES,
        AdblockSyntax::UBlockOrigin,
        false,
    ),
];

const RESERVED_TARGET_NAMES: &[(&str, PlatformAvailability)] = &[];
pub(super) fn reserved_platform_availability(name: &str) -> Option<PlatformAvailability> {
    RESERVED_TARGET_NAMES
        .iter()
        .find(|(reserved, _)| *reserved == name)
        .map(|(_, availability)| *availability)
}

impl SpecificPlatform {
    /// The original 18 AGTree compatibility targets in deterministic bit order.
    pub const LEGACY_ALL: &'static [Self] = &[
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

    /// Every currently available specific target in deterministic catalog order.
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
        Self::AdgExtChromeMv3,
        Self::AdgExtOperaMv3,
        Self::AdgExtEdgeMv3,
        Self::UboExtChromeMv3,
        Self::UboExtOperaMv3,
        Self::UboExtEdgeMv3,
        Self::UboExtFirefoxMv3,
        Self::UboExtSafariMv3,
        Self::AbpExtChromeMv3,
        Self::AbpExtOperaMv3,
        Self::AbpExtEdgeMv3,
        Self::WblockCbMacos,
        Self::WblockCbIos,
        Self::WblockCbIpados,
        Self::WblockCbVisionos,
        Self::WblockExtSafariMacos,
        Self::WblockExtSafariIos,
        Self::WblockExtSafariIpados,
        Self::WblockExtSafariVisionos,
        Self::BraveOsLinux,
        Self::BraveOsWindows,
        Self::BraveOsMacos,
        Self::BraveOsAndroid,
        Self::BraveOsIos,
    ];

    /// Every known target, including unavailable concrete identities.
    pub const KNOWN_ALL: &'static [Self] = &[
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
        Self::AdgExtChromeMv3,
        Self::AdgExtOperaMv3,
        Self::AdgExtEdgeMv3,
        Self::AdgExtFirefoxMv3,
        Self::UboExtChromeMv3,
        Self::UboExtOperaMv3,
        Self::UboExtEdgeMv3,
        Self::UboExtFirefoxMv3,
        Self::UboExtSafariMv3,
        Self::AbpExtChromeMv3,
        Self::AbpExtOperaMv3,
        Self::AbpExtEdgeMv3,
        Self::AbpExtFirefoxMv3,
        Self::WblockCbMacos,
        Self::WblockCbIos,
        Self::WblockCbIpados,
        Self::WblockCbVisionos,
        Self::WblockExtSafariMacos,
        Self::WblockExtSafariIos,
        Self::WblockExtSafariIpados,
        Self::WblockExtSafariVisionos,
        Self::BraveOsLinux,
        Self::BraveOsWindows,
        Self::BraveOsMacos,
        Self::BraveOsAndroid,
        Self::BraveOsIos,
    ];

    const fn descriptor_index(self) -> usize {
        match self {
            Self::AdgOsWindows => 0,
            Self::AdgOsMac => 1,
            Self::AdgOsAndroid => 2,
            Self::AdgExtChrome => 3,
            Self::AdgExtOpera => 4,
            Self::AdgExtEdge => 5,
            Self::AdgExtFirefox => 6,
            Self::AdgCbAndroid => 7,
            Self::AdgCbIos => 8,
            Self::AdgCbSafari => 9,
            Self::UboExtChrome => 10,
            Self::UboExtOpera => 11,
            Self::UboExtEdge => 12,
            Self::UboExtFirefox => 13,
            Self::AbpExtChrome => 14,
            Self::AbpExtOpera => 15,
            Self::AbpExtEdge => 16,
            Self::AbpExtFirefox => 17,
            Self::AdgExtChromeMv3 => 18,
            Self::AdgExtOperaMv3 => 19,
            Self::AdgExtEdgeMv3 => 20,
            Self::AdgExtFirefoxMv3 => 21,
            Self::UboExtChromeMv3 => 22,
            Self::UboExtOperaMv3 => 23,
            Self::UboExtEdgeMv3 => 24,
            Self::UboExtFirefoxMv3 => 25,
            Self::UboExtSafariMv3 => 26,
            Self::AbpExtChromeMv3 => 27,
            Self::AbpExtOperaMv3 => 28,
            Self::AbpExtEdgeMv3 => 29,
            Self::AbpExtFirefoxMv3 => 30,
            Self::WblockCbMacos => 31,
            Self::WblockCbIos => 32,
            Self::WblockCbIpados => 33,
            Self::WblockCbVisionos => 34,
            Self::WblockExtSafariMacos => 35,
            Self::WblockExtSafariIos => 36,
            Self::WblockExtSafariIpados => 37,
            Self::WblockExtSafariVisionos => 38,
            Self::BraveOsLinux => 39,
            Self::BraveOsWindows => 40,
            Self::BraveOsMacos => 41,
            Self::BraveOsAndroid => 42,
            Self::BraveOsIos => 43,
        }
    }

    /// Returns the target identity, syntax, availability, and legacy bridge
    /// metadata for this platform.
    #[must_use]
    pub const fn descriptor(self) -> PlatformDescriptor {
        SPECIFIC_PLATFORM_DESCRIPTORS[self.descriptor_index()]
    }

    /// Returns the canonical AGTree platform spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.descriptor().name()
    }

    /// Parses a canonical or case-variant specific platform name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::KNOWN_ALL
            .iter()
            .copied()
            .find(|platform| platform.as_str().eq_ignore_ascii_case(name.trim()))
    }

    /// Converts this target to its legacy generated-table mask.
    #[must_use]
    pub const fn mask(self) -> PlatformMask {
        self.descriptor().legacy_mask()
    }

    /// Returns the original concrete target used by generated compatibility
    /// rows.
    #[must_use]
    pub const fn legacy_base(self) -> Self {
        self.descriptor().legacy_base()
    }

    /// Returns the product that owns this concrete platform.
    #[must_use]
    pub const fn product(self) -> AdblockProduct {
        self.descriptor().product()
    }

    /// Returns whether this target is available or only name-reserved.
    #[must_use]
    pub const fn availability(self) -> PlatformAvailability {
        self.descriptor().availability()
    }

    /// Returns the syntax families accepted natively by this target.
    #[must_use]
    pub const fn accepted_syntaxes(self) -> &'static [AdblockSyntax] {
        self.descriptor().accepted_syntaxes()
    }

    /// Returns whether this target natively accepts `syntax`.
    #[must_use]
    pub fn accepts_syntax(self, syntax: AdblockSyntax) -> bool {
        self.descriptor().accepts_syntax(syntax)
    }

    /// Returns the syntax emitted when this target is selected for output.
    #[must_use]
    pub const fn output_syntax(self) -> AdblockSyntax {
        self.descriptor().output_syntax()
    }
}

use std::fmt;
use std::ops::BitOr;

use crate::nodes::AdblockProduct;

use super::SpecificPlatform;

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
            G::AdgOsAny => {
                S::AdgOsWindows.mask().bits()
                    | S::AdgOsMac.mask().bits()
                    | S::AdgOsAndroid.mask().bits()
            }
            G::AdgSafariAny => S::AdgCbIos.mask().bits() | S::AdgCbSafari.mask().bits(),
            G::AdgExtChromium => {
                S::AdgExtChrome.mask().bits()
                    | S::AdgExtOpera.mask().bits()
                    | S::AdgExtEdge.mask().bits()
            }
            G::AdgExtAny => {
                S::AdgExtChrome.mask().bits()
                    | S::AdgExtOpera.mask().bits()
                    | S::AdgExtEdge.mask().bits()
                    | S::AdgExtFirefox.mask().bits()
            }
            G::AdgAny => {
                S::AdgOsWindows.mask().bits()
                    | S::AdgOsMac.mask().bits()
                    | S::AdgOsAndroid.mask().bits()
                    | S::AdgExtChrome.mask().bits()
                    | S::AdgExtOpera.mask().bits()
                    | S::AdgExtEdge.mask().bits()
                    | S::AdgExtFirefox.mask().bits()
                    | S::AdgCbAndroid.mask().bits()
                    | S::AdgCbIos.mask().bits()
                    | S::AdgCbSafari.mask().bits()
            }
            G::UboExtChromium => {
                S::UboExtChrome.mask().bits()
                    | S::UboExtOpera.mask().bits()
                    | S::UboExtEdge.mask().bits()
            }
            G::UboExtAny => {
                S::UboExtChrome.mask().bits()
                    | S::UboExtOpera.mask().bits()
                    | S::UboExtEdge.mask().bits()
                    | S::UboExtFirefox.mask().bits()
            }
            G::UboAny => {
                S::UboExtChrome.mask().bits()
                    | S::UboExtOpera.mask().bits()
                    | S::UboExtEdge.mask().bits()
                    | S::UboExtFirefox.mask().bits()
            }
            G::AbpExtChromium => {
                S::AbpExtChrome.mask().bits()
                    | S::AbpExtOpera.mask().bits()
                    | S::AbpExtEdge.mask().bits()
            }
            G::AbpExtAny => {
                S::AbpExtChrome.mask().bits()
                    | S::AbpExtOpera.mask().bits()
                    | S::AbpExtEdge.mask().bits()
                    | S::AbpExtFirefox.mask().bits()
            }
            G::AbpAny => {
                S::AbpExtChrome.mask().bits()
                    | S::AbpExtOpera.mask().bits()
                    | S::AbpExtEdge.mask().bits()
                    | S::AbpExtFirefox.mask().bits()
            }
            G::Any => PlatformMask::ALL_BITS,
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

    pub(super) const fn from_bits_unchecked(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the specific platforms in deterministic bit order.
    pub fn specific_platforms(self) -> impl Iterator<Item = SpecificPlatform> {
        SpecificPlatform::LEGACY_ALL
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
        PlatformMask::from_bits_unchecked(self.mask().bits() | rhs.mask().bits())
    }
}

impl BitOr<SpecificPlatform> for GenericPlatform {
    type Output = PlatformMask;

    fn bitor(self, rhs: SpecificPlatform) -> Self::Output {
        PlatformMask::from_bits_unchecked(self.mask().bits() | rhs.mask().bits())
    }
}

impl BitOr<GenericPlatform> for SpecificPlatform {
    type Output = PlatformMask;

    fn bitor(self, rhs: GenericPlatform) -> Self::Output {
        PlatformMask::from_bits_unchecked(self.mask().bits() | rhs.mask().bits())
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
        Self::from_bits_unchecked(self.bits() | rhs.mask().bits())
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

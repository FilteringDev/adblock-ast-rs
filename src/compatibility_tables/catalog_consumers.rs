use crate::nodes::{AdblockProduct, AdblockSyntax};

use super::catalog::{PlatformAvailability, PlatformDescriptor, SpecificPlatform};

const BRAVE_SYNTAXES: &[AdblockSyntax] = &[
    AdblockSyntax::Common,
    AdblockSyntax::UBlockOrigin,
    AdblockSyntax::AdblockPlus,
];
const FIREFOX_SYNTAXES: &[AdblockSyntax] = BRAVE_SYNTAXES;

pub(crate) fn host_rule_max_hostnames(platform: SpecificPlatform) -> Option<usize> {
    matches!(
        platform.product(),
        AdblockProduct::Brave | AdblockProduct::WBlock
    )
    .then_some(1)
}

pub(super) const fn descriptor(platform: SpecificPlatform) -> Option<PlatformDescriptor> {
    let values = match platform {
        SpecificPlatform::BraveOsLinux => {
            Some(("brave_os_linux", AdblockProduct::Brave, BRAVE_SYNTAXES))
        }
        SpecificPlatform::BraveOsWindows => {
            Some(("brave_os_windows", AdblockProduct::Brave, BRAVE_SYNTAXES))
        }
        SpecificPlatform::BraveOsMacos => {
            Some(("brave_os_macos", AdblockProduct::Brave, BRAVE_SYNTAXES))
        }
        SpecificPlatform::BraveOsAndroid => {
            Some(("brave_os_android", AdblockProduct::Brave, BRAVE_SYNTAXES))
        }
        SpecificPlatform::BraveOsIos => {
            Some(("brave_os_ios", AdblockProduct::Brave, BRAVE_SYNTAXES))
        }
        SpecificPlatform::FirefoxOsLinux => Some((
            "firefox_os_linux",
            AdblockProduct::Firefox,
            FIREFOX_SYNTAXES,
        )),
        SpecificPlatform::FirefoxOsWindows => Some((
            "firefox_os_windows",
            AdblockProduct::Firefox,
            FIREFOX_SYNTAXES,
        )),
        SpecificPlatform::FirefoxOsMacos => Some((
            "firefox_os_macos",
            AdblockProduct::Firefox,
            FIREFOX_SYNTAXES,
        )),
        SpecificPlatform::FirefoxOsAndroid => Some((
            "firefox_os_android",
            AdblockProduct::Firefox,
            FIREFOX_SYNTAXES,
        )),
        _ => None,
    };
    match values {
        Some((name, product, syntaxes)) => Some(PlatformDescriptor::new(
            platform,
            name,
            product,
            SpecificPlatform::UboExtChrome,
            1 << 10,
            PlatformAvailability::Available,
            syntaxes,
            AdblockSyntax::UBlockOrigin,
            false,
        )),
        None => None,
    }
}

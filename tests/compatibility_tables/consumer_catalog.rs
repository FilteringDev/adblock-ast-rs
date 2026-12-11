use super::*;

#[test]
fn consumer_platforms_preserve_product_and_descriptor_identity() {
    use SpecificPlatform as S;

    let expected = [
        (S::BraveOsLinux, "brave_os_linux", AdblockProduct::Brave),
        (S::BraveOsWindows, "brave_os_windows", AdblockProduct::Brave),
        (S::BraveOsMacos, "brave_os_macos", AdblockProduct::Brave),
        (S::BraveOsAndroid, "brave_os_android", AdblockProduct::Brave),
        (S::BraveOsIos, "brave_os_ios", AdblockProduct::Brave),
        (
            S::FirefoxOsLinux,
            "firefox_os_linux",
            AdblockProduct::Firefox,
        ),
        (
            S::FirefoxOsWindows,
            "firefox_os_windows",
            AdblockProduct::Firefox,
        ),
        (
            S::FirefoxOsMacos,
            "firefox_os_macos",
            AdblockProduct::Firefox,
        ),
        (
            S::FirefoxOsAndroid,
            "firefox_os_android",
            AdblockProduct::Firefox,
        ),
    ];

    for (platform, name, product) in expected {
        let descriptor = platform.descriptor();
        assert_eq!(platform.as_str(), name);
        assert_eq!(S::from_name(name), Some(platform));
        assert_eq!(Platform::from_name(name), Some(Platform::from(platform)));
        assert_eq!(descriptor.platform(), platform);
        assert_eq!(descriptor.product(), product);
        assert_eq!(platform.product(), product);
        assert_eq!(platform.legacy_base(), S::UboExtChrome);
        assert_eq!(platform.output_syntax(), AdblockSyntax::UBlockOrigin);
        assert_eq!(platform.availability(), PlatformAvailability::Available);
        assert!(!descriptor.supports_domain_regex());
        assert!(descriptor.accepts_syntax(AdblockSyntax::Common));
        assert!(descriptor.accepts_syntax(AdblockSyntax::UBlockOrigin));
        assert!(descriptor.accepts_syntax(AdblockSyntax::AdblockPlus));
        assert!(!descriptor.accepts_syntax(AdblockSyntax::AdGuard));
    }
}

#[test]
fn consumer_groups_have_exact_expansions() {
    use PlatformGroup as G;
    use SpecificPlatform as S;

    let expected = [
        (
            G::BraveDesktopAny,
            "brave_desktop_any",
            vec![S::BraveOsLinux, S::BraveOsWindows, S::BraveOsMacos],
            AdblockProduct::Brave,
        ),
        (
            G::BraveMobileAny,
            "brave_mobile_any",
            vec![S::BraveOsAndroid, S::BraveOsIos],
            AdblockProduct::Brave,
        ),
        (
            G::BraveAny,
            "brave_any",
            vec![
                S::BraveOsLinux,
                S::BraveOsWindows,
                S::BraveOsMacos,
                S::BraveOsAndroid,
                S::BraveOsIos,
            ],
            AdblockProduct::Brave,
        ),
        (
            G::FirefoxDesktopAny,
            "firefox_desktop_any",
            vec![S::FirefoxOsLinux, S::FirefoxOsWindows, S::FirefoxOsMacos],
            AdblockProduct::Firefox,
        ),
        (
            G::FirefoxAny,
            "firefox_any",
            vec![
                S::FirefoxOsLinux,
                S::FirefoxOsWindows,
                S::FirefoxOsMacos,
                S::FirefoxOsAndroid,
            ],
            AdblockProduct::Firefox,
        ),
    ];

    for (group, name, members, product) in expected {
        assert_eq!(group.as_str(), name);
        assert_eq!(group.product(), Some(product));
        assert_eq!(group.specific_platforms(), Some(members));
    }
}

use adblock_ast::compatibility_tables::{
    FeatureSupport, PlatformQueryError, PlatformRegistry, RuleFamily, SpecificPlatform,
    SyntaxFeature, TrustGatedSyntax, redirects, scriptlets,
};

#[test]
fn brave_compatibility_uses_the_paired_60_name_catalog_only() {
    use SpecificPlatform as S;

    let registry = PlatformRegistry::builtins();
    for platform in [
        S::BraveOsLinux,
        S::BraveOsWindows,
        S::BraveOsMacos,
        S::BraveOsAndroid,
        S::BraveOsIos,
    ] {
        assert_eq!(redirects().all_for_platform(platform).len(), 60);
        assert_eq!(scriptlets().all_for_platform(platform).len(), 60);
        assert_eq!(
            registry
                .concrete_support(
                    platform,
                    SyntaxFeature::rule_family(RuleFamily::HtmlFiltering),
                )
                .expect("explicit Brave HTML filtering boundary"),
            FeatureSupport::Unsupported
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::scriptlet_injection("brave-fix"))
                .expect("Brave scriptlet runtime completes .js"),
            FeatureSupport::Supported
        );
        assert_eq!(
            registry
                .concrete_support(
                    platform,
                    SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::scriptlet("brave-fix.js",)),
                )
                .expect("pinned Brave resource has default permissions"),
            FeatureSupport::Unsupported
        );
        for newer_cache_name in [
            "opencmp-reject.js",
            "rcs-reject.js",
            "usercentrics-reject-unblock.js",
        ] {
            for feature in [
                SyntaxFeature::redirect(newer_cache_name),
                SyntaxFeature::scriptlet_injection(newer_cache_name),
            ] {
                assert!(
                    matches!(
                        registry.concrete_support(platform, feature),
                        Err(PlatformQueryError::UndefinedSupport { .. })
                    ),
                    "{newer_cache_name} must remain outside the pinned 60-name catalog"
                );
            }
        }
    }
}

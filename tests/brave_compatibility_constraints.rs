use adblock_ast::compatibility_tables::{
    FeatureSupport, PlatformQueryError, PlatformRegistry, RuleFamily, SpecificPlatform,
    SyntaxFeature, TrustGatedSyntax, redirects, scriptlets,
};

#[test]
fn brave_compatibility_uses_the_paired_68_name_catalog_only() {
    use SpecificPlatform as S;

    let registry = PlatformRegistry::builtins();
    for platform in [
        S::BraveOsLinux,
        S::BraveOsWindows,
        S::BraveOsMacos,
        S::BraveOsAndroid,
        S::BraveOsIos,
    ] {
        assert_eq!(redirects().all_for_platform(platform).len(), 68);
        assert_eq!(scriptlets().all_for_platform(platform).len(), 68);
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
        for added_name in [
            "complianz-reject-unblock.js",
            "cookiebot-reject-unblock.js",
            "sirdata-reject-unblock.js",
            "sirdata-reject.js",
            "trustcommander-reject.js",
        ] {
            for feature in [
                SyntaxFeature::redirect(added_name),
                SyntaxFeature::scriptlet_injection(added_name),
            ] {
                assert_eq!(
                    registry
                        .concrete_support(platform, feature)
                        .expect("paired Brave resource"),
                    FeatureSupport::Supported,
                    "{added_name} must be in the paired 68-name catalog"
                );
            }
        }
        for feature in [
            SyntaxFeature::redirect("not-a-brave-resource.js"),
            SyntaxFeature::scriptlet_injection("not-a-brave-resource.js"),
        ] {
            assert!(matches!(
                registry.concrete_support(platform, feature),
                Err(PlatformQueryError::UndefinedSupport { .. })
            ));
        }
    }
}

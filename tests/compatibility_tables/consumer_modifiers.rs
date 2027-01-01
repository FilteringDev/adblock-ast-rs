use super::*;

#[test]
fn exact_consumer_modifier_rows_replace_product_unions() {
    use SpecificPlatform as S;

    let registry = PlatformRegistry::builtins();
    for platform in [
        S::BraveOsLinux,
        S::BraveOsWindows,
        S::BraveOsMacos,
        S::BraveOsAndroid,
        S::BraveOsIos,
    ] {
        for name in ["redirect-rule", "method", "to", "popup", "rewrite"] {
            assert_eq!(
                registry
                    .concrete_support(platform, SyntaxFeature::network_modifier(name),)
                    .expect("exact Brave modifier"),
                FeatureSupport::Supported,
                "{name} on {platform:?}"
            );
        }
        for name in [
            "denyallow",
            "hls",
            "header",
            "requestheader",
            "tag",
            "urlskip",
        ] {
            assert_eq!(
                registry
                    .concrete_support(platform, SyntaxFeature::network_modifier(name),)
                    .expect("known exact Brave exclusion"),
                FeatureSupport::Unsupported,
                "{name} on {platform:?}"
            );
        }
        assert!(
            modifiers()
                .single("popup", platform)
                .expect("Brave popup shape")
                .negatable
        );
    }

    for platform in [
        S::FirefoxOsLinux,
        S::FirefoxOsWindows,
        S::FirefoxOsMacos,
        S::FirefoxOsAndroid,
    ] {
        for name in ["redirect-rule", "removeparam", "tag"] {
            assert_eq!(
                registry
                    .concrete_support(platform, SyntaxFeature::network_modifier(name),)
                    .expect("exact Firefox modifier"),
                FeatureSupport::Supported
            );
        }
        for name in ["to", "method", "rewrite", "denyallow", "header"] {
            assert_eq!(
                registry
                    .concrete_support(platform, SyntaxFeature::network_modifier(name),)
                    .expect("known Firefox exclusion"),
                FeatureSupport::Unsupported,
                "{name} on {platform:?}"
            );
        }
    }
}

#[test]
fn ubo_consumer_spelling_and_stage_queries_do_not_inherit_dnr_drops() {
    use ModifierStage as Stage;
    use SpecificPlatform as S;

    let registry = PlatformRegistry::builtins();
    for name in [
        "requestheader",
        "responseheader",
        "top",
        "urlskip",
        "uritransform",
    ] {
        assert_eq!(
            registry
                .concrete_support(S::UboExtChrome, SyntaxFeature::network_modifier(name))
                .expect("current uBO MV2 spelling"),
            FeatureSupport::Supported,
            "{name}"
        );
    }
    for name in ["redirect-rule", "requestheader", "urlskip", "replace"] {
        let result = registry
            .modifier_support(S::UboExtChromeMv3, name)
            .expect("exact uBOL DNR result");
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].modifier(), name);
        assert_eq!(result[0].support(), FeatureSupport::Unsupported, "{name}");
        assert_eq!(
            result[0]
                .stages()
                .iter()
                .map(|stage| stage.stage())
                .collect::<Vec<_>>(),
            [Stage::Source, Stage::Dnr],
            "{name}"
        );
        assert!(!result[0].stages()[1].is_supported(), "{name}");
    }
    for name in ["responseheader", "top", "uritransform"] {
        assert_eq!(
            registry
                .concrete_support(S::UboExtChromeMv3, SyntaxFeature::network_modifier(name),)
                .expect("current uBOL DNR spelling"),
            FeatureSupport::Supported,
            "{name}"
        );
    }
    assert_eq!(
        registry
            .concrete_support(
                S::UboExtChromeMv3,
                SyntaxFeature::network_modifier("urltransform"),
            )
            .expect("known AGTree spelling excluded at exact source stage"),
        FeatureSupport::Unsupported
    );
}

#[test]
fn wblock_lanes_keep_native_webkit_and_safari_dnr_actions_distinct() {
    use SpecificPlatform as S;

    let registry = PlatformRegistry::builtins();
    for platform in [
        S::WblockCbMacos,
        S::WblockCbIos,
        S::WblockCbIpados,
        S::WblockCbVisionos,
    ] {
        for name in ["domain", "to", "top"] {
            assert_eq!(
                registry
                    .concrete_support(platform, SyntaxFeature::network_modifier(name))
                    .expect("wBlock DNR modifier"),
                FeatureSupport::Supported,
                "{name} on {platform:?}"
            );
        }

        for name in [
            "redirect",
            "redirect-rule",
            "requestheader",
            "responseheader",
            "removeparam",
            "csp",
            "replace",
            "urlskip",
            "uritransform",
        ] {
            assert_eq!(
                registry
                    .concrete_support(platform, SyntaxFeature::network_modifier(name))
                    .expect("known exact wBlock DNR drop"),
                FeatureSupport::Unsupported,
                "{name} on {platform:?}"
            );
        }
    }

    for platform in [
        S::WblockExtSafariMacos,
        S::WblockExtSafariIos,
        S::WblockExtSafariIpados,
        S::WblockExtSafariVisionos,
    ] {
        for name in [
            "domain",
            "redirect",
            "removeparam",
            "to",
            "top",
            "uritransform",
        ] {
            assert_eq!(
                registry
                    .concrete_support(platform, SyntaxFeature::network_modifier(name))
                    .expect("wBlock extension lane modifier"),
                FeatureSupport::Supported,
                "{name} on {platform:?}"
            );
        }
        for name in [
            "requestheader",
            "responseheader",
            "redirect-rule",
            "csp",
            "replace",
            "urlskip",
        ] {
            assert_eq!(
                registry
                    .concrete_support(platform, SyntaxFeature::network_modifier(name))
                    .expect("known exact wBlock lane drop"),
                FeatureSupport::Unsupported,
                "{name} on {platform:?}"
            );
        }
    }

    let redirect = registry
        .modifier_support(S::WblockExtSafariMacos, "redirect")
        .expect("Safari DNR redirect");
    assert_eq!(
        redirect[0]
            .stages()
            .iter()
            .map(|stage| stage.stage())
            .collect::<Vec<_>>(),
        [ModifierStage::Source, ModifierStage::SafariDnr]
    );
    let native = registry
        .modifier_support(S::WblockCbMacos, "redirect")
        .expect("native redirect diagnostic");
    assert!(!native[0].is_supported());
    assert_eq!(native[0].stages()[1].stage(), ModifierStage::WebKit);
}

#[test]
fn exact_modifier_platform_enumeration_matches_stage_admission() {
    let ubo_mv2: Vec<_> = modifiers()
        .all_for_platform(SpecificPlatform::UboExtChrome)
        .iter()
        .map(|data| data.metadata.name)
        .collect();
    let ubol: Vec<_> = modifiers()
        .all_for_platform(SpecificPlatform::UboExtChromeMv3)
        .iter()
        .map(|data| data.metadata.name)
        .collect();

    for name in [
        "requestheader",
        "responseheader",
        "redirect-rule",
        "urlskip",
        "uritransform",
    ] {
        assert!(ubo_mv2.contains(&name), "{name}");
    }
    assert!(ubol.contains(&"responseheader"));
    assert!(ubol.contains(&"uritransform"));
    assert!(!ubol.contains(&"requestheader"));
    assert!(!ubol.contains(&"redirect-rule"));
    assert!(!ubol.contains(&"urlskip"));
}

#[test]
fn modifier_query_diagnostics_keep_exact_stage_and_ambiguity_context() {
    let registry = PlatformRegistry::builtins();
    let error = registry
        .modifier_support(
            SpecificPlatform::UboExtChromeMv3,
            "not-a-current-consumer-modifier",
        )
        .unwrap_err();
    assert!(matches!(error, PlatformQueryError::UndefinedSupport { .. }));

    let ambiguous = PlatformQueryError::AmbiguousModifier {
        platform: Platform::UboExtChromeMv3,
        modifier: "header".into(),
        stage: ModifierStage::Dnr,
        matches: 2,
    };
    let message = ambiguous.to_string();
    assert!(message.contains("header"));
    assert!(message.contains("DNR"));
    assert!(message.contains("2"));

    let ubol_dnr = SOURCE_ROW_MANIFEST
        .iter()
        .find(|source| source.identity == "consumer-modifiers/ubol/dnr")
        .expect("exact uBOL DNR modifier stage");
    assert_eq!(ubol_dnr.entry_count, 41);
    assert_eq!(ubol_dnr.provenance.path, "chromium/js/ubo-parser.js");
    assert_eq!(
        ubol_dnr.provenance.kind,
        ProvenanceKind::IndependentlyAuthoredFactualMetadata
    );
}

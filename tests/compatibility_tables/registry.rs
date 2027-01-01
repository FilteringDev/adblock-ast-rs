use super::*;

#[test]
fn custom_and_group_regex_overrides_preserve_precedence_and_availability() {
    let runtime = RegexContextBehavior::pipeline([RegexStageProfile::new(
        RegexStage::RuntimeJavaScript,
        RegexEngine::JavaScript,
        RegexProfile::ecmascript_unicode(),
    )]);
    let mut platform = PlatformDefinition::new("managed_network", SpecificPlatform::UboExtChrome)
        .with_regex_override(
            RegexContext::NetworkPattern,
            RegexContextBehavior::Unsupported,
        );
    platform.add_regex_override(RegexContext::DomainItem, runtime.clone());
    assert_eq!(platform.regex_overrides().len(), 2);
    assert_eq!(
        platform.get_regex_override(RegexContext::DomainItem),
        Some(&runtime)
    );
    let mut group =
        PlatformGroupDefinition::new("managed_group", [Platform::custom("managed_network")]);
    group.add_regex_override(RegexContext::NetworkPattern, runtime.clone());
    assert_eq!(
        group.get_regex_override(RegexContext::NetworkPattern),
        Some(&runtime)
    );
    assert_eq!(group.regex_overrides().len(), 1);
    let registry = PlatformRegistry::builder()
        .platform(platform)
        .group(group)
        .build()
        .unwrap();

    assert_eq!(
        registry
            .concrete_regex_behavior(
                Platform::custom("managed_network"),
                RegexContext::NetworkPattern,
            )
            .unwrap()
            .behavior(),
        &RegexContextBehavior::Unsupported
    );
    let grouped = registry
        .query_regex_behavior(
            PlatformGroup::custom("managed_group"),
            RegexContext::NetworkPattern,
        )
        .unwrap();
    assert_eq!(grouped.len(), 1);
    assert_eq!(grouped[0].platform(), &Platform::custom("managed_network"));
    assert_eq!(grouped[0].behavior(), &runtime);
    assert_eq!(
        registry
            .regex_behavior(
                PlatformGroup::custom("managed_group"),
                RegexContext::NetworkPattern,
            )
            .unwrap(),
        grouped
    );
    assert_eq!(
        registry
            .concrete_regex_behavior(
                Platform::custom("managed_network"),
                RegexContext::DomainItem,
            )
            .unwrap()
            .behavior(),
        &runtime
    );

    let unavailable = PlatformRegistry::builder()
        .platform(
            PlatformDefinition::new(
                "managed_unavailable_regex",
                SpecificPlatform::AdgExtFirefoxMv3,
            )
            .with_regex_override(RegexContext::NetworkPattern, runtime),
        )
        .build()
        .unwrap();
    assert_eq!(
        unavailable
            .concrete_regex_behavior(
                Platform::custom("managed_unavailable_regex"),
                RegexContext::NetworkPattern,
            )
            .unwrap()
            .behavior(),
        &RegexContextBehavior::Unsupported
    );

    let manual = PlatformRegexBehavior::new(
        SpecificPlatform::AdgExtChrome,
        RegexContext::NetworkPattern,
        RegexContextBehavior::unsupported(),
    );
    assert_eq!(manual.platform(), &Platform::AdgExtChrome);
    assert_eq!(
        manual.specific_platform(),
        Some(SpecificPlatform::AdgExtChrome)
    );
    assert_eq!(manual.context(), RegexContext::NetworkPattern);
    assert!(!manual.behavior().is_supported());
    assert_eq!(manual.behavior().stages(), None);
}

#[test]
fn registry_rejects_conflicting_regex_overrides() {
    let error = PlatformRegistry::builder()
        .platform(
            PlatformDefinition::new("conflicting_regex", SpecificPlatform::AdgExtChrome)
                .with_regex_override(
                    RegexContext::NetworkPattern,
                    RegexContextBehavior::Unsupported,
                )
                .with_regex_override(
                    RegexContext::NetworkPattern,
                    RegexContextBehavior::pipeline([RegexStageProfile::new(
                        RegexStage::RuntimeJavaScript,
                        RegexEngine::JavaScript,
                        RegexProfile::ecmascript_legacy(),
                    )]),
                ),
        )
        .build()
        .unwrap_err();
    assert!(matches!(
        error,
        PlatformDefinitionError::ConflictingRegexOverride {
            context: RegexContext::NetworkPattern,
            ..
        }
    ));
}

#[test]
fn compatibility_models_are_directly_constructible_and_thread_safe() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<RedirectData>();
    assert_send_sync::<ScriptletData>();
    assert_send_sync::<PlatformDescriptor>();
    assert_send_sync::<PlatformAvailability>();
    assert_send_sync::<PlatformMask>();

    let redirect = RedirectData {
        metadata: CompatibilityMetadata {
            name: "example",
            aliases: &["alias"],
            description: None,
            docs: None,
            version_added: None,
            version_removed: None,
            deprecated: false,
            deprecation_message: None,
            removed: false,
            removal_message: None,
        },
        is_blocking: false,
        resource_types: &[ResourceType::Script],
        requires_trust: false,
        trust_provenance: ProvenanceKind::IndependentlyAuthoredFactualMetadata,
    };
    assert_eq!(redirect.metadata.name, "example");
}

#[test]
fn built_in_registry_maps_platforms_products_and_generated_support() {
    let registry = PlatformRegistry::builtins();

    assert_eq!(
        registry
            .specific_platform(SpecificPlatform::AdgExtChrome)
            .expect("built-in platform"),
        SpecificPlatform::AdgExtChrome
    );
    assert_eq!(
        registry
            .product(SpecificPlatform::UboExtFirefox)
            .expect("built-in product"),
        AdblockProduct::UBlockOrigin
    );
    assert_eq!(
        registry
            .concrete_support(
                SpecificPlatform::AdgOsWindows,
                SyntaxFeature::network_modifier("empty"),
            )
            .expect("deprecated generated entry"),
        FeatureSupport::Deprecated
    );
    assert_eq!(
        registry
            .concrete_support(
                SpecificPlatform::AdgOsWindows,
                SyntaxFeature::network_modifier("webrtc"),
            )
            .expect("removed generated entry"),
        FeatureSupport::Removed
    );
    assert_eq!(
        registry
            .concrete_support(
                SpecificPlatform::AbpExtChrome,
                SyntaxFeature::network_modifier("from"),
            )
            .expect("known alias is unsupported on ABP"),
        FeatureSupport::Unsupported
    );

    let error = registry
        .concrete_support(
            SpecificPlatform::AdgOsWindows,
            SyntaxFeature::network_modifier("not_a_real_modifier"),
        )
        .expect_err("unknown generated entry must fail closed");
    assert!(matches!(error, PlatformQueryError::UndefinedSupport { .. }));
}

#[test]
fn unavailable_targets_remain_registered_but_cannot_gain_feature_support() {
    use SpecificPlatform as S;

    let registry = PlatformRegistry::builtins();
    for platform in [
        SpecificPlatform::AdgExtFirefoxMv3,
        SpecificPlatform::AbpExtFirefoxMv3,
    ] {
        assert_eq!(
            registry.availability(platform).expect("known unavailable"),
            PlatformAvailability::Unavailable
        );
        assert!(
            !registry
                .is_available(platform)
                .expect("known unavailable availability")
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::rule_family(RuleFamily::Network),)
                .expect("known unavailable support"),
            FeatureSupport::Unsupported
        );
        assert!(
            registry
                .concrete_support(
                    platform,
                    SyntaxFeature::network_modifier("not_a_real_modifier"),
                )
                .is_ok_and(|support| support == FeatureSupport::Unsupported)
        );
        assert_eq!(
            modifiers().single("domain", platform),
            modifiers().single("domain", platform.legacy_base()),
            "legacy generated-table bridge remains exact"
        );
    }

    let registry = PlatformRegistry::builder()
        .with_platform(
            PlatformDefinition::new(
                "unavailable_but_overridden",
                SpecificPlatform::AdgExtFirefoxMv3,
            )
            .with_override(
                SyntaxFeature::rule_family(RuleFamily::Network),
                FeatureSupport::Supported,
            ),
        )
        .build()
        .expect("custom platform may inherit unavailable identity");
    assert_eq!(
        registry
            .availability("unavailable_but_overridden")
            .expect("custom availability"),
        PlatformAvailability::Unavailable
    );
    assert_eq!(
        registry
            .concrete_support(
                "unavailable_but_overridden",
                SyntaxFeature::rule_family(RuleFamily::Network),
            )
            .expect("unavailable support"),
        FeatureSupport::Unsupported
    );

    let wblock = PlatformRegistry::builder()
        .with_platform(
            PlatformDefinition::new("managed_wblock", SpecificPlatform::WblockExtSafariIpados)
                .with_override(
                    SyntaxFeature::network_modifier("popup"),
                    FeatureSupport::Unsupported,
                ),
        )
        .build()
        .expect("custom wBlock identity");
    assert_eq!(
        wblock
            .specific_platform("managed_wblock")
            .expect("custom wBlock base"),
        SpecificPlatform::WblockExtSafariIpados
    );
    assert_eq!(
        wblock
            .product("managed_wblock")
            .expect("custom wBlock product"),
        AdblockProduct::WBlock
    );
    assert_eq!(
        wblock
            .availability("managed_wblock")
            .expect("custom wBlock availability"),
        PlatformAvailability::Available
    );
    assert_eq!(
        wblock
            .concrete_support("managed_wblock", SyntaxFeature::network_modifier("popup"),)
            .expect("custom wBlock override"),
        FeatureSupport::Unsupported
    );
    assert!(matches!(
        wblock.concrete_support(
            "managed_wblock",
            SyntaxFeature::network_modifier("not_a_real_modifier"),
        ),
        Err(PlatformQueryError::UndefinedSupport { .. })
    ));

    let registry = PlatformRegistry::builtins();
    for platform in [
        S::WblockCbMacos,
        S::WblockCbIos,
        S::WblockCbIpados,
        S::WblockCbVisionos,
    ] {
        for feature in [
            SyntaxFeature::rule_family(RuleFamily::ScriptletInjection),
            SyntaxFeature::scriptlet_injection("set-constant"),
            SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::scriptlet("set-constant")),
        ] {
            assert_eq!(
                registry
                    .concrete_support(platform, feature)
                    .expect("known wBlock content-blocker boundary"),
                FeatureSupport::Unsupported,
                "{platform:?}"
            );
        }
    }

    for platform in [
        S::BraveOsLinux,
        S::BraveOsWindows,
        S::BraveOsMacos,
        S::BraveOsAndroid,
        S::BraveOsIos,
    ] {
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::redirect("noop.js"))
                .expect("pinned manifest excludes unrelated uBO resource"),
            FeatureSupport::Unsupported
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::redirect("blank-js"))
                .expect("pinned manifest excludes unrelated ABP resource"),
            FeatureSupport::Unsupported
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::redirect("brave-fix.js"))
                .expect("pinned Brave manifest resource"),
            FeatureSupport::Supported
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::redirect("brave-fix.js:17"),)
                .expect("redirect priority preserves manifest identity"),
            FeatureSupport::Supported
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::scriptlet_injection("set-constant"),)
                .expect("manifest has no scriptlet template evidence"),
            FeatureSupport::Unsupported
        );
        assert!(matches!(
            registry.concrete_support(platform, SyntaxFeature::redirect("not-a-brave-resource"),),
            Err(PlatformQueryError::UndefinedSupport { .. })
        ));
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::scriptlet_injection("brave-fix.js"),)
                .expect("Brave JavaScript resource injection identity"),
            FeatureSupport::Supported
        );
    }

    for platform in [
        S::FirefoxOsLinux,
        S::FirefoxOsWindows,
        S::FirefoxOsMacos,
        S::FirefoxOsAndroid,
    ] {
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::rule_family(RuleFamily::Network),)
                .expect("Firefox ETP network support"),
            FeatureSupport::Supported
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::rule_family(RuleFamily::Cosmetic),)
                .expect("Firefox ETP cosmetic boundary"),
            FeatureSupport::Unsupported
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::rule_family(RuleFamily::Host),)
                .expect("Firefox ETP uses standard list format"),
            FeatureSupport::Unsupported
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::redirect("noop.js"))
                .expect("Firefox no-resource redirect boundary"),
            FeatureSupport::Unsupported
        );
        assert_eq!(
            registry
                .concrete_support(platform, SyntaxFeature::scriptlet_injection("set-constant"),)
                .expect("Firefox no-resource scriptlet boundary"),
            FeatureSupport::Unsupported
        );
        assert_eq!(
            registry
                .concrete_support(
                    platform,
                    SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::scriptlet("brave-fix.js",)),
                )
                .expect("known Brave non-trusted resource"),
            FeatureSupport::Unsupported
        );
    }
}

#[test]
fn syntax_feature_categories_are_independent_and_trust_gated() {
    let registry = PlatformRegistry::builtins();
    let features = [
        (
            SyntaxFeature::rule_family(RuleFamily::Network),
            SyntaxFeatureCategory::RuleFamily,
        ),
        (
            SyntaxFeature::network_modifier("domain"),
            SyntaxFeatureCategory::NetworkModifier,
        ),
        (
            SyntaxFeature::cosmetic_modifier("domain"),
            SyntaxFeatureCategory::CosmeticModifier,
        ),
        (
            SyntaxFeature::scriptlet_injection("trusted-set-cookie"),
            SyntaxFeatureCategory::ScriptletInjection,
        ),
        (
            SyntaxFeature::redirect("noopjs"),
            SyntaxFeatureCategory::Redirect,
        ),
        (
            SyntaxFeature::selector_dialect(SelectorDialect::AdGuard),
            SyntaxFeatureCategory::SelectorDialect,
        ),
        (
            SyntaxFeature::json_path_dialect(JsonPathDialect::AdGuard),
            SyntaxFeatureCategory::JsonPathDialect,
        ),
        (
            SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::Scriptlet(
                "trusted-set-cookie".into(),
            )),
            SyntaxFeatureCategory::TrustGatedSyntax,
        ),
    ];

    for (feature, category) in features {
        assert_eq!(feature.category(), category);
    }
    assert_eq!(
        registry
            .concrete_support(
                SpecificPlatform::AdgExtChrome,
                SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::scriptlet(
                    "trusted-set-cookie",
                )),
            )
            .expect("trusted scriptlet feature"),
        FeatureSupport::Supported
    );
    assert_eq!(
        registry
            .concrete_support(
                SpecificPlatform::AdgExtChrome,
                SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::scriptlet("set-constant")),
            )
            .expect("AdGuard scriptlet trust context"),
        FeatureSupport::Supported
    );
    assert_eq!(
        registry
            .concrete_support(
                SpecificPlatform::AdgExtChrome,
                SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::raw_javascript()),
            )
            .expect("AdGuard raw JavaScript trust"),
        FeatureSupport::Supported
    );
    assert_eq!(
        registry
            .concrete_support(
                SpecificPlatform::BraveOsLinux,
                SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::scriptlet(
                    "trusted-set-cookie",
                )),
            )
            .expect("known scriptlet lacks Brave consumer evidence"),
        FeatureSupport::Unsupported
    );
}

#[test]
fn custom_platforms_inherit_concrete_bases_and_apply_overrides() {
    let feature = SyntaxFeature::redirect("noopjs");
    let registry = PlatformRegistry::builder()
        .with_platform(
            PlatformDefinition::new("derived_adguard", SpecificPlatform::AdgExtChrome)
                .with_override(feature.clone(), FeatureSupport::Removed),
        )
        .with_platform(
            PlatformDefinition::new("derived_twice", Platform::custom("derived_adguard"))
                .with_override(
                    SyntaxFeature::selector_dialect(SelectorDialect::UBlockOrigin),
                    FeatureSupport::Supported,
                ),
        )
        .build()
        .expect("valid inherited definitions");

    assert_eq!(
        registry
            .specific_platform("derived_twice")
            .expect("inherited concrete base"),
        SpecificPlatform::AdgExtChrome
    );
    assert_eq!(
        registry
            .product("derived_twice")
            .expect("inherited product"),
        AdblockProduct::AdGuard
    );
    assert_eq!(
        registry
            .concrete_support("derived_twice", feature)
            .expect("inherited override"),
        FeatureSupport::Removed
    );
    assert_eq!(
        registry
            .concrete_support(
                "derived_twice",
                SyntaxFeature::selector_dialect(SelectorDialect::UBlockOrigin),
            )
            .expect("child override"),
        FeatureSupport::Supported
    );
}

#[test]
fn custom_platforms_preserve_every_legacy_base_and_generated_query() {
    let custom_names: Vec<_> = (0..SpecificPlatform::LEGACY_ALL.len())
        .map(|index| format!("custom_platform_{index}"))
        .collect();
    let mut builder = PlatformRegistry::builder();
    for (name, base) in custom_names.iter().zip(SpecificPlatform::LEGACY_ALL) {
        builder.add_platform(PlatformDefinition::new(name.as_str(), *base));
    }
    builder.add_platform(
        PlatformDefinition::new("custom_twice", Platform::custom("custom_platform_0"))
            .with_override(
                SyntaxFeature::network_modifier("inherited_override"),
                FeatureSupport::Removed,
            ),
    );
    let registry = builder.build().expect("all legacy bases remain valid");

    for (name, base) in custom_names.iter().zip(SpecificPlatform::LEGACY_ALL) {
        let custom = Platform::custom(name.as_str());
        assert_eq!(
            registry
                .specific_platform(custom.clone())
                .expect("custom base"),
            *base
        );
        assert_eq!(
            registry.product(custom.clone()).expect("custom product"),
            base.product()
        );
        assert_eq!(
            registry
                .concrete_support(
                    custom.clone(),
                    SyntaxFeature::rule_family(RuleFamily::Network)
                )
                .expect("inherited rule-family support"),
            registry
                .concrete_support(*base, SyntaxFeature::rule_family(RuleFamily::Network))
                .expect("built-in rule-family support")
        );

        let inherited = modifiers()
            .query("domain", custom, &registry)
            .expect("custom generated-table query");
        let direct = modifiers().single("domain", *base);
        assert_eq!(
            inherited.map(std::ptr::from_ref),
            direct.map(std::ptr::from_ref)
        );
    }

    assert_eq!(
        registry
            .specific_platform("custom_twice")
            .expect("second inheritance level"),
        SpecificPlatform::AdgOsWindows
    );
    assert_eq!(
        registry
            .concrete_support(
                "custom_twice",
                SyntaxFeature::network_modifier("inherited_override"),
            )
            .expect("child override"),
        FeatureSupport::Removed
    );
}

#[test]
fn runtime_catalog_names_cannot_be_registered_as_custom_names() {
    let canonical = [
        "adg_ext_chrome_mv3",
        "adg_ext_opera_mv3",
        "adg_ext_edge_mv3",
        "adg_ext_firefox_mv3",
        "ubo_ext_chrome_mv3",
        "ubo_ext_opera_mv3",
        "ubo_ext_edge_mv3",
        "ubo_ext_firefox_mv3",
        "ubo_ext_safari_mv3",
        "abp_ext_chrome_mv3",
        "abp_ext_opera_mv3",
        "abp_ext_edge_mv3",
        "abp_ext_firefox_mv3",
        "wblock_cb_macos",
        "wblock_cb_ios",
        "wblock_cb_ipados",
        "wblock_cb_visionos",
        "wblock_ext_safari_macos",
        "wblock_ext_safari_ios",
        "wblock_ext_safari_ipados",
        "wblock_ext_safari_visionos",
        "brave_os_linux",
        "brave_os_windows",
        "brave_os_macos",
        "brave_os_android",
        "brave_os_ios",
        "firefox_os_linux",
        "firefox_os_windows",
        "firefox_os_macos",
        "firefox_os_android",
        "adg_ext_chromium_mv3",
        "adg_ext_mv3",
        "ubo_ext_chromium_mv3",
        "ubo_ext_mv3",
        "abp_ext_chromium_mv3",
        "abp_ext_mv3",
        "abp_ext_current",
        "wblock_cb_any",
        "wblock_ext_safari_any",
        "wblock_any",
        "brave_desktop_any",
        "brave_mobile_any",
        "brave_any",
        "firefox_desktop_any",
        "firefox_any",
        "mv3_any",
        "all_available_builtins",
        "all_known_builtins",
    ];

    for name in canonical {
        let platform_reference = Platform::try_custom(name).expect_err("canonical platform name");
        assert!(matches!(
            platform_reference,
            PlatformDefinitionError::DuplicateName { .. }
        ));
        let group_reference = PlatformGroup::try_custom(name).expect_err("canonical group name");
        assert!(matches!(
            group_reference,
            PlatformDefinitionError::DuplicateName { .. }
        ));

        let platform_definition = PlatformRegistry::builder()
            .with_platform(PlatformDefinition::new(
                name,
                SpecificPlatform::AdgExtChrome,
            ))
            .build()
            .expect_err("canonical custom platform definition");
        assert!(matches!(
            platform_definition,
            PlatformDefinitionError::DuplicateName { .. }
        ));

        let group_definition = PlatformRegistry::builder()
            .with_group(PlatformGroupDefinition::new(
                name,
                [SpecificPlatform::AdgExtChrome],
            ))
            .build()
            .expect_err("canonical custom group definition");
        assert!(matches!(
            group_definition,
            PlatformDefinitionError::DuplicateName { .. }
        ));
    }

    assert!(Platform::try_custom("managed_chrome").is_ok());
    PlatformRegistry::builder()
        .with_platform(PlatformDefinition::new(
            "managed_chrome",
            SpecificPlatform::AdgExtChrome,
        ))
        .build()
        .expect("ordinary custom names remain supported");
}

#[test]
fn wblock_features_are_partitioned_by_delivery_lane() {
    let registry = PlatformRegistry::builtins();
    let native = SpecificPlatform::WblockCbMacos;
    let extension = SpecificPlatform::WblockExtSafariMacos;
    for feature in [
        SyntaxFeature::rule_family(RuleFamily::CssInjection),
        SyntaxFeature::rule_family(RuleFamily::HtmlFiltering),
        SyntaxFeature::rule_family(RuleFamily::JsInjection),
        SyntaxFeature::rule_family(RuleFamily::ScriptletInjection),
        SyntaxFeature::redirect("noop.js"),
        SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::raw_javascript()),
    ] {
        assert_eq!(
            registry
                .concrete_support(native, feature.clone())
                .expect("native wBlock feature"),
            FeatureSupport::Unsupported,
            "{feature}"
        );
    }

    assert_eq!(
        registry
            .concrete_support(
                extension,
                SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::raw_javascript()),
            )
            .expect("extension raw JavaScript trust"),
        FeatureSupport::Supported
    );
    assert_eq!(
        registry
            .concrete_support(
                extension,
                SyntaxFeature::rule_family(RuleFamily::HtmlFiltering),
            )
            .expect("HTML lane"),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        registry
            .concrete_support(
                extension,
                SyntaxFeature::rule_family(RuleFamily::CssInjection),
            )
            .expect("runtime CSS lane"),
        FeatureSupport::Supported
    );
    for name in [
        "set-cookie.js",
        "trusted-set-cookie.js",
        "nano-sib",
        "nofab.js",
    ] {
        assert_eq!(
            registry
                .concrete_support(extension, SyntaxFeature::scriptlet_injection(name))
                .expect("wBlock scriptlet spelling"),
            FeatureSupport::Supported,
            "{name}"
        );
    }
    for name in ["ubo-set-cookie", "set-cookie.js.js", "prevent-popads-net"] {
        assert_eq!(
            registry
                .concrete_support(extension, SyntaxFeature::scriptlet_injection(name))
                .expect("non-admitted wBlock scriptlet spelling"),
            FeatureSupport::Unsupported,
            "{name}"
        );
    }
    assert!(scriptlets().single("nano-sib", extension).is_some());
    assert!(
        scriptlets()
            .single("prevent-popads-net", extension)
            .is_none()
    );
}

#[test]
fn abp_addheader_is_an_exact_product_modifier_fact() {
    let registry = PlatformRegistry::builtins();
    assert_eq!(
        registry
            .concrete_support(
                SpecificPlatform::AbpExtChrome,
                SyntaxFeature::network_modifier("addheader"),
            )
            .expect("ABP addheader support"),
        FeatureSupport::Supported
    );
    assert_eq!(
        registry
            .concrete_support(
                SpecificPlatform::UboExtChrome,
                SyntaxFeature::network_modifier("addheader"),
            )
            .expect("uBO addheader boundary"),
        FeatureSupport::Unsupported
    );
}

#[test]
fn custom_groups_expand_to_concrete_results_without_collapsing_support() {
    let feature = SyntaxFeature::network_modifier("empty");
    let registry = PlatformRegistry::builder()
        .with_platform(
            PlatformDefinition::new("custom_ubo", SpecificPlatform::UboExtChrome)
                .with_override(feature.clone(), FeatureSupport::Supported),
        )
        .with_group(
            PlatformGroupDefinition::new(
                "mixed",
                [
                    PlatformQuery::platform(SpecificPlatform::AdgExtChrome),
                    PlatformQuery::named("custom_ubo"),
                ],
            )
            .with_override(
                SyntaxFeature::redirect("noopjs"),
                FeatureSupport::Deprecated,
            ),
        )
        .build()
        .expect("valid mixed group");

    let results = registry
        .support(PlatformQuery::custom_group("mixed"), feature)
        .expect("per-platform support");
    assert_eq!(results.len(), 2);
    assert_eq!(
        results
            .iter()
            .map(|result| result.support)
            .collect::<Vec<_>>(),
        vec![FeatureSupport::Deprecated, FeatureSupport::Supported]
    );
    assert!(
        results
            .iter()
            .any(|result| result.platform.as_str() == "adg_ext_chrome")
    );
    assert!(
        results
            .iter()
            .any(|result| result.platform.as_str() == "custom_ubo")
    );

    let redirect_results = registry
        .support("mixed", SyntaxFeature::redirect("noopjs"))
        .expect("group override");
    assert_eq!(redirect_results.len(), 2);
    assert!(
        redirect_results
            .iter()
            .all(|result| result.support == FeatureSupport::Deprecated)
    );
}

#[test]
fn registry_rejects_invalid_and_ambiguous_definitions() {
    let invalid = PlatformRegistry::builder()
        .with_platform(PlatformDefinition::new(
            "Not_Allowed",
            SpecificPlatform::AdgExtChrome,
        ))
        .build()
        .expect_err("invalid custom name");
    assert!(matches!(
        invalid,
        PlatformDefinitionError::InvalidName { .. }
    ));

    let duplicate = PlatformRegistry::builder()
        .with_platform(PlatformDefinition::new(
            "adg_ext_chrome",
            SpecificPlatform::AdgExtChrome,
        ))
        .build()
        .expect_err("built-in duplicate");
    assert!(matches!(
        duplicate,
        PlatformDefinitionError::DuplicateName { .. }
    ));

    let empty = PlatformRegistry::builder()
        .with_group(PlatformGroupDefinition::new(
            "empty",
            std::iter::empty::<PlatformQuery>(),
        ))
        .build()
        .expect_err("empty group");
    assert!(matches!(empty, PlatformDefinitionError::EmptyGroup { .. }));

    let unknown = PlatformRegistry::builder()
        .with_group(PlatformGroupDefinition::new("unknown_member", ["missing"]))
        .build()
        .expect_err("unknown member");
    assert!(matches!(
        unknown,
        PlatformDefinitionError::UnknownMember { .. }
    ));

    let feature = SyntaxFeature::network_modifier("domain");
    let conflict = PlatformRegistry::builder()
        .with_platform(
            PlatformDefinition::new("conflicting", SpecificPlatform::AdgExtChrome)
                .with_override(feature.clone(), FeatureSupport::Supported)
                .with_override(feature, FeatureSupport::Removed),
        )
        .build()
        .expect_err("conflicting per-feature override");
    assert!(matches!(
        conflict,
        PlatformDefinitionError::ConflictingOverride { .. }
    ));
}

#[test]
fn registry_rejects_platform_and_group_cycles() {
    let platform_cycle = PlatformRegistry::builder()
        .with_platform(PlatformDefinition::new("one", Platform::custom("two")))
        .with_platform(PlatformDefinition::new("two", Platform::custom("one")))
        .build()
        .expect_err("inheritance cycle");
    assert!(matches!(
        platform_cycle,
        PlatformDefinitionError::InheritanceCycle { .. }
    ));

    let group_cycle = PlatformRegistry::builder()
        .with_group(PlatformGroupDefinition::new(
            "one_group",
            [PlatformQuery::custom_group("two_group")],
        ))
        .with_group(PlatformGroupDefinition::new(
            "two_group",
            [PlatformQuery::custom_group("one_group")],
        ))
        .build()
        .expect_err("group cycle");
    assert!(matches!(
        group_cycle,
        PlatformDefinitionError::GroupCycle { .. }
    ));
}

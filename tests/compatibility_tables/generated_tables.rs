use super::*;

fn assert_generated_legacy_bridge<T: CompatibilityRecord + 'static>(
    table: &CompatibilityTable<T>,
    expected_rows: usize,
    expected_entries: usize,
) {
    assert_eq!(table.rows().len(), expected_rows);
    assert_eq!(
        table
            .rows()
            .iter()
            .map(|row| row.entries.len())
            .sum::<usize>(),
        expected_entries
    );

    for row in table.rows() {
        for entry in row.entries {
            let expanded: Vec<_> = entry.platforms.specific_platforms().collect();
            assert!(!expanded.is_empty(), "row {}", row.identity);
            assert_eq!(
                expanded,
                SpecificPlatform::LEGACY_ALL
                    .iter()
                    .copied()
                    .filter(|platform| entry.platforms.contains(platform.mask()))
                    .collect::<Vec<_>>(),
                "row {} has non-deterministic legacy expansion",
                row.identity
            );
        }

        for name in row.names {
            let selected = table.get_row(name);
            assert_eq!(selected.len(), row.entries.len());
            assert!(std::ptr::eq(selected.as_ptr(), row.entries.as_ptr()));
            for platform in SpecificPlatform::LEGACY_ALL {
                if T::uses_consumer_catalog(*platform) {
                    continue;
                }
                let expected = row
                    .entries
                    .iter()
                    .find(|entry| entry.platforms.contains(platform.mask()))
                    .map(|entry| &entry.data);
                let actual = table.single(name, *platform);
                match (expected, actual) {
                    (Some(expected), Some(actual)) => {
                        assert!(
                            std::ptr::eq(expected, actual),
                            "row {} name {name} platform {platform:?} selected another variant",
                            row.identity
                        );
                    }
                    (None, None) => {}
                    (expected, actual) => {
                        panic!(
                            "row {} name {name} platform {platform:?}: expected={} got={}",
                            row.identity,
                            expected.is_some(),
                            actual.is_some()
                        );
                    }
                }
                assert_eq!(
                    table
                        .get(name, &Platform::from(*platform))
                        .map(std::ptr::from_ref),
                    actual.map(std::ptr::from_ref)
                );
            }
        }
    }
}

#[test]
fn generated_tables_preserve_every_legacy_row_entry_and_lookup() {
    assert_generated_legacy_bridge(modifiers(), MODIFIER_ROW_COUNT, MODIFIER_ENTRY_COUNT);
    assert_generated_legacy_bridge(redirects(), REDIRECT_ROW_COUNT, REDIRECT_ENTRY_COUNT);
    assert_generated_legacy_bridge(scriptlets(), SCRIPTLET_ROW_COUNT, SCRIPTLET_ENTRY_COUNT);
}

#[test]
fn generated_names_are_complete_and_aliases_are_unambiguous_within_tables() {
    let mut names = HashSet::new();
    for row in modifiers().rows() {
        for name in row.names {
            assert!(
                names.insert(*name),
                "normalized modifier name {name:?} appears in multiple rows"
            );
        }
    }
    let mut names = HashSet::new();
    for row in redirects().rows() {
        for name in row.names {
            assert!(
                names.insert(*name),
                "normalized redirect name {name:?} appears in multiple rows"
            );
        }
    }
    let mut names = HashSet::new();
    for row in scriptlets().rows() {
        for name in row.names {
            assert!(
                names.insert(*name),
                "normalized name {name:?} appears in multiple scriptlet rows"
            );
        }
    }
}

#[test]
fn platform_masks_distinguish_specific_and_generic_semantics() {
    assert_eq!(
        SpecificPlatform::AdgExtChrome.product(),
        AdblockProduct::AdGuard
    );
    assert_eq!(
        GenericPlatform::UboAny.product(),
        Some(AdblockProduct::UBlockOrigin)
    );
    assert_eq!(GenericPlatform::Any.product(), None);
    assert!(
        GenericPlatform::Any
            .mask()
            .contains_product(AdblockProduct::AdblockPlus)
    );
    assert_eq!(
        (GenericPlatform::AdgAny | GenericPlatform::UboAny)
            .specific_platforms()
            .count(),
        14
    );
    assert!(SpecificPlatform::AdgOsWindows.mask().is_specific());
    assert!(!GenericPlatform::AdgAny.mask().is_specific());
    assert_eq!(
        GenericPlatform::AdgAny.mask().specific_platforms().count(),
        10
    );
    assert_eq!(
        GenericPlatform::UboAny.mask().specific_platforms().count(),
        4
    );
    assert_eq!(
        GenericPlatform::AbpAny.mask().specific_platforms().count(),
        4
    );
    assert_eq!(
        parse_platform_mask("ADG_OS_WINDOWS"),
        Some(SpecificPlatform::AdgOsWindows.mask())
    );
    assert_eq!(
        parse_platform_mask("adg_any|~adg_cb_android"),
        PlatformMask::new(GenericPlatform::AdgAny.mask().bits() & !(1 << 7))
    );
    assert_eq!(parse_platform_mask("not_a_platform"), None);
    assert_eq!(parse_platform_mask("ubo_any|~ubo_any"), None);
    assert_eq!(PlatformMask::new(0), None);
    assert_eq!(PlatformMask::new(1 << 18), None);
}

#[test]
fn modifier_queries_cover_names_aliases_platforms_and_noop() {
    let windows = SpecificPlatform::AdgOsWindows;
    let adg = GenericPlatform::AdgAny.mask();

    assert!(modifiers().exists_any("domain"));
    assert!(!modifiers().exists_any("DOMAIN"));
    assert!(modifiers().exists_for_platform("domain", adg));
    assert!(!modifiers().exists_for_platform("DOMAIN", adg));
    assert_eq!(
        modifiers()
            .one("from", windows)
            .expect("AdGuard alias")
            .metadata
            .name,
        "domain"
    );
    assert_eq!(
        modifiers()
            .single("from", SpecificPlatform::AbpExtChrome)
            .expect("row alias selects the ABP variant")
            .metadata
            .name,
        "domain"
    );
    assert!(!modifiers().exists("from", SpecificPlatform::AbpExtChrome.mask()));
    assert_eq!(modifiers().multiple("domain", adg).len(), 10);
    assert_eq!(
        modifiers()
            .get_multiple("domain", GenericPlatform::UboAny.mask())
            .len(),
        4
    );
    assert_eq!(
        modifiers()
            .get_first("from", GenericPlatform::UboAny.mask())
            .expect("first alias variant")
            .metadata
            .name,
        "domain"
    );
    assert!(modifiers().get_row("unknown").is_empty());
    assert_eq!(modifiers().many(["domain", "unknown"], adg).len(), 10);
    assert!(!modifiers().exists_any("definitely_unknown"));

    assert_eq!(normalize_modifier_name(""), "");
    assert_eq!(normalize_modifier_name("_"), "_");
    assert_eq!(normalize_modifier_name("________________"), "_");
    assert_eq!(normalize_modifier_name("__x"), "__x");
    assert!(modifiers().exists("________________", adg));
    assert!(modifiers().exists("____", GenericPlatform::UboAny.mask()));
    assert!(!modifiers().exists("____", GenericPlatform::AbpAny.mask()));

    let domain = modifiers().one("domain", windows).expect("domain");
    assert!(domain.assignable);
    assert!(!domain.negatable);
    assert_eq!(
        domain
            .value_validator
            .expect("known pipe-separated domain validator"),
        adblock_ast::compatibility_tables::ModifierValueValidator::PipeSeparatedDomains
    );
    assert_eq!(domain.value_format, Some("pipe_separated_domains"));
}

#[test]
fn redirect_queries_normalize_prefix_priority_and_preserve_product_variants() {
    let adg = SpecificPlatform::AdgOsWindows;
    let ubo = SpecificPlatform::UboExtChrome;
    let abp = SpecificPlatform::AbpExtChrome;

    assert_eq!(normalize_redirect_name("noopjs"), "noopjs");
    assert_eq!(normalize_redirect_name("noopjs:99"), "noopjs");
    assert_eq!(normalize_redirect_name("noopjs:-7"), "noopjs");
    assert_eq!(normalize_redirect_name("abp-resource:blank-js"), "blank-js");
    assert_eq!(
        normalize_redirect_name("abp-resource:blank-js:-20"),
        "blank-js"
    );
    assert_eq!(normalize_redirect_name("noopjs:+2"), "noopjs:+2");
    assert_eq!(
        normalize_redirect_name("ABP-RESOURCE:blank-js"),
        "ABP-RESOURCE:blank-js"
    );
    assert!(!redirects().exists_any("ABP-RESOURCE:blank-js"));
    let parsed = parse_redirect_name("ABP-RESOURCE:blank-js");
    assert_eq!(parsed.name, "ABP-RESOURCE:blank-js");
    assert!(!parsed.abp_resource);
    assert_eq!(parsed.priority, None);
    let parsed = parse_redirect_name("noopjs:-20");
    assert_eq!(parsed.name, "noopjs");
    assert_eq!(parsed.priority.expect("negative priority").raw, "-20");
    assert!(parsed.priority.expect("negative priority").negative);
    let parsed = parse_redirect_name("abp-resource:blank-js:20");
    assert_eq!(parsed.name, "blank-js");
    assert!(parsed.abp_resource);
    assert_eq!(parsed.priority.expect("ABP priority").raw, "20");
    assert!(!parsed.priority.expect("ABP priority").negative);
    let parsed = parse_redirect_name("abp-resource:blank-js:-7");
    assert_eq!(parsed.name, "blank-js");
    assert!(parsed.abp_resource);
    assert_eq!(parsed.priority.expect("signed ABP priority").raw, "-7");
    assert!(parsed.priority.expect("signed ABP priority").negative);
    assert_eq!(
        normalize_redirect_name("abp-resource:blank-js:20"),
        "blank-js"
    );

    assert_eq!(
        redirects()
            .one("abp-resource:blank-js", abp)
            .expect("ABP")
            .metadata
            .name,
        "blank-js"
    );
    assert_eq!(
        redirects()
            .one("noop.js:-12", ubo)
            .expect("uBO")
            .metadata
            .name,
        "noop.js"
    );
    assert_eq!(
        redirects()
            .one("noop.js", abp)
            .expect("row alias selects ABP variant")
            .metadata
            .name,
        "blank-js"
    );
    assert!(redirects().one("blank-js", ubo).is_none());
    assert!(!redirects().exists("noop.js", abp.mask()));
    assert!(!redirects().exists("blank-js", ubo.mask()));

    let blocking = redirects()
        .one("click2load.html", adg)
        .expect("blocking redirect");
    assert!(blocking.is_blocking);
    let nooptext = redirects()
        .one("noop.txt", ubo)
        .expect("redirect with resource types");
    assert!(nooptext.resource_types.contains(&ResourceType::Script));

    let chartbeat_adg = redirects()
        .one("chartbeat.js", SpecificPlatform::AdgOsWindows)
        .expect("refreshed AdGuard chartbeat redirect");
    assert_eq!(chartbeat_adg.metadata.name, "chartbeat");
    assert_eq!(
        redirects()
            .one("chartbeat.js", ubo)
            .expect("uBO chartbeat resource")
            .metadata
            .name,
        "chartbeat.js"
    );
    for name in [
        "adobe-analytics.js",
        "adobe-tags.js",
        "adobe-target.js",
        "adobe-visitor.js",
        "cxense.js",
        "jad.js",
        "kameleoon.js",
        "optimizely.js",
        "piano-analytics.js",
        "sensors-analytics.js",
        "vwo.js",
        "wurfl.js",
    ] {
        assert!(
            redirects()
                .one(name, SpecificPlatform::AdgOsWindows)
                .is_some(),
            "missing refreshed AdGuard redirect {name}"
        );
    }
}

#[test]
fn brave_resources_are_exact_and_never_union_legacy_redirects_or_scriptlets() {
    let registry = PlatformRegistry::builtins();
    for platform in [
        SpecificPlatform::BraveOsLinux,
        SpecificPlatform::BraveOsWindows,
        SpecificPlatform::BraveOsMacos,
        SpecificPlatform::BraveOsAndroid,
        SpecificPlatform::BraveOsIos,
    ] {
        let public_platform = Platform::from(platform);
        let resources = redirects().all_for_platform(platform);
        assert_eq!(resources.len(), 68);
        let names: HashSet<_> = resources
            .iter()
            .map(|resource| resource.metadata.name)
            .collect();
        assert_eq!(names.len(), 68);
        for added_name in [
            "complianz-reject-unblock.js",
            "cookiebot-reject-unblock.js",
            "sirdata-reject-unblock.js",
            "sirdata-reject.js",
            "trustcommander-reject.js",
        ] {
            assert!(names.contains(added_name));
        }
        for name in names {
            assert_eq!(
                redirects()
                    .row_for_platform(name, platform)
                    .map(|data| data.metadata.name),
                Some(name)
            );
            assert!(redirects().supports(name, &public_platform));
            assert!(redirects().has(name));
            assert_eq!(
                registry
                    .concrete_support(platform, SyntaxFeature::redirect(name))
                    .expect("exact Brave resource"),
                FeatureSupport::Supported
            );
            assert_eq!(
                redirects()
                    .query(name, public_platform.clone(), &registry)
                    .expect("direct consumer query")
                    .map(|data| data.metadata.name),
                Some(name)
            );
        }

        assert!(redirects().single("noop.js", platform).is_none());
        assert!(redirects().row_for_platform("noop.js", platform).is_none());
        assert!(!redirects().supports("noop.js", &public_platform));
        assert!(scriptlets().single("set-constant", platform).is_none());
        assert!(!scriptlets().supports("set-constant", &public_platform));
        let scriptlet_resources = scriptlets().all_for_platform(platform);
        assert_eq!(scriptlet_resources.len(), 68);
        let scriptlet_names: HashSet<_> = scriptlet_resources
            .iter()
            .map(|resource| resource.metadata.name)
            .collect();
        assert_eq!(scriptlet_names.len(), 68);
        for added_name in [
            "complianz-reject-unblock.js",
            "cookiebot-reject-unblock.js",
            "sirdata-reject-unblock.js",
            "sirdata-reject.js",
            "trustcommander-reject.js",
        ] {
            assert!(scriptlet_names.contains(added_name));
        }
        for name in scriptlet_names {
            let data = scriptlets()
                .single(name, platform)
                .expect("Brave injectable resource identity");
            assert!(!data.parameters_known);
            assert!(!data.requires_trust);
            assert!(scriptlets().supports(name, &public_platform));
        }
    }
}

#[test]
fn scriptlet_queries_preserve_aliases_dialects_and_argument_roles() {
    let adg = SpecificPlatform::AdgOsWindows;
    let ubo = SpecificPlatform::UboExtChrome;
    let abp = SpecificPlatform::AbpExtChrome;

    let adg_json = scriptlets()
        .one("ubo-json-prune", adg)
        .expect("copied AdGuard alias");
    assert_eq!(adg_json.metadata.name, "json-prune");
    assert_eq!(adg_json.parameters[0].role, ArgumentRole::JsonPath);
    assert_eq!(
        adg_json.parameters[0].role_provenance,
        ProvenanceKind::IndependentlyAuthoredFactualMetadata
    );
    assert_eq!(
        adg_json.parameters[0].json_path_dialect,
        Some(JsonPathDialect::AdGuard)
    );
    assert_eq!(adg_json.parameters[1].role, ArgumentRole::JsonPathNeedle);

    let ubo_json = scriptlets()
        .one("json-prune.js", ubo)
        .expect("exact uBO name");
    assert!(scriptlets().one("JSON-PRUNE.JS", ubo).is_none());
    assert_eq!(ubo_json.metadata.name, "json-prune.js");
    assert_eq!(
        ubo_json.parameters[0].json_path_dialect,
        Some(JsonPathDialect::UBlockOrigin)
    );
    let abp_json = scriptlets().one("json-prune", abp).expect("ABP");
    assert!(abp_json.parameters_known);
    assert_eq!(abp_json.metadata.name, "json-prune");
    assert_eq!(abp_json.parameters[0].name, "rawPrunePaths");
    assert_eq!(abp_json.parameters[0].role, ArgumentRole::JsonPath);
    assert_eq!(
        abp_json.parameters[0].json_path_dialect,
        Some(JsonPathDialect::AdblockPlus)
    );

    let constant = scriptlets().one("set-constant", adg).expect("set-constant");
    assert!(constant.parameters_known);
    assert!(
        !scriptlets()
            .one("amazon-apstag", adg)
            .expect("metadata without a parameter contract")
            .parameters_known
    );
    assert_eq!(
        constant
            .parameters
            .iter()
            .find(|parameter| parameter.name == "valueWrapper")
            .expect("value wrapper mode")
            .role,
        ArgumentRole::Mode
    );
    let trusted = scriptlets()
        .one("trusted-set-cookie", adg)
        .expect("trusted scriptlet");
    assert!(trusted.requires_trust);
    assert_eq!(
        trusted.trust_provenance,
        ProvenanceKind::IndependentlyAuthoredFactualMetadata
    );
    for (name, parameter_count, variadic) in [
        ("trusted-prevent-dom-bypass", 2, false),
        ("trusted-replace-outbound-text", 3, true),
        ("trusted-override-element-method", 3, true),
    ] {
        let data = scriptlets()
            .one(name, ubo)
            .unwrap_or_else(|| panic!("pinned uBO scriptlet {name}"));
        assert_eq!(data.metadata.name, format!("{name}.js"));
        assert!(data.parameters_known);
        assert_eq!(data.parameters.len(), parameter_count);
        assert_eq!(data.parameters_variadic, variadic);
        assert!(data.requires_trust);
        assert_eq!(
            data.trust_provenance,
            ProvenanceKind::IndependentlyAuthoredFactualMetadata
        );
        let row = scriptlets().row(name).expect("supplemental logical row");
        assert_eq!(row.provenance.repository, "gorhill/uBlock");
        assert_eq!(
            row.provenance.commit,
            "092e026a64b2e35afddd4c44bb02c65800e242b7"
        );
        assert_eq!(row.provenance.license, "GPL-3.0");
        assert_eq!(
            row.provenance.kind,
            ProvenanceKind::IndependentlyAuthoredFactualMetadata
        );
    }

    {
        let ubo = SpecificPlatform::UboExtChrome;
        for alias in ["href-sanitizer.js", "urlskip.js", "urlskip"] {
            let data = scriptlets().one(alias, ubo).expect("href sanitizer alias");
            assert_eq!(data.metadata.name, "href-sanitizer.js", "{alias}");
            assert!(!data.requires_trust, "{alias}");
        }

        for alias in ["no-setTimeout-if.js", "nostif.js", "setTimeout-defuser.js"] {
            assert_eq!(
                scriptlets().one(alias, ubo).expect(alias).metadata.name,
                "prevent-setTimeout.js",
                "{alias}"
            );
        }

        assert!(
            !scriptlets()
                .one("trusted-prevent-xhr.js", ubo)
                .expect("exact committed registration")
                .requires_trust
        );
        assert!(
            scriptlets()
                .one("prevent-clipboard-write", ubo)
                .expect("extensionless completion")
                .requires_trust
        );

        for alias in ["google-ima-dai.js", "google-ima3-dai"] {
            let data = redirects().one(alias, ubo).expect(alias);
            assert_eq!(data.metadata.name, "google-ima-dai.js", "{alias}");
            assert!(data.requires_trust, "{alias}");
        }
        assert_eq!(
            redirects()
                .one("google-ima3", ubo)
                .expect("committed redirect alias")
                .metadata
                .name,
            "google-ima.js"
        );
        assert!(
            redirects().one("google-ima-dai", ubo).is_none(),
            "redirect aliases must be exact; .js completion is scriptlet-only"
        );
        assert_eq!(
            redirects()
                .one("abp-resource:blank-js", ubo)
                .expect("exact committed ABP-prefixed alias")
                .metadata
                .name,
            "noop.js"
        );
        assert_eq!(
            redirects()
                .one("noopjs:20", ubo)
                .expect("priority normalization")
                .metadata
                .name,
            "noop.js"
        );
    }
    assert_eq!(
        scriptlets()
            .one("trusted-prevent-dom-bypass", ubo)
            .expect("DOM bypass guard")
            .parameters[0]
            .name,
        "methodPath"
    );
    assert_eq!(
        scriptlets()
            .one("trusted-replace-outbound-text", ubo)
            .expect("outbound text guard")
            .parameters[1]
            .role,
        ArgumentRole::RegularExpression
    );
    assert_eq!(
        scriptlets()
            .one("trusted-override-element-method", ubo)
            .expect("element method guard")
            .parameters[1]
            .role,
        ArgumentRole::Selector
    );
    let xml = scriptlets().one("xml-prune", adg).expect("XML pruner");
    assert_eq!(xml.parameters[0].role, ArgumentRole::Selector);
    assert_eq!(xml.parameters[0].json_path_dialect, None);
    assert_eq!(xml.parameters[1].role, ArgumentRole::Selector);
    assert_eq!(
        scriptlets()
            .one("m3u-prune", adg)
            .expect("M3U pruner")
            .parameters[0]
            .role,
        ArgumentRole::RegularExpression
    );
    assert_eq!(
        scriptlets()
            .one("prevent-fetch", adg)
            .expect("fetch guard")
            .parameters[0]
            .role,
        ArgumentRole::RegularExpression
    );
    assert_eq!(
        scriptlets()
            .one("trusted-replace-fetch-response", adg)
            .expect("response replacer")
            .parameters[0]
            .role,
        ArgumentRole::RegularExpression
    );
    assert_eq!(
        scriptlets()
            .one("abort-current-script.js", ubo)
            .expect("known uBO variant")
            .parameters[1]
            .role,
        ArgumentRole::RegularExpression,
        "abort-current-script.js regex role must match its canonical product variant"
    );
    for removed_alias in [
        "no-setTimeout-if.js",
        "no-requestAnimationFrame-if.js",
        "no-window-open-if.js",
    ] {
        let data = scriptlets()
            .one(removed_alias, ubo)
            .unwrap_or_else(|| panic!("committed uBO alias {removed_alias}"));
        assert!(
            data.metadata.aliases.contains(&removed_alias),
            "{removed_alias}"
        );
    }

    assert!(scriptlets().exists_any("override-property-read"));
    assert!(scriptlets().one("override-property-read", ubo).is_none());
    assert!(!scriptlets().exists("override-property-read", ubo.mask()));
    assert!(scriptlets().one("override-property-read", abp).is_some());
    assert!(scriptlets().get_row("not-a-scriptlet").is_empty());
}

#[test]
fn regex_behavior_catalog_is_exhaustive_and_stage_specific() {
    let registry = PlatformRegistry::builtins();
    for platform in SpecificPlatform::KNOWN_ALL {
        for context in RegexContext::ALL {
            let catalog = built_in_regex_behavior(*platform, *context)
                .expect("every known target and context has an explicit behavior");
            let query = registry
                .concrete_regex_behavior(*platform, *context)
                .expect("registry behavior");
            assert_eq!(catalog.behavior(), query.behavior());
            if !platform.availability().is_available() {
                assert_eq!(
                    query.behavior(),
                    &RegexContextBehavior::Unsupported,
                    "{platform:?} {context:?}"
                );
            }
        }
    }

    let mv3 = registry
        .concrete_regex_behavior(
            SpecificPlatform::AdgExtChromeMv3,
            RegexContext::NetworkPattern,
        )
        .unwrap();
    assert_eq!(
        mv3.behavior()
            .stages()
            .unwrap()
            .iter()
            .map(RegexStageProfile::engine)
            .collect::<Vec<_>>(),
        [RegexEngine::JavaScript, RegexEngine::Re2]
    );
    let wblock = registry
        .concrete_regex_behavior(
            SpecificPlatform::WblockExtSafariMacos,
            RegexContext::NetworkPattern,
        )
        .unwrap();
    assert_eq!(
        wblock
            .behavior()
            .stages()
            .unwrap()
            .iter()
            .map(RegexStageProfile::engine)
            .collect::<Vec<_>>(),
        [RegexEngine::JavaScript, RegexEngine::WebKit]
    );
    assert_eq!(
        wblock
            .behavior()
            .stages()
            .unwrap()
            .iter()
            .map(RegexStageProfile::stage)
            .collect::<Vec<_>>(),
        [
            RegexStage::SourceJavaScript,
            RegexStage::WebKitContentBlocker
        ]
    );
}

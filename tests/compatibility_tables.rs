use std::collections::HashSet;

use adblock_ast::compatibility_tables::{
    ArgumentRole, CompatibilityCategory, CompatibilityMetadata, CompatibilityRow, FeatureSupport,
    GENERATED_AGGREGATE_SHA256, GENERATED_AT_SOURCE_COMMIT, GENERATED_SCHEMA_VERSION,
    GENERATOR_VERSION, GenericPlatform, JsonPathDialect, MODIFIER_ENTRY_COUNT, MODIFIER_ROW_COUNT,
    Platform, PlatformDefinition, PlatformDefinitionError, PlatformGroupDefinition, PlatformMask,
    PlatformQuery, PlatformQueryError, PlatformRegistry, ProvenanceKind, REDIRECT_ENTRY_COUNT,
    REDIRECT_ROW_COUNT, RedirectData, ResourceType, RuleFamily, SCRIPTLET_ENTRY_COUNT,
    SCRIPTLET_ROW_COUNT, SOURCE_ROW_MANIFEST, ScriptletData, SelectorDialect, SpecificPlatform,
    SyntaxFeature, SyntaxFeatureCategory, TrustGatedSyntax, modifiers, normalize_modifier_name,
    normalize_redirect_name, parse_platform_mask, parse_redirect_name, redirects, scriptlets,
};
use adblock_ast::nodes::AdblockProduct;

fn assert_rows_have_manifest_coverage<T: 'static>(rows: &[CompatibilityRow<T>]) {
    for row in rows {
        let source = SOURCE_ROW_MANIFEST
            .iter()
            .find(|source| source.identity == row.identity)
            .expect("every generated row has a complete manifest entry");
        assert_eq!(source.provenance, row.provenance);
        assert_eq!(source.entry_count, row.entries.len());
    }
}

#[test]
fn generated_manifest_has_complete_set_and_provenance_coverage() {
    assert_eq!(GENERATED_SCHEMA_VERSION, 2);
    assert_eq!(GENERATOR_VERSION, 2);
    assert_eq!(
        GENERATED_AT_SOURCE_COMMIT,
        "97adc0ad93458b2723f5badca95458ea99e9664e"
    );
    assert_eq!(
        GENERATED_AGGREGATE_SHA256,
        "9e2cb3d407be610881abaaa83414a1872434b6b9ea72e4adc296b193cb5aa91b"
    );

    let modifier_rows = modifiers().rows();
    let redirect_rows = redirects().rows();
    let scriptlet_rows = scriptlets().rows();
    assert_eq!(modifier_rows.len(), MODIFIER_ROW_COUNT);
    assert_eq!(redirect_rows.len(), REDIRECT_ROW_COUNT);
    assert_eq!(scriptlet_rows.len(), SCRIPTLET_ROW_COUNT);
    assert_eq!(
        (MODIFIER_ROW_COUNT, REDIRECT_ROW_COUNT, SCRIPTLET_ROW_COUNT),
        (58, 53, 89)
    );
    assert_eq!(
        modifier_rows
            .iter()
            .map(|row| row.entries.len())
            .sum::<usize>(),
        MODIFIER_ENTRY_COUNT
    );
    assert_eq!(
        redirect_rows
            .iter()
            .map(|row| row.entries.len())
            .sum::<usize>(),
        REDIRECT_ENTRY_COUNT
    );
    assert_eq!(
        scriptlet_rows
            .iter()
            .map(|row| row.entries.len())
            .sum::<usize>(),
        SCRIPTLET_ENTRY_COUNT
    );
    assert_eq!(
        (
            MODIFIER_ENTRY_COUNT,
            REDIRECT_ENTRY_COUNT,
            SCRIPTLET_ENTRY_COUNT
        ),
        (150, 94, 138)
    );

    assert_eq!(SOURCE_ROW_MANIFEST.len(), 208);
    let manifest_paths: HashSet<_> = SOURCE_ROW_MANIFEST
        .iter()
        .map(|row| row.provenance.path)
        .collect();
    let manifest_identities: HashSet<_> =
        SOURCE_ROW_MANIFEST.iter().map(|row| row.identity).collect();
    assert_eq!(manifest_paths.len(), SOURCE_ROW_MANIFEST.len());
    assert_eq!(manifest_identities.len(), SOURCE_ROW_MANIFEST.len());
    for source in SOURCE_ROW_MANIFEST {
        assert_eq!(source.provenance.repository, "AdguardTeam/tsurlfilter");
        assert_eq!(source.provenance.commit, GENERATED_AT_SOURCE_COMMIT);
        assert_eq!(source.provenance.license, "MIT");
        assert_eq!(source.provenance.blob_sha.len(), 40);
        assert_eq!(source.provenance.kind, ProvenanceKind::CopiedMitData);
    }

    assert_rows_have_manifest_coverage(modifier_rows);
    assert_rows_have_manifest_coverage(redirect_rows);
    assert_rows_have_manifest_coverage(scriptlet_rows);
    assert_eq!(
        SOURCE_ROW_MANIFEST
            .iter()
            .filter(|row| row.provenance.category == CompatibilityCategory::Schema)
            .count(),
        8
    );
    assert_eq!(
        SOURCE_ROW_MANIFEST
            .iter()
            .filter(|row| row.entry_count == 0)
            .count(),
        8
    );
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
        "blank-js:-20"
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
    assert_eq!(
        redirects()
            .one("blank-js", ubo)
            .expect("row alias selects uBO variant")
            .metadata
            .name,
        "noop.js"
    );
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
        ArgumentRole::Value
    );
    assert_eq!(
        scriptlets()
            .one("prevent-fetch", adg)
            .expect("fetch guard")
            .parameters[0]
            .role,
        ArgumentRole::Value
    );

    assert!(scriptlets().exists_any("override-property-read"));
    assert_eq!(
        scriptlets()
            .one("override-property-read", ubo)
            .expect("row name selects uBO variant")
            .metadata
            .name,
        "set-constant.js"
    );
    assert!(!scriptlets().exists("override-property-read", ubo.mask()));
    assert!(scriptlets().one("override-property-read", abp).is_some());
    assert!(scriptlets().get_row("not-a-scriptlet").is_empty());
}

#[test]
fn compatibility_models_are_directly_constructible_and_thread_safe() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<RedirectData>();
    assert_send_sync::<ScriptletData>();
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
            .expect("known non-trusted scriptlet"),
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

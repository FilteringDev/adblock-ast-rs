use std::collections::HashSet;

use adblock_ast::compatibility_tables::{
    ArgumentRole, CompatibilityCategory, CompatibilityMetadata, CompatibilityRecord,
    CompatibilityRow, CompatibilityTable, FeatureSupport, GENERATED_AGGREGATE_SHA256,
    GENERATED_AT_SOURCE_COMMIT, GENERATED_SCHEMA_VERSION, GENERATOR_VERSION, GenericPlatform,
    JsonPathDialect, MODIFIER_ENTRY_COUNT, MODIFIER_ROW_COUNT, Platform, PlatformAvailability,
    PlatformDefinition, PlatformDefinitionError, PlatformDescriptor, PlatformGroup,
    PlatformGroupDefinition, PlatformMask, PlatformQuery, PlatformQueryError,
    PlatformRegexBehavior, PlatformRegistry, ProvenanceKind, REDIRECT_ENTRY_COUNT,
    REDIRECT_ROW_COUNT, RedirectData, RegexContextBehavior, RegexEngine, RegexStage,
    RegexStageProfile, ResourceType, RuleFamily, SCRIPTLET_ENTRY_COUNT, SCRIPTLET_ROW_COUNT,
    SOURCE_ROW_MANIFEST, ScriptletData, SelectorDialect, SpecificPlatform, SyntaxFeature,
    SyntaxFeatureCategory, TrustGatedSyntax, built_in_regex_behavior, modifiers,
    normalize_modifier_name, normalize_redirect_name, parse_platform_mask, parse_redirect_name,
    redirects, scriptlets,
};
use adblock_ast::nodes::{AdblockProduct, AdblockSyntax};
use adblock_ast::regex::{RegexContext, RegexProfile};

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
fn legacy_platform_identity_preserves_every_name_mask_product_and_syntax() {
    use SpecificPlatform as S;

    let expected = [
        (
            S::AdgOsWindows,
            "adg_os_windows",
            1_u32 << 0,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::AdgOsMac,
            "adg_os_mac",
            1_u32 << 1,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::AdgOsAndroid,
            "adg_os_android",
            1_u32 << 2,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::AdgExtChrome,
            "adg_ext_chrome",
            1_u32 << 3,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::AdgExtOpera,
            "adg_ext_opera",
            1_u32 << 4,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::AdgExtEdge,
            "adg_ext_edge",
            1_u32 << 5,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::AdgExtFirefox,
            "adg_ext_firefox",
            1_u32 << 6,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::AdgCbAndroid,
            "adg_cb_android",
            1_u32 << 7,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::AdgCbIos,
            "adg_cb_ios",
            1_u32 << 8,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::AdgCbSafari,
            "adg_cb_safari",
            1_u32 << 9,
            AdblockProduct::AdGuard,
            AdblockSyntax::AdGuard,
        ),
        (
            S::UboExtChrome,
            "ubo_ext_chrome",
            1_u32 << 10,
            AdblockProduct::UBlockOrigin,
            AdblockSyntax::UBlockOrigin,
        ),
        (
            S::UboExtOpera,
            "ubo_ext_opera",
            1_u32 << 11,
            AdblockProduct::UBlockOrigin,
            AdblockSyntax::UBlockOrigin,
        ),
        (
            S::UboExtEdge,
            "ubo_ext_edge",
            1_u32 << 12,
            AdblockProduct::UBlockOrigin,
            AdblockSyntax::UBlockOrigin,
        ),
        (
            S::UboExtFirefox,
            "ubo_ext_firefox",
            1_u32 << 13,
            AdblockProduct::UBlockOrigin,
            AdblockSyntax::UBlockOrigin,
        ),
        (
            S::AbpExtChrome,
            "abp_ext_chrome",
            1_u32 << 14,
            AdblockProduct::AdblockPlus,
            AdblockSyntax::AdblockPlus,
        ),
        (
            S::AbpExtOpera,
            "abp_ext_opera",
            1_u32 << 15,
            AdblockProduct::AdblockPlus,
            AdblockSyntax::AdblockPlus,
        ),
        (
            S::AbpExtEdge,
            "abp_ext_edge",
            1_u32 << 16,
            AdblockProduct::AdblockPlus,
            AdblockSyntax::AdblockPlus,
        ),
        (
            S::AbpExtFirefox,
            "abp_ext_firefox",
            1_u32 << 17,
            AdblockProduct::AdblockPlus,
            AdblockSyntax::AdblockPlus,
        ),
    ];

    assert_eq!(&S::ALL[..S::LEGACY_ALL.len()], S::LEGACY_ALL);
    assert_eq!(S::LEGACY_ALL.len(), 18);
    assert_eq!(
        S::LEGACY_ALL.to_vec(),
        expected
            .iter()
            .map(|(platform, _, _, _, _)| *platform)
            .collect::<Vec<_>>()
    );

    for (index, (platform, name, bits, product, output_syntax)) in expected.into_iter().enumerate()
    {
        let descriptor = platform.descriptor();
        let mask = PlatformMask::new(bits).expect("legacy one-bit mask");

        assert_eq!(platform, S::LEGACY_ALL[index]);
        assert_eq!(platform.as_str(), name);
        assert_eq!(S::from_name(name), Some(platform));
        assert_eq!(
            S::from_name(&format!("  {}  ", name.to_ascii_uppercase())),
            Some(platform)
        );
        assert_eq!(platform.mask(), mask);
        assert_eq!(platform.mask().bits(), bits);
        assert_eq!(platform as u32, bits);
        assert_eq!(platform.legacy_base(), platform);
        assert_eq!(platform.product(), product);
        assert_eq!(platform.availability(), PlatformAvailability::Available);
        assert_eq!(platform.output_syntax(), output_syntax);
        assert_eq!(
            platform.accepted_syntaxes(),
            &[AdblockSyntax::Common, output_syntax]
        );

        assert_eq!(descriptor.platform(), platform);
        assert_eq!(descriptor.name(), name);
        assert_eq!(descriptor.product(), product);
        assert_eq!(descriptor.legacy_base(), platform);
        assert_eq!(descriptor.legacy_mask(), mask);
        assert_eq!(descriptor.availability(), PlatformAvailability::Available);
        assert_eq!(
            descriptor.accepted_syntaxes(),
            &[AdblockSyntax::Common, output_syntax]
        );
        assert_eq!(descriptor.output_syntax(), output_syntax);
        assert_eq!(
            descriptor.supports_domain_regex(),
            matches!(
                platform,
                S::AdgOsWindows
                    | S::AdgOsMac
                    | S::AdgOsAndroid
                    | S::AdgExtChrome
                    | S::AdgExtOpera
                    | S::AdgExtEdge
                    | S::AdgExtFirefox
                    | S::UboExtChrome
                    | S::UboExtOpera
                    | S::UboExtEdge
                    | S::UboExtFirefox
            )
        );
        assert!(descriptor.accepts_syntax(AdblockSyntax::Common));
        assert!(descriptor.accepts_syntax(output_syntax));
        for syntax in [
            AdblockSyntax::AdGuard,
            AdblockSyntax::UBlockOrigin,
            AdblockSyntax::AdblockPlus,
        ] {
            assert_eq!(descriptor.accepts_syntax(syntax), syntax == output_syntax);
        }

        assert_eq!(mask.specific_platforms().collect::<Vec<_>>(), [platform]);
        assert_eq!(Platform::from(platform).specific(), Some(platform));
        assert_eq!(Platform::from(platform).as_str(), name);
        assert_eq!(Platform::from(platform).product(), Some(product));
    }

    assert!(PlatformAvailability::Available.is_available());
    assert!(!PlatformAvailability::Available.is_reserved());
    assert!(PlatformAvailability::Reserved.is_reserved());
    assert_eq!(
        GenericPlatform::Any
            .mask()
            .specific_platforms()
            .collect::<Vec<_>>(),
        S::LEGACY_ALL
    );
}

#[test]
fn runtime_platform_catalog_preserves_identity_and_availability() {
    use SpecificPlatform as S;

    let expected = [
        (
            S::AdgExtChromeMv3,
            "adg_ext_chrome_mv3",
            AdblockProduct::AdGuard,
            PlatformAvailability::Available,
            S::AdgExtChrome,
            AdblockSyntax::AdGuard,
            false,
        ),
        (
            S::AdgExtOperaMv3,
            "adg_ext_opera_mv3",
            AdblockProduct::AdGuard,
            PlatformAvailability::Available,
            S::AdgExtOpera,
            AdblockSyntax::AdGuard,
            false,
        ),
        (
            S::AdgExtEdgeMv3,
            "adg_ext_edge_mv3",
            AdblockProduct::AdGuard,
            PlatformAvailability::Available,
            S::AdgExtEdge,
            AdblockSyntax::AdGuard,
            false,
        ),
        (
            S::AdgExtFirefoxMv3,
            "adg_ext_firefox_mv3",
            AdblockProduct::AdGuard,
            PlatformAvailability::Unavailable,
            S::AdgExtFirefox,
            AdblockSyntax::AdGuard,
            false,
        ),
        (
            S::UboExtChromeMv3,
            "ubo_ext_chrome_mv3",
            AdblockProduct::UBlockOrigin,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            false,
        ),
        (
            S::UboExtOperaMv3,
            "ubo_ext_opera_mv3",
            AdblockProduct::UBlockOrigin,
            PlatformAvailability::Available,
            S::UboExtOpera,
            AdblockSyntax::UBlockOrigin,
            false,
        ),
        (
            S::UboExtEdgeMv3,
            "ubo_ext_edge_mv3",
            AdblockProduct::UBlockOrigin,
            PlatformAvailability::Available,
            S::UboExtEdge,
            AdblockSyntax::UBlockOrigin,
            false,
        ),
        (
            S::UboExtFirefoxMv3,
            "ubo_ext_firefox_mv3",
            AdblockProduct::UBlockOrigin,
            PlatformAvailability::Available,
            S::UboExtFirefox,
            AdblockSyntax::UBlockOrigin,
            false,
        ),
        (
            S::UboExtSafariMv3,
            "ubo_ext_safari_mv3",
            AdblockProduct::UBlockOrigin,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            false,
        ),
        (
            S::AbpExtChromeMv3,
            "abp_ext_chrome_mv3",
            AdblockProduct::AdblockPlus,
            PlatformAvailability::Available,
            S::AbpExtChrome,
            AdblockSyntax::AdblockPlus,
            false,
        ),
        (
            S::AbpExtOperaMv3,
            "abp_ext_opera_mv3",
            AdblockProduct::AdblockPlus,
            PlatformAvailability::Available,
            S::AbpExtOpera,
            AdblockSyntax::AdblockPlus,
            false,
        ),
        (
            S::AbpExtEdgeMv3,
            "abp_ext_edge_mv3",
            AdblockProduct::AdblockPlus,
            PlatformAvailability::Available,
            S::AbpExtEdge,
            AdblockSyntax::AdblockPlus,
            false,
        ),
        (
            S::AbpExtFirefoxMv3,
            "abp_ext_firefox_mv3",
            AdblockProduct::AdblockPlus,
            PlatformAvailability::Unavailable,
            S::AbpExtFirefox,
            AdblockSyntax::AdblockPlus,
            false,
        ),
        (
            S::WblockCbMacos,
            "wblock_cb_macos",
            AdblockProduct::WBlock,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            true,
        ),
        (
            S::WblockCbIos,
            "wblock_cb_ios",
            AdblockProduct::WBlock,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            true,
        ),
        (
            S::WblockCbIpados,
            "wblock_cb_ipados",
            AdblockProduct::WBlock,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            true,
        ),
        (
            S::WblockCbVisionos,
            "wblock_cb_visionos",
            AdblockProduct::WBlock,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            true,
        ),
        (
            S::WblockExtSafariMacos,
            "wblock_ext_safari_macos",
            AdblockProduct::WBlock,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            true,
        ),
        (
            S::WblockExtSafariIos,
            "wblock_ext_safari_ios",
            AdblockProduct::WBlock,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            true,
        ),
        (
            S::WblockExtSafariIpados,
            "wblock_ext_safari_ipados",
            AdblockProduct::WBlock,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            true,
        ),
        (
            S::WblockExtSafariVisionos,
            "wblock_ext_safari_visionos",
            AdblockProduct::WBlock,
            PlatformAvailability::Available,
            S::UboExtChrome,
            AdblockSyntax::UBlockOrigin,
            true,
        ),
    ];

    assert_eq!(S::KNOWN_ALL.len(), 39);
    assert_eq!(S::ALL.len(), 37);
    assert_eq!(
        S::KNOWN_ALL,
        S::LEGACY_ALL
            .iter()
            .chain(expected.iter().map(|(platform, ..)| platform))
            .copied()
            .collect::<Vec<_>>()
    );
    assert_eq!(
        S::ALL,
        S::KNOWN_ALL
            .iter()
            .copied()
            .filter(|platform| platform.availability().is_available())
            .collect::<Vec<_>>()
    );

    for (platform, name, product, availability, legacy_base, output_syntax, regex) in expected {
        let descriptor = platform.descriptor();
        assert_eq!(platform.as_str(), name);
        assert_eq!(S::from_name(name), Some(platform));
        assert_eq!(
            Platform::from_name(&name.to_ascii_uppercase()),
            Some(Platform::from(platform))
        );
        assert_eq!(platform.product(), product);
        assert_eq!(platform.availability(), availability);
        assert_eq!(platform.legacy_base(), legacy_base);
        assert_eq!(platform.mask(), legacy_base.mask());
        assert_eq!(platform.output_syntax(), output_syntax);
        assert_eq!(descriptor.platform(), platform);
        assert_eq!(descriptor.name(), name);
        assert_eq!(descriptor.legacy_base(), legacy_base);
        assert_eq!(descriptor.legacy_mask(), legacy_base.mask());
        assert_eq!(descriptor.product(), product);
        assert_eq!(descriptor.availability(), availability);
        assert_eq!(descriptor.output_syntax(), output_syntax);
        assert_eq!(descriptor.supports_domain_regex(), regex);
        assert!(descriptor.accepts_syntax(AdblockSyntax::Common));
        for syntax in [
            AdblockSyntax::AdGuard,
            AdblockSyntax::UBlockOrigin,
            AdblockSyntax::AdblockPlus,
        ] {
            assert_eq!(
                descriptor.accepts_syntax(syntax),
                product == AdblockProduct::WBlock || syntax == output_syntax
            );
        }
        assert_eq!(Platform::from(platform).product(), Some(product));
        assert_eq!(Platform::from(platform).availability(), Some(availability));
    }

    assert!(PlatformAvailability::Unavailable.is_unavailable());
    assert!(!PlatformAvailability::Unavailable.is_available());
    assert!(!PlatformAvailability::Unavailable.is_reserved());
}

#[test]
fn runtime_groups_have_exact_descriptor_expansions_and_availability() {
    use PlatformGroup as G;
    use SpecificPlatform as S;

    let expected = [
        (
            G::AdgExtChromiumMv3,
            "adg_ext_chromium_mv3",
            vec![S::AdgExtChromeMv3, S::AdgExtOperaMv3, S::AdgExtEdgeMv3],
            Some(AdblockProduct::AdGuard),
        ),
        (
            G::AdgExtMv3,
            "adg_ext_mv3",
            vec![S::AdgExtChromeMv3, S::AdgExtOperaMv3, S::AdgExtEdgeMv3],
            Some(AdblockProduct::AdGuard),
        ),
        (
            G::UboExtChromiumMv3,
            "ubo_ext_chromium_mv3",
            vec![S::UboExtChromeMv3, S::UboExtOperaMv3, S::UboExtEdgeMv3],
            Some(AdblockProduct::UBlockOrigin),
        ),
        (
            G::UboExtMv3,
            "ubo_ext_mv3",
            vec![
                S::UboExtChromeMv3,
                S::UboExtOperaMv3,
                S::UboExtEdgeMv3,
                S::UboExtFirefoxMv3,
                S::UboExtSafariMv3,
            ],
            Some(AdblockProduct::UBlockOrigin),
        ),
        (
            G::AbpExtChromiumMv3,
            "abp_ext_chromium_mv3",
            vec![S::AbpExtChromeMv3, S::AbpExtOperaMv3, S::AbpExtEdgeMv3],
            Some(AdblockProduct::AdblockPlus),
        ),
        (
            G::AbpExtMv3,
            "abp_ext_mv3",
            vec![S::AbpExtChromeMv3, S::AbpExtOperaMv3, S::AbpExtEdgeMv3],
            Some(AdblockProduct::AdblockPlus),
        ),
        (
            G::AbpExtCurrent,
            "abp_ext_current",
            vec![
                S::AbpExtChromeMv3,
                S::AbpExtOperaMv3,
                S::AbpExtEdgeMv3,
                S::AbpExtFirefox,
            ],
            Some(AdblockProduct::AdblockPlus),
        ),
        (
            G::WblockCbAny,
            "wblock_cb_any",
            vec![
                S::WblockCbMacos,
                S::WblockCbIos,
                S::WblockCbIpados,
                S::WblockCbVisionos,
            ],
            Some(AdblockProduct::WBlock),
        ),
        (
            G::WblockExtSafariAny,
            "wblock_ext_safari_any",
            vec![
                S::WblockExtSafariMacos,
                S::WblockExtSafariIos,
                S::WblockExtSafariIpados,
                S::WblockExtSafariVisionos,
            ],
            Some(AdblockProduct::WBlock),
        ),
        (
            G::WblockAny,
            "wblock_any",
            vec![
                S::WblockCbMacos,
                S::WblockCbIos,
                S::WblockCbIpados,
                S::WblockCbVisionos,
                S::WblockExtSafariMacos,
                S::WblockExtSafariIos,
                S::WblockExtSafariIpados,
                S::WblockExtSafariVisionos,
            ],
            Some(AdblockProduct::WBlock),
        ),
        (
            G::Mv3Any,
            "mv3_any",
            vec![
                S::AdgExtChromeMv3,
                S::AdgExtOperaMv3,
                S::AdgExtEdgeMv3,
                S::UboExtChromeMv3,
                S::UboExtOperaMv3,
                S::UboExtEdgeMv3,
                S::UboExtFirefoxMv3,
                S::UboExtSafariMv3,
                S::AbpExtChromeMv3,
                S::AbpExtOperaMv3,
                S::AbpExtEdgeMv3,
            ],
            None,
        ),
        (
            G::AllAvailableBuiltins,
            "all_available_builtins",
            S::ALL.to_vec(),
            None,
        ),
        (
            G::AllKnownBuiltins,
            "all_known_builtins",
            S::KNOWN_ALL.to_vec(),
            None,
        ),
    ];

    let registry = PlatformRegistry::builtins();
    for (group, name, members, product) in expected {
        assert_eq!(group.as_str(), name);
        assert_eq!(group.product(), product);
        assert_eq!(
            G::from_name(&name.to_ascii_uppercase()),
            Some(group.clone())
        );
        assert_eq!(group.specific_platforms(), Some(members.clone()));
        assert_eq!(
            registry
                .concrete_platforms(group.clone())
                .expect("catalog group")
                .into_iter()
                .map(|platform| platform.specific().expect("built-in member"))
                .collect::<Vec<_>>(),
            members
        );
        if group != G::AllKnownBuiltins {
            assert!(
                group
                    .specific_platforms()
                    .expect("members")
                    .iter()
                    .all(|platform| platform.availability().is_available())
            );
        }
    }

    assert_eq!(G::ALL.len(), GenericPlatform::ALL.len() + 13);
    assert_eq!(
        registry
            .concrete_platforms(G::Any)
            .expect("legacy any")
            .into_iter()
            .map(|platform| platform.specific())
            .collect::<Vec<_>>(),
        S::LEGACY_ALL.iter().copied().map(Some).collect::<Vec<_>>()
    );
}

#[test]
fn legacy_generic_platforms_preserve_all_expansions_and_ordering() {
    use GenericPlatform as G;
    use SpecificPlatform as S;

    let expected: [(
        GenericPlatform,
        &str,
        &[SpecificPlatform],
        Option<AdblockProduct>,
    ); 12] = [
        (
            G::AdgOsAny,
            "adg_os_any",
            &[S::AdgOsWindows, S::AdgOsMac, S::AdgOsAndroid],
            Some(AdblockProduct::AdGuard),
        ),
        (
            G::AdgSafariAny,
            "adg_safari_any",
            &[S::AdgCbIos, S::AdgCbSafari],
            Some(AdblockProduct::AdGuard),
        ),
        (
            G::AdgExtChromium,
            "adg_ext_chromium",
            &[S::AdgExtChrome, S::AdgExtOpera, S::AdgExtEdge],
            Some(AdblockProduct::AdGuard),
        ),
        (
            G::AdgExtAny,
            "adg_ext_any",
            &[
                S::AdgExtChrome,
                S::AdgExtOpera,
                S::AdgExtEdge,
                S::AdgExtFirefox,
            ],
            Some(AdblockProduct::AdGuard),
        ),
        (
            G::AdgAny,
            "adg_any",
            &[
                S::AdgOsWindows,
                S::AdgOsMac,
                S::AdgOsAndroid,
                S::AdgExtChrome,
                S::AdgExtOpera,
                S::AdgExtEdge,
                S::AdgExtFirefox,
                S::AdgCbAndroid,
                S::AdgCbIos,
                S::AdgCbSafari,
            ],
            Some(AdblockProduct::AdGuard),
        ),
        (
            G::UboExtChromium,
            "ubo_ext_chromium",
            &[S::UboExtChrome, S::UboExtOpera, S::UboExtEdge],
            Some(AdblockProduct::UBlockOrigin),
        ),
        (
            G::UboExtAny,
            "ubo_ext_any",
            &[
                S::UboExtChrome,
                S::UboExtOpera,
                S::UboExtEdge,
                S::UboExtFirefox,
            ],
            Some(AdblockProduct::UBlockOrigin),
        ),
        (
            G::UboAny,
            "ubo_any",
            &[
                S::UboExtChrome,
                S::UboExtOpera,
                S::UboExtEdge,
                S::UboExtFirefox,
            ],
            Some(AdblockProduct::UBlockOrigin),
        ),
        (
            G::AbpExtChromium,
            "abp_ext_chromium",
            &[S::AbpExtChrome, S::AbpExtOpera, S::AbpExtEdge],
            Some(AdblockProduct::AdblockPlus),
        ),
        (
            G::AbpExtAny,
            "abp_ext_any",
            &[
                S::AbpExtChrome,
                S::AbpExtOpera,
                S::AbpExtEdge,
                S::AbpExtFirefox,
            ],
            Some(AdblockProduct::AdblockPlus),
        ),
        (
            G::AbpAny,
            "abp_any",
            &[
                S::AbpExtChrome,
                S::AbpExtOpera,
                S::AbpExtEdge,
                S::AbpExtFirefox,
            ],
            Some(AdblockProduct::AdblockPlus),
        ),
        (G::Any, "any", S::LEGACY_ALL, None),
    ];

    let registry = PlatformRegistry::builtins();
    assert_eq!(
        G::ALL,
        expected
            .iter()
            .map(|(group, _, _, _)| *group)
            .collect::<Vec<_>>()
    );
    for (group, name, members, product) in expected {
        let expected_bits = members
            .iter()
            .fold(0_u32, |bits, platform| bits | platform.mask().bits());
        assert_eq!(group.as_str(), name);
        assert_eq!(G::from_name(name), Some(group));
        assert_eq!(G::from_name(&name.to_ascii_uppercase()), Some(group));
        assert_eq!(group.mask().bits(), expected_bits);
        assert_eq!(group.product(), product);
        assert_eq!(
            group.mask().specific_platforms().collect::<Vec<_>>(),
            members
        );
        assert_eq!(parse_platform_mask(name), Some(group.mask()));
        assert_eq!(
            registry
                .concrete_platforms(group)
                .expect("built-in group")
                .iter()
                .map(Platform::specific)
                .collect::<Vec<_>>(),
            members.iter().copied().map(Some).collect::<Vec<_>>()
        );
    }

    assert_eq!(
        (G::AdgAny | G::UboAny | S::AbpExtChrome)
            .specific_platforms()
            .collect::<Vec<_>>(),
        [
            S::AdgOsWindows,
            S::AdgOsMac,
            S::AdgOsAndroid,
            S::AdgExtChrome,
            S::AdgExtOpera,
            S::AdgExtEdge,
            S::AdgExtFirefox,
            S::AdgCbAndroid,
            S::AdgCbIos,
            S::AdgCbSafari,
            S::UboExtChrome,
            S::UboExtOpera,
            S::UboExtEdge,
            S::UboExtFirefox,
            S::AbpExtChrome,
        ]
    );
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
    for (name, parameter) in [
        ("abort-current-script.js", 1),
        ("no-setTimeout-if.js", 0),
        ("no-requestAnimationFrame-if.js", 0),
        ("no-window-open-if.js", 0),
    ] {
        assert_eq!(
            scriptlets()
                .one(name, ubo)
                .unwrap_or_else(|| panic!("known uBO variant {name}"))
                .parameters[parameter]
                .role,
            ArgumentRole::RegularExpression,
            "{name} regex role must match its canonical product variant"
        );
    }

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
        [RegexEngine::Rust, RegexEngine::WebKit]
    );
    assert_eq!(
        wblock
            .behavior()
            .stages()
            .unwrap()
            .iter()
            .map(RegexStageProfile::stage)
            .collect::<Vec<_>>(),
        [RegexStage::RuntimeRust, RegexStage::WebKitContentBlocker]
    );
}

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

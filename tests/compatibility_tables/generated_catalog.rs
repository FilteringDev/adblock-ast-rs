use super::*;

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
    assert_eq!(GENERATED_SCHEMA_VERSION, 6);
    assert_eq!(GENERATOR_VERSION, 6);
    assert_eq!(
        GENERATED_AT_SOURCE_COMMIT,
        "0df6bfec6a1321499de025486a16851a90a59fe3"
    );
    assert_eq!(
        GENERATED_AGGREGATE_SHA256,
        "802783cb0d3998e0d9b881b6322e42731bc389b48e42aaf320bb31afe612ee21"
    );

    let modifier_rows = modifiers().rows();
    let redirect_rows = redirects().rows();
    let scriptlet_rows = scriptlets().rows();
    assert_eq!(modifier_rows.len(), MODIFIER_ROW_COUNT);
    assert_eq!(redirect_rows.len(), REDIRECT_ROW_COUNT);
    assert_eq!(scriptlet_rows.len(), SCRIPTLET_ROW_COUNT);
    assert_eq!(
        (MODIFIER_ROW_COUNT, REDIRECT_ROW_COUNT, SCRIPTLET_ROW_COUNT),
        (58, 65, 93)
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
        (150, 107, 142)
    );

    assert_eq!(SOURCE_ROW_MANIFEST.len(), 264);
    let manifest_paths: HashSet<_> = SOURCE_ROW_MANIFEST
        .iter()
        .map(|row| row.provenance.path)
        .collect();
    let manifest_identities: HashSet<_> =
        SOURCE_ROW_MANIFEST.iter().map(|row| row.identity).collect();
    assert_eq!(manifest_paths.len(), 234);
    assert_eq!(manifest_identities.len(), SOURCE_ROW_MANIFEST.len());
    for source in SOURCE_ROW_MANIFEST {
        assert_eq!(source.provenance.blob_sha.len(), 40);
        match source.provenance.repository {
            "AdguardTeam/tsurlfilter" => {
                assert_eq!(source.provenance.commit, GENERATED_AT_SOURCE_COMMIT);
                assert_eq!(source.provenance.license, "MIT");
                assert_eq!(source.provenance.kind, ProvenanceKind::CopiedMitData);
            }
            "gorhill/uBlock" => {
                assert_eq!(
                    source.provenance.commit,
                    "092e026a64b2e35afddd4c44bb02c65800e242b7"
                );
                assert_eq!(source.provenance.license, "GPL-3.0");
                assert_eq!(
                    source.provenance.kind,
                    ProvenanceKind::IndependentlyAuthoredFactualMetadata
                );
            }
            "brave/adblock-resources" => {
                assert_eq!(
                    source.provenance.commit,
                    "70528df4d81c381d5b8073eabe52f3a9ef64489c"
                );
                assert_eq!(source.provenance.license, "MPL-2.0");
                assert_eq!(
                    source.provenance.kind,
                    ProvenanceKind::IndependentlyAuthoredFactualMetadata
                );
            }
            "AdguardTeam/Scriptlets" => {
                assert_eq!(
                    source.provenance.commit,
                    "f7bbcc42553d8398e6a8780ef885848172f70dd5"
                );
                assert_eq!(source.provenance.license, "GPL-3.0");
                assert_eq!(
                    source.provenance.kind,
                    ProvenanceKind::IndependentlyAuthoredFactualMetadata
                );
            }
            "brave/adblock-rust"
            | "mozilla-firefox/firefox"
            | "0xCUB3/wBlock"
            | "uBlockOrigin/uBOL-home" => {
                assert_eq!(
                    source.provenance.kind,
                    ProvenanceKind::IndependentlyAuthoredFactualMetadata
                );
            }
            repository => panic!("unexpected compatibility source {repository}"),
        }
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
    let brave = SOURCE_ROW_MANIFEST
        .iter()
        .find(|source| source.identity == "consumer/brave/adblock-resources")
        .expect("pinned Brave consumer resource manifest");
    assert_eq!(brave.entry_count, 63);
    assert_eq!(brave.provenance.path, "metadata.json");
    assert_eq!(brave.provenance.category, CompatibilityCategory::Redirect);
    let brave_scriptlets = SOURCE_ROW_MANIFEST
        .iter()
        .find(|source| source.identity == "consumer/brave/adblock-scriptlets")
        .expect("pinned Brave consumer scriptlet manifest");
    assert_eq!(brave_scriptlets.entry_count, 63);
    assert_eq!(brave_scriptlets.provenance.path, "metadata.json");
    assert_eq!(
        brave_scriptlets.provenance.category,
        CompatibilityCategory::Scriptlet
    );
    let limited_values = SOURCE_ROW_MANIFEST
        .iter()
        .find(|source| source.identity == "scriptlet-values/adguard-limited-values")
        .expect("pinned AdGuard limited-value manifest");
    assert_eq!(limited_values.entry_count, 1);
    assert_eq!(
        limited_values.provenance.path,
        "src/helpers/limited-value-utils.ts"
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

    assert_eq!(S::KNOWN_ALL.len(), 48);
    assert_eq!(S::ALL.len(), 46);
    assert_eq!(
        &S::KNOWN_ALL[..S::LEGACY_ALL.len() + expected.len()],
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

    assert_eq!(G::ALL.len(), GenericPlatform::ALL.len() + 18);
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

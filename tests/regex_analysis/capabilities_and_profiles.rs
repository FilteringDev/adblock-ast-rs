use super::*;

#[test]
fn orders_issues_and_capabilities_deterministically() {
    let source = "/)(?<x>a)(?<x>b)/gig";
    let first = analyze(source, RegexProfile::ecmascript_legacy());
    let second = analyze(source, RegexProfile::ecmascript_legacy());
    assert_eq!(first, second);

    let issue_spans: Vec<_> = first
        .issues()
        .iter()
        .map(|issue| (issue.span().start(), issue.span().end()))
        .collect();
    assert!(issue_spans.windows(2).all(|pair| pair[0] <= pair[1]));
    let capability_spans: Vec<_> = first
        .capabilities()
        .iter()
        .map(|usage| (usage.span().start(), usage.span().end()))
        .collect();
    assert!(capability_spans.windows(2).all(|pair| pair[0] <= pair[1]));
}

#[test]
fn supports_independent_custom_profile_configuration() {
    let profile = RegexProfile::new(RegexDialect::Re2)
        .with_allowed_flags("x")
        .with_allowed_inline_flags("i")
        .with_duplicate_group_name_policy(RegexDuplicateGroupPolicy::Allowed)
        .with_capability_support(
            RegexCapability::Alternation,
            CapabilitySupport::NotApplicable,
        );
    assert_eq!(profile.allowed_flags(), "x");
    assert_eq!(profile.allowed_inline_flags(), "i");
    assert_eq!(
        profile.capability_support(RegexCapability::Alternation),
        CapabilitySupport::NotApplicable
    );
    assert!(profile.duplicate_group_name_policy() == RegexDuplicateGroupPolicy::Allowed);
}

#[test]
fn exposes_the_observed_procedural_selector_flags() {
    let profile = RegexProfile::procedural_selector();
    assert_eq!(profile.allowed_flags(), "imu");
    assert_eq!(profile.allowed_inline_flags(), "ims");
    assert!(
        analyze("/a/imu", profile.clone())
            .issues()
            .iter()
            .all(|issue| { issue.kind() != RegexIssueKind::InvalidFlag })
    );
    assert!(["/a/g", "/(?u:a)/"].iter().any(|source| {
        analyze(source, profile.clone())
            .issues()
            .iter()
            .any(|issue| issue.kind() == RegexIssueKind::InvalidFlag)
    }));
    assert!(analyze("/(?s:a)/", profile).is_supported());
}

#[test]
fn preserves_generic_word_boundary_support() {
    for profile in [
        RegexProfile::ecmascript_legacy(),
        RegexProfile::re2(),
        RegexProfile::rust(),
    ] {
        for source in [r"/\bword\b/", r"/\Bword\B/"] {
            assert!(
                analyze(source, profile.clone()).is_supported(),
                "{source}: {:?}",
                analyze(source, profile.clone()).issues()
            );
        }
    }
}

#[test]
fn public_capability_facts_match_analyzer_policies() {
    let legacy = RegexProfile::ecmascript_legacy();
    assert_eq!(
        legacy.capability_support(RegexCapability::AnchorEscape),
        CapabilitySupport::Unsupported
    );
    assert_eq!(
        legacy.capability_support(RegexCapability::IdentityEscape),
        CapabilitySupport::Supported
    );
    assert_eq!(
        legacy.capability_support(RegexCapability::AmbiguousBraceQuantifier),
        CapabilitySupport::NotApplicable
    );

    let unicode = RegexProfile::ecmascript_unicode();
    assert_eq!(
        unicode.capability_support(RegexCapability::IdentityEscape),
        CapabilitySupport::Unsupported
    );
    assert_eq!(
        unicode.capability_support(RegexCapability::AmbiguousBraceQuantifier),
        CapabilitySupport::Unsupported
    );
    assert_eq!(
        RegexProfile::webkit().capability_support(RegexCapability::AmbiguousBraceQuantifier),
        CapabilitySupport::Unknown
    );
}

#[test]
fn malformed_non_ascii_escapes_never_produce_invalid_utf8_spans() {
    for source in [
        r"/\x中/",
        r"/\x🙂a/",
        r"/\u中/",
        r"/\u{中}/",
        r"/\p{中}/",
        r"/\k<中>/",
        r"/(?P=中)/",
        r"/\123456789012345678901234中/",
    ] {
        for profile in [
            RegexProfile::ecmascript_legacy(),
            RegexProfile::ecmascript_unicode(),
            RegexProfile::re2(),
        ] {
            let analysis = analyze(source, profile);
            assert!(
                analysis
                    .issues()
                    .iter()
                    .all(|issue| source.is_char_boundary(issue.span().start())
                        && source.is_char_boundary(issue.span().end())),
                "{source}: {:?}",
                analysis.issues()
            );
            assert!(
                analysis
                    .capabilities()
                    .iter()
                    .all(|usage| source.is_char_boundary(usage.span().start())
                        && source.is_char_boundary(usage.span().end())),
                "{source}: {:?}",
                analysis.capabilities()
            );
        }
    }
}

#[test]
fn applies_literal_unicode_flags_to_braces_and_identity_escapes() {
    let strict_sources = [
        r"/a{,}/u",
        r"/a{,}/v",
        r"/a{,}/uv",
        r"/a{x}/u",
        r"/a{,x}/u",
        r"/a{/u",
    ];
    for source in strict_sources {
        let analysis = analyze(source, RegexProfile::ecmascript_legacy());
        assert!(!analysis.is_supported(), "{source}");
        assert!(
            issue_kinds(&analysis).iter().any(|kind| matches!(
                kind,
                RegexIssueKind::AmbiguousQuantifier | RegexIssueKind::MalformedQuantifier
            )),
            "{source}: {:?}",
            analysis.issues()
        );
    }

    assert!(analyze(r"/\q/", RegexProfile::ecmascript_legacy()).is_supported());
    for source in [r"/\q/u", r"/\q/v"] {
        let analysis = analyze(source, RegexProfile::ecmascript_legacy());
        assert!(
            analysis
                .capabilities()
                .iter()
                .any(
                    |usage| usage.capability() == RegexCapability::IdentityEscape
                        && usage.support() == CapabilitySupport::Unsupported
                ),
            "{source}: {:?}",
            analysis.capabilities()
        );
        assert!(!analysis.is_supported());
    }

    for flags in ["d", "g", "i", "m", "s", "u", "y"] {
        assert!(
            analyze(&format!("/a/{flags}"), RegexProfile::ecmascript_legacy())
                .issues()
                .iter()
                .all(|issue| issue.kind() != RegexIssueKind::InvalidFlag),
            "{flags}"
        );
    }
    for flags in ["d", "g", "i", "m", "s", "u", "v", "y"] {
        assert!(
            analyze(&format!("/a/{flags}"), RegexProfile::ecmascript_unicode())
                .issues()
                .iter()
                .all(|issue| issue.kind() != RegexIssueKind::InvalidFlag),
            "{flags}"
        );
    }
}

#[test]
fn rejects_descending_ascii_ranges_and_leaves_deep_cases_unknown() {
    let malformed = analyze("/[z-a]/", RegexProfile::ecmascript_unicode());
    assert!(!malformed.is_supported());
    assert!(issue_kinds(&malformed).contains(&RegexIssueKind::MalformedClassRange));

    let valid_ascii = analyze("/[a-z]/", RegexProfile::ecmascript_unicode());
    assert!(valid_ascii.is_supported());
    let left_to_right = analyze("/[a-z-A-Z]/", RegexProfile::ecmascript_unicode());
    assert!(left_to_right.is_supported(), "{:?}", left_to_right.issues());
    assert_eq!(
        left_to_right
            .capabilities()
            .iter()
            .filter(|usage| usage.capability() == RegexCapability::CharacterClassRange)
            .count(),
        2
    );

    for source in ["/[λ-ω]/", r"/[\u{61}-z]/"] {
        let analysis = analyze(source, RegexProfile::ecmascript_unicode());
        assert!(!analysis.is_supported(), "{source}");
        assert!(
            analysis
                .capabilities()
                .iter()
                .any(
                    |usage| usage.capability() == RegexCapability::CharacterClassRange
                        && usage.support() == CapabilitySupport::Unknown
                ),
            "{source}: {:?}",
            analysis.capabilities()
        );
    }

    let property = analyze(r"/\p{Letter}/u", RegexProfile::ecmascript_legacy());
    assert!(!property.is_supported());
    assert!(
        property
            .capabilities()
            .iter()
            .any(
                |usage| usage.capability() == RegexCapability::UnicodePropertyEscape
                    && usage.support() == CapabilitySupport::Unknown
            )
    );
    assert!(!analyze(r"/\p{!}/u", RegexProfile::ecmascript_legacy()).is_supported());
}

#[test]
fn rejects_out_of_range_unicode_code_points() {
    for source in [r"/\u{110000}/u", r"/\u{0000000}/u", r"/\u{}/u"] {
        let analysis = analyze(source, RegexProfile::ecmascript_legacy());
        assert!(!analysis.is_supported(), "{source}");
        assert!(
            issue_kinds(&analysis).contains(&RegexIssueKind::UnsupportedEscape),
            "{source}: {:?}",
            analysis.issues()
        );
    }
}

#[test]
fn classifies_named_captures_and_unresolved_references_conservatively() {
    for source in [r"/(?<$name>a)/", r"/(?<name>a)/"] {
        assert!(
            analyze(source, RegexProfile::ecmascript_legacy()).is_supported(),
            "{source}"
        );
    }
    for profile in [
        RegexProfile::re2(),
        RegexProfile::go(),
        RegexProfile::rust(),
    ] {
        assert!(analyze(r"/(?<name>a)/", profile).is_supported());
    }

    for source in [r"/(?<\u0061>a)/", r"/(?<naïve>a)/"] {
        let analysis = analyze(source, RegexProfile::ecmascript_legacy());
        assert!(!analysis.is_supported(), "{source}");
        assert!(
            analysis
                .capabilities()
                .iter()
                .any(
                    |usage| usage.capability() == RegexCapability::EcmaScriptNamedCapture
                        && usage.support() == CapabilitySupport::Unknown
                ),
            "{source}: {:?}",
            analysis.capabilities()
        );
    }

    for (source, capability) in [
        (r"/\1(a)/", RegexCapability::NumericBackreference),
        (r"/\k<missing>/", RegexCapability::NamedBackreference),
    ] {
        let analysis = analyze(source, RegexProfile::ecmascript_legacy());
        assert!(!analysis.is_supported(), "{source}");
        assert!(
            analysis
                .capabilities()
                .iter()
                .any(|usage| usage.capability() == capability
                    && usage.support() == CapabilitySupport::Unknown),
            "{source}: {:?}",
            analysis.capabilities()
        );
    }
}

#[test]
fn rejects_lookaround_quantification() {
    for source in [r"/(?=a)*/", r"/(?!a)+/", r"/(?<=a)?/", r"/(?<!a){2}/"] {
        let analysis = analyze(source, RegexProfile::ecmascript_legacy());
        assert!(!analysis.is_supported(), "{source}");
        assert!(
            issue_kinds(&analysis).contains(&RegexIssueKind::MalformedQuantifier),
            "{source}: {:?}",
            analysis.issues()
        );
    }
}

#[test]
fn classifies_replacement_captures_against_pattern_captures() {
    let no_capture = analyze_regex(
        "/a/$1${name}$<name>/g",
        RegexContext::ReplaceValue,
        RegexProfile::ecmascript_legacy(),
    );
    assert!(
        no_capture
            .capabilities()
            .iter()
            .filter(|usage| usage.capability() == RegexCapability::ReplacementCapture)
            .all(|usage| usage.support() == CapabilitySupport::NotApplicable),
        "{:?}",
        no_capture.capabilities()
    );

    let captures = analyze_regex(
        r"/(a)(?<name>b)/$1$2$<name>/g",
        RegexContext::ReplaceValue,
        RegexProfile::ecmascript_legacy(),
    );
    assert_eq!(
        captures
            .capabilities()
            .iter()
            .filter(|usage| {
                matches!(
                    usage.capability(),
                    RegexCapability::ReplacementCapture | RegexCapability::ReplacementNamedCapture
                ) && usage.support() == CapabilitySupport::Supported
            })
            .count(),
        3
    );
    assert!(
        captures
            .capabilities()
            .iter()
            .any(|usage| usage.capability() == RegexCapability::ReplacementNamedCapture)
    );

    let unknown_profile =
        analyze_regex("/(a)/$1/g", RegexContext::ReplaceValue, RegexProfile::re2());
    assert!(
        unknown_profile
            .capabilities()
            .iter()
            .any(
                |usage| usage.capability() == RegexCapability::ReplacementCapture
                    && usage.support() == CapabilitySupport::Unknown
            )
    );
}

#[test]
fn keeps_jsonpath_prefix_and_envelope_diagnostics() {
    let profile = RegexProfile::ecmascript_legacy();
    let incomplete = analyze_regex(
        "$.items./needle",
        RegexContext::JsonPathInline,
        profile.clone(),
    );
    assert!(incomplete.is_present());
    assert!(issue_kinds(&incomplete).contains(&RegexIssueKind::InvalidEnvelope));

    for source in [
        "ordinary/path",
        "ordinary./regex/",
        "https://example.test/path",
        "url:$.items./needle/",
        "/plain/path",
    ] {
        assert!(
            !analyze_regex(source, RegexContext::JsonPathInline, profile.clone()).is_present(),
            "{source}"
        );
    }

    for source in ["$.x./a/", "@.x./a/", ".x./a/", "[?@.x]./a/"] {
        assert!(
            analyze_regex(source, RegexContext::JsonPathInline, profile.clone()).is_present(),
            "{source}"
        );
    }
}

#[test]
fn opaque_profiles_preserve_envelope_errors_without_scanning_bodies() {
    let incomplete = analyze_regex(
        "$.items./(?<=a)\\q",
        RegexContext::JsonPathInline,
        RegexProfile::opaque(),
    );
    assert!(incomplete.is_opaque());
    assert!(incomplete.capabilities().is_empty());
    assert!(issue_kinds(&incomplete).contains(&RegexIssueKind::InvalidEnvelope));
    assert!(issue_kinds(&incomplete).contains(&RegexIssueKind::OpaqueRegex));
    assert_eq!(
        incomplete
            .issues()
            .iter()
            .filter(|issue| issue.severity() == RegexIssueSeverity::Error)
            .count(),
        1
    );
}

#[test]
fn webkit_body_claims_remain_unknown() {
    let profile = RegexProfile::webkit();
    assert_eq!(
        profile.capability_support(RegexCapability::Alternation),
        CapabilitySupport::Unknown
    );
    assert_eq!(
        profile.capability_support(RegexCapability::CharacterClassRange),
        CapabilitySupport::Supported
    );
    assert!(analyze("/[a-z]/", profile.clone()).is_supported());
    for source in ["/a|b/", r"/\p{Letter}/u", r"/\q/u", "/[a-é]/"] {
        assert!(!analyze(source, profile.clone()).is_supported(), "{source}");
    }
    let inactive_property = analyze(r"/\p{Letter}/", profile);
    assert!(!inactive_property.is_supported());
    assert!(
        inactive_property
            .capabilities()
            .iter()
            .any(
                |usage| usage.capability() == RegexCapability::IdentityEscape
                    && usage.support() == CapabilitySupport::Unknown
            ),
        "{:?}",
        inactive_property.capabilities()
    );
    assert!(
        inactive_property
            .capabilities()
            .iter()
            .any(
                |usage| usage.capability() == RegexCapability::AmbiguousBraceQuantifier
                    && usage.support() == CapabilitySupport::Unknown
            ),
        "{:?}",
        inactive_property.capabilities()
    );
}

#[test]
fn wblock_webkit_models_supported_translation_and_rejections() {
    let profile = RegexProfile::wblock_webkit();
    for capability in [
        RegexCapability::Alternation,
        RegexCapability::CharacterClassEscape,
        RegexCapability::WordBoundaryEscape,
        RegexCapability::CountedRepetition,
    ] {
        assert_eq!(
            profile.capability_support(capability),
            CapabilitySupport::Supported,
            "{capability:?}"
        );
    }
    for capability in [
        RegexCapability::PositiveLookahead,
        RegexCapability::PositiveLookbehind,
        RegexCapability::NegativeLookbehind,
        RegexCapability::NamedBackreference,
        RegexCapability::NumericBackreference,
    ] {
        assert_eq!(
            profile.capability_support(capability),
            CapabilitySupport::Unsupported,
            "{capability:?}"
        );
    }
    assert_eq!(
        profile.capability_support(RegexCapability::NegativeLookahead),
        CapabilitySupport::Unknown,
        "the one negative-lookahead lowering is shape dependent"
    );

    for source in [
        "/a|b/",
        r"/a\d\w/",
        r"/\bfoo/",
        r"/foo\b/",
        r"/\b\d/",
        r"/\d\b/",
        r"/\b\w/",
        r"/\w\b/",
        r"/\b[0-9]/",
        r"/[0-9]\b/",
        r"/a\-/",
        "/a{32}/",
        r"/a\/[a-f0-9]{32}b/",
        r"/^a[a-z0-9]{32}b/",
    ] {
        assert!(
            analyze(source, profile.clone()).is_supported(),
            "{source}: {:?}",
            analyze(source, profile.clone()).issues()
        );
    }
    for source in [
        "/a{33}/",
        "/.{13}/",
        r"/a[^\/]{32}b/",
        r"/a[a-z0-9]{32}b/",
        r"/a[\w]{32}b/",
        r"/a\W{13}b/",
        r"/a[^/]{7}b[^/]{6}c/",
        r"/\q/",
        r"/a\B/",
        r"/\b[^0-9]/",
        r"/[^0-9]\b/",
        r"/\b[\D]/",
        r"/[\D]\b/",
        r"/(?=a)/",
        r"/(a)\1/",
        "/é/",
    ] {
        assert!(
            !analyze(source, profile.clone()).is_supported(),
            "{source}: {:?}",
            analyze(source, profile.clone()).issues()
        );
    }

    let negative_lookahead = analyze(r"/^(?!ads).*/", profile.clone());
    assert!(!negative_lookahead.is_opaque());
    assert!(negative_lookahead.has_warnings());
    assert!(!negative_lookahead.has_errors());

    let sixteen_alternatives = format!(
        "/{}/",
        (0..16).map(|n| n.to_string()).collect::<Vec<_>>().join("|")
    );
    assert!(
        analyze(&sixteen_alternatives, profile.clone()).is_supported(),
        "{sixteen_alternatives}"
    );
    let seventeen_alternatives = format!(
        "/{}/",
        (0..17).map(|n| n.to_string()).collect::<Vec<_>>().join("|")
    );
    assert!(!analyze(&seventeen_alternatives, profile).is_supported());
    assert!(analyze("/(a|b){4}/", RegexProfile::wblock_webkit()).is_supported());
    assert!(!analyze("/(a|b){5}/", RegexProfile::wblock_webkit()).is_supported());
    let accepted_length = format!("/{}/", "a".repeat(4096));
    assert!(analyze(&accepted_length, RegexProfile::wblock_webkit()).is_supported());
    let rejected_length = format!("/{}/", "a".repeat(4097));
    assert!(!analyze(&rejected_length, RegexProfile::wblock_webkit()).is_supported());
    let nested = format!("/{}a{}/", "(".repeat(33), ")".repeat(33));
    assert!(
        !analyze(&nested, RegexProfile::wblock_webkit()).is_supported(),
        "group-depth translation bound must be enforced"
    );
}

#[test]
fn abp2dnr_profile_is_distinct_from_generic_re2() {
    let abp = RegexProfile::abp2dnr();
    assert!(analyze("/a{,}/", abp.clone()).is_supported());
    assert!(!analyze("/café/", abp.clone()).is_supported());
    assert!(!analyze("/a{,}/", RegexProfile::re2()).is_supported());
    assert!(!analyze(r"/(?<name>a)/", abp.clone()).is_supported());
    assert!(analyze(r"/(?P<name>a)/", abp).is_supported());
}

#[test]
fn consumer_rust_profiles_keep_independent_owned_descriptors() {
    let brave = RegexProfile::brave_runtime();
    let firefox = RegexProfile::firefox_etp_runtime();
    let wblock = RegexProfile::wblock_runtime();
    assert_eq!(brave, RegexProfile::rust());
    assert_eq!(firefox, RegexProfile::rust());
    assert_eq!(wblock, RegexProfile::rust());
    for profile in [brave, firefox, wblock] {
        assert!(!analyze(r"/\q/", profile).is_supported());
    }
}

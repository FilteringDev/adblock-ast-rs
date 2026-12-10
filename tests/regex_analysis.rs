use adblock_ast::regex::{
    CapabilitySupport, RegexCapability, RegexContext, RegexDialect, RegexDuplicateGroupPolicy,
    RegexProfile,
};
use adblock_ast::validator::regex::{
    RegexExtraction, RegexIssueKind, RegexIssueSeverity, RegexSpan, analyze_regex,
};

fn analyze(input: &str, profile: RegexProfile) -> adblock_ast::validator::regex::RegexAnalysis {
    analyze_regex(input, RegexContext::NetworkPattern, profile)
}

fn issue_kinds(analysis: &adblock_ast::validator::regex::RegexAnalysis) -> Vec<RegexIssueKind> {
    analysis.issues().iter().map(|issue| issue.kind()).collect()
}

#[test]
fn reports_balancing_and_dangling_structure_errors() {
    let unclosed_group = analyze("/(abc/", RegexProfile::ecmascript_legacy());
    assert!(!unclosed_group.is_supported());
    assert!(issue_kinds(&unclosed_group).contains(&RegexIssueKind::UnclosedGroup));

    let unexpected_group = analyze("/abc)/", RegexProfile::ecmascript_legacy());
    assert!(issue_kinds(&unexpected_group).contains(&RegexIssueKind::UnexpectedClosingGroup));

    let unclosed_class = analyze("/[abc/", RegexProfile::ecmascript_legacy());
    assert!(issue_kinds(&unclosed_class).contains(&RegexIssueKind::UnclosedClass));

    let dangling = analyze_regex(
        r"/abc\",
        RegexContext::HlsValue,
        RegexProfile::ecmascript_legacy(),
    );
    assert!(issue_kinds(&dangling).contains(&RegexIssueKind::DanglingEscape));
    assert!(issue_kinds(&dangling).contains(&RegexIssueKind::InvalidEnvelope));
}

#[test]
fn resolves_ambiguous_braces_only_through_the_profile() {
    let legacy = analyze("/a{,}/", RegexProfile::ecmascript_legacy());
    let unicode = analyze("/a{,}/", RegexProfile::ecmascript_unicode());
    let re2 = analyze("/a{,}/", RegexProfile::re2());
    let webkit = analyze("/a{,}/", RegexProfile::webkit());

    assert!(legacy.is_supported());
    assert_eq!(
        legacy.capabilities()[0].support(),
        CapabilitySupport::NotApplicable
    );
    assert!(!unicode.is_supported());
    assert!(!re2.is_supported());
    assert!(!webkit.is_supported());
    assert!(issue_kinds(&unicode).contains(&RegexIssueKind::AmbiguousQuantifier));
    assert!(
        issue_kinds(&legacy)
            .iter()
            .all(|kind| *kind != RegexIssueKind::MalformedQuantifier)
    );
}

#[test]
fn applies_dialect_specific_escape_facts_conservatively() {
    assert!(analyze(r"/\0/", RegexProfile::ecmascript_legacy()).is_supported());
    assert!(analyze(r"/\0/", RegexProfile::ecmascript_unicode()).is_supported());
    assert!(!analyze(r"/\0/", RegexProfile::rust()).is_supported());
    assert!(analyze(r"/\x{41}/", RegexProfile::rust()).is_supported());
    assert!(analyze(r"/\u{1f600}/", RegexProfile::rust()).is_supported());
    assert!(!analyze(r"/\x{41}/", RegexProfile::ecmascript_unicode()).is_supported());

    for source in [r"/\uD800/u", r"/\uDFFF/u", r"/\u{d800}/u", r"/\u{dfff}/u"] {
        assert!(
            !analyze(source, RegexProfile::ecmascript_legacy()).is_supported(),
            "{source}"
        );
        assert!(
            issue_kinds(&analyze(source, RegexProfile::ecmascript_legacy()))
                .contains(&RegexIssueKind::UnsupportedEscape),
            "{source}"
        );
    }
    for source in [r"/\x{d800}/", r"/\uD800/", r"/\u{d800}/", r"/\U0000D800/"] {
        assert!(
            !analyze(source, RegexProfile::rust()).is_supported(),
            "{source}"
        );
    }
}

#[test]
fn classifies_identity_unicode_and_anchor_escapes() {
    for source in [r"/\q/", r"/\R/"] {
        assert!(analyze(source, RegexProfile::ecmascript_legacy()).is_supported());
        assert!(!analyze(source, RegexProfile::ecmascript_unicode()).is_supported());
        assert!(!analyze(source, RegexProfile::re2()).is_supported());
        assert!(!analyze(source, RegexProfile::webkit()).is_supported());
    }

    assert!(analyze(r"/\z/", RegexProfile::re2()).is_supported());
    assert!(analyze(r"/\z/", RegexProfile::go()).is_supported());
    assert!(analyze(r"/\z/", RegexProfile::rust()).is_supported());
    assert!(!analyze(r"/\z/", RegexProfile::ecmascript_unicode()).is_supported());

    let boundary = analyze(r"/\b/", RegexProfile::go());
    let backspace = analyze(r"/[\b]/", RegexProfile::go());
    assert!(
        boundary
            .capabilities()
            .iter()
            .any(|usage| usage.capability() == RegexCapability::WordBoundaryEscape)
    );
    assert!(
        backspace
            .capabilities()
            .iter()
            .all(|usage| usage.capability() != RegexCapability::WordBoundaryEscape),
        "inside a class, backspace is not reported as a word boundary"
    );
}

#[test]
fn recognizes_all_four_lookarounds() {
    let cases = [
        ("/(?=a)/", RegexCapability::PositiveLookahead),
        ("/(?!a)/", RegexCapability::NegativeLookahead),
        ("/(?<=a)/", RegexCapability::PositiveLookbehind),
        ("/(?<!a)/", RegexCapability::NegativeLookbehind),
    ];
    for (source, expected) in cases {
        let ecma = analyze(source, RegexProfile::ecmascript_legacy());
        assert!(ecma.is_supported(), "{source}");
        assert!(
            ecma.capabilities()
                .iter()
                .any(|usage| usage.capability() == expected)
        );
        assert!(!analyze(source, RegexProfile::re2()).is_supported());
        assert!(!analyze(source, RegexProfile::webkit()).is_supported());
    }
}

#[test]
fn rejects_unmatched_unicode_delimiters() {
    let right_bracket = analyze(r"/]/u", RegexProfile::ecmascript_legacy());
    assert!(!right_bracket.is_supported());
    assert!(issue_kinds(&right_bracket).contains(&RegexIssueKind::UnexpectedClosingClass));

    let right_brace = analyze(r"/}/u", RegexProfile::ecmascript_legacy());
    assert!(!right_brace.is_supported());
    assert!(issue_kinds(&right_brace).contains(&RegexIssueKind::UnexpectedClosingBrace));

    assert!(analyze(r"/]/", RegexProfile::ecmascript_legacy()).is_supported());
    assert!(analyze(r"/}/", RegexProfile::ecmascript_legacy()).is_supported());
}

#[test]
fn keeps_v_mode_classes_opaque_and_finds_the_real_delimiter() {
    let source = r"/[[a]/]/v";
    let analysis = analyze(source, RegexProfile::ecmascript_unicode());
    assert!(analysis.is_present());
    assert_eq!(
        analysis.pattern_span().and_then(|span| span.slice(source)),
        Some("[[a]/]")
    );
    assert_eq!(
        analysis.flags_span().and_then(|span| span.slice(source)),
        Some("v")
    );
    assert!(!analysis.is_supported());
    assert!(
        analysis
            .capabilities()
            .iter()
            .any(
                |usage| usage.capability() == RegexCapability::CharacterClassRange
                    && usage.support() == CapabilitySupport::Unknown
            ),
        "{:?}",
        analysis.capabilities()
    );
    let opaque = analyze(source, RegexProfile::opaque());
    assert_eq!(
        opaque.pattern_span().and_then(|span| span.slice(source)),
        Some("[[a]/]")
    );
    assert!(opaque.is_opaque());

    let substitution = "/[[a]/]/replacement/v";
    let analysis = analyze_regex(
        substitution,
        RegexContext::ReplaceValue,
        RegexProfile::ecmascript_unicode(),
    );
    assert_eq!(
        analysis
            .pattern_span()
            .and_then(|span| span.slice(substitution)),
        Some("[[a]/]")
    );
    assert_eq!(
        analysis
            .flags_span()
            .and_then(|span| span.slice(substitution)),
        Some("v")
    );
    assert!(!analysis.is_supported());
}

#[test]
fn tracks_both_named_group_spellings_and_duplicate_names() {
    let ecma = analyze("/(?<name>a)(?<name>b)/", RegexProfile::ecmascript_legacy());
    assert_eq!(ecma.named_groups().len(), 2);
    assert!(
        ecma.issues()
            .iter()
            .any(|issue| issue.kind() == RegexIssueKind::DuplicateGroupName)
    );
    assert!(!ecma.is_supported());

    let disjoint = analyze(
        "/(?:(?<name>a)|(?<name>b))/",
        RegexProfile::ecmascript_legacy(),
    );
    assert!(
        disjoint
            .issues()
            .iter()
            .any(|issue| issue.kind() == RegexIssueKind::DuplicateGroupName),
        "duplicate tracking must not reset at alternation branches"
    );

    let accepted = analyze("/(?P<name>a)(?P<name>b)/", RegexProfile::re2());
    assert!(accepted.is_supported());
    assert!(
        accepted
            .issues()
            .iter()
            .all(|issue| issue.kind() != RegexIssueKind::DuplicateGroupName)
    );
    assert!(
        analyze("/(?P<name>a)(?P<name>b)/", RegexProfile::go()).is_supported(),
        "Go accepts duplicate named captures"
    );
    assert!(analyze("/(?<name>a)/", RegexProfile::re2()).is_supported());
    assert!(analyze("/(?<name>a)/", RegexProfile::go()).is_supported());
    assert!(analyze("/(?<name>a)/", RegexProfile::rust()).is_supported());
    assert!(!analyze("/(?P<name>a)/", RegexProfile::webkit()).is_supported());

    let malformed = analyze("/(?<1bad>a)/", RegexProfile::ecmascript_legacy());
    assert!(issue_kinds(&malformed).contains(&RegexIssueKind::MalformedGroupName));
}

#[test]
fn parses_escaped_and_class_slashes_without_recovering_generic_text() {
    let escaped = analyze(r"/a\/b/gi", RegexProfile::ecmascript_legacy());
    assert!(escaped.is_supported());
    assert_eq!(
        escaped
            .pattern_span()
            .and_then(|span| span.slice(r"/a\/b/gi")),
        Some(r"a\/b")
    );

    let class_slash = analyze(r"/[/]x/", RegexProfile::ecmascript_legacy());
    assert!(class_slash.is_supported());
    assert_eq!(
        class_slash
            .pattern_span()
            .and_then(|span| span.slice(r"/[/]x/")),
        Some("[/]x")
    );

    let escaped_class_close = analyze(r"/[a\]\/b]+/", RegexProfile::ecmascript_legacy());
    assert!(escaped_class_close.is_supported());
}

#[test]
fn validates_external_and_inline_flags() {
    let duplicate = analyze("/a/gig", RegexProfile::ecmascript_legacy());
    assert!(issue_kinds(&duplicate).contains(&RegexIssueKind::DuplicateFlag));
    let conflict = analyze("/a/uv", RegexProfile::ecmascript_unicode());
    assert!(
        conflict
            .issues()
            .iter()
            .filter(|issue| issue.kind() == RegexIssueKind::InvalidFlag)
            .any(|issue| issue.message().contains("mutually exclusive"))
    );
    assert!(analyze("/a/ds", RegexProfile::ecmascript_legacy()).is_supported());
    assert!(analyze("/a/dsuvy", RegexProfile::ecmascript_unicode()).has_errors());
    let invalid = analyze("/a/z", RegexProfile::ecmascript_legacy());
    assert!(issue_kinds(&invalid).contains(&RegexIssueKind::InvalidFlag));

    let rust_inline = analyze("/(?i:a)/", RegexProfile::rust());
    assert!(rust_inline.is_supported(), "{:?}", rust_inline.issues());
    let rust_external = analyze("/a/i", RegexProfile::rust());
    assert!(!rust_external.is_supported());
    assert!(issue_kinds(&rust_external).contains(&RegexIssueKind::InvalidFlag));
}

#[test]
fn enforces_inline_flag_hyphen_grammar() {
    for source in [r"/(?-i:a)/", r"/(?i-m:a)/"] {
        assert!(
            analyze(source, RegexProfile::rust()).is_supported(),
            "{source}"
        );
    }
    for source in [r"/(?i-:a)/", r"/(?i--m:a)/", r"/(?--m:a)/", r"/(?-)/"] {
        let analysis = analyze(source, RegexProfile::rust());
        assert!(!analysis.is_supported(), "{source}");
        assert!(
            issue_kinds(&analysis).contains(&RegexIssueKind::InvalidFlag),
            "{source}: {:?}",
            analysis.issues()
        );
    }
    assert!(
        issue_kinds(&analyze(r"/(?i-i:a)/", RegexProfile::rust()))
            .contains(&RegexIssueKind::DuplicateFlag)
    );
}

#[test]
fn parses_simple_and_counted_quantifier_shapes() {
    let analysis = analyze(
        "/a*b+c?d{2}e{3,}f{4,6}?/",
        RegexProfile::ecmascript_legacy(),
    );
    assert!(analysis.is_supported());
    assert_eq!(analysis.quantifiers().len(), 6);
    assert_eq!(
        analysis.quantifiers()[0].kind(),
        adblock_ast::validator::regex::RegexQuantifierKind::ZeroOrMore
    );
    assert_eq!(
        analysis.quantifiers()[1].kind(),
        adblock_ast::validator::regex::RegexQuantifierKind::OneOrMore
    );
    assert_eq!(
        analysis.quantifiers()[2].kind(),
        adblock_ast::validator::regex::RegexQuantifierKind::Optional
    );
    assert_eq!(analysis.quantifiers()[3].minimum(), Some(2));
    assert_eq!(analysis.quantifiers()[3].maximum(), Some(2));
    assert_eq!(analysis.quantifiers()[4].minimum(), Some(3));
    assert_eq!(analysis.quantifiers()[4].maximum(), None);
    assert_eq!(analysis.quantifiers()[5].minimum(), Some(4));
    assert_eq!(analysis.quantifiers()[5].maximum(), Some(6));
    assert!(analysis.quantifiers()[5].is_lazy());

    let malformed = analyze("/*a/", RegexProfile::ecmascript_unicode());
    assert!(issue_kinds(&malformed).contains(&RegexIssueKind::MalformedQuantifier));
}

#[test]
fn classifies_numeric_named_unicode_and_property_escapes() {
    let references = analyze(
        r"/(?<named>a)\k<named>(b)\2/",
        RegexProfile::ecmascript_legacy(),
    );
    assert!(references.is_supported());
    assert!(
        references
            .capabilities()
            .iter()
            .any(|usage| usage.capability() == RegexCapability::NamedBackreference)
    );
    assert!(
        references
            .capabilities()
            .iter()
            .any(|usage| usage.capability() == RegexCapability::NumericBackreference)
    );
    assert!(!analyze(r"/(?P<named>a)(?P=named)/", RegexProfile::re2()).is_supported());

    let unicode = analyze(r"/\u{1f600}\p{Letter}/", RegexProfile::ecmascript_unicode());
    assert!(!unicode.is_supported());
    assert!(
        unicode
            .capabilities()
            .iter()
            .any(|usage| usage.capability() == RegexCapability::UnicodeEscape)
    );
    assert!(
        unicode
            .capabilities()
            .iter()
            .any(|usage| usage.capability() == RegexCapability::UnicodePropertyEscape)
    );
    assert!(unicode.capabilities().iter().any(|usage| {
        usage.capability() == RegexCapability::UnicodePropertyEscape
            && usage.support() == CapabilitySupport::Unknown
    }));
}

#[test]
fn extracts_substitution_replacement_and_capture_spans() {
    let input = r"/a\/b/c\/d$1${name}/gi";
    let analysis = analyze_regex(
        input,
        RegexContext::ReplaceValue,
        RegexProfile::ecmascript_legacy(),
    );
    assert!(analysis.is_supported());
    assert_eq!(analysis.pattern_span(), Some(RegexSpan::new(1, 5).unwrap()));
    assert_eq!(
        analysis.replacement_span(),
        Some(RegexSpan::new(6, 19).unwrap())
    );
    assert_eq!(analysis.flags_span(), Some(RegexSpan::new(20, 22).unwrap()));
    assert_eq!(
        analysis
            .capabilities()
            .iter()
            .filter(|usage| usage.capability() == RegexCapability::ReplacementCapture)
            .count(),
        2
    );
    assert_eq!(
        analysis
            .capabilities()
            .iter()
            .filter(|usage| {
                usage.capability() == RegexCapability::ReplacementCapture && usage.is_supported()
            })
            .count(),
        0
    );
    assert!(
        analysis
            .capabilities()
            .iter()
            .all(|usage| usage.capability() != RegexCapability::NumericBackreference)
    );
}

#[test]
fn extracts_only_in_context_specific_envelopes() {
    let slash = RegexProfile::ecmascript_legacy();
    for context in [
        RegexContext::NetworkPattern,
        RegexContext::DomainItem,
        RegexContext::CosmeticDomainItem,
        RegexContext::HlsValue,
        RegexContext::RemoveParamValue,
        RegexContext::MatchesPath,
        RegexContext::ScriptletArgument,
        RegexContext::ProceduralSelector,
    ] {
        let source = if matches!(
            context,
            RegexContext::NetworkPattern
                | RegexContext::DomainItem
                | RegexContext::CosmeticDomainItem
        ) {
            "/abc/"
        } else {
            "/abc/i"
        };
        assert!(
            analyze_regex(source, context, slash.clone()).is_present(),
            "{context:?}"
        );
        assert!(
            !analyze_regex("abc/def/", context, slash.clone()).is_present(),
            "{context:?}"
        );
    }

    assert!(
        !analyze_regex("/shop", RegexContext::MatchesPath, slash.clone()).is_present(),
        "an unterminated leading slash is a plain path, not a proven regex"
    );
    let inverted = analyze_regex("!/(abc/gi", RegexContext::ScriptletArgument, slash.clone());
    assert!(inverted.is_present());
    assert_eq!(
        inverted
            .pattern_span()
            .and_then(|span| span.slice("!/(abc/gi")),
        Some("(abc")
    );
    assert!(
        !analyze_regex("/api/v1", RegexContext::ScriptletArgument, slash.clone(),).is_present(),
        "slash-leading plain scriptlet values are not regex literals"
    );

    let header = analyze_regex(
        "content-type:/text\\/plain/i",
        RegexContext::HeaderValue,
        slash.clone(),
    );
    assert!(header.is_present());
    assert_eq!(
        header
            .pattern_span()
            .and_then(|span| span.slice("content-type:/text\\/plain/i")),
        Some(r"text\/plain")
    );
    assert!(
        !analyze_regex(
            "content-type:text/plain",
            RegexContext::HeaderValue,
            slash.clone(),
        )
        .is_present()
    );
    assert!(
        !analyze_regex(
            "/assets/image.js",
            RegexContext::NetworkPattern,
            slash.clone(),
        )
        .is_present(),
        "ordinary slash paths are not network regex literals"
    );

    for context in [RegexContext::ReplaceValue, RegexContext::UrlTransformValue] {
        assert!(
            analyze_regex("/a/b/g", context, slash.clone()).is_present(),
            "{context:?}"
        );
        assert!(
            !analyze_regex("a/b/g", context, slash.clone()).is_present(),
            "{context:?}"
        );
    }
}

#[test]
fn extracts_jsonpath_inline_and_needle_without_claiming_plain_paths() {
    let profile = RegexProfile::ecmascript_legacy();
    let inline = analyze_regex(
        "$.items./needle/i.value",
        RegexContext::JsonPathInline,
        profile.clone(),
    );
    assert!(inline.is_present());
    assert_eq!(
        inline
            .pattern_span()
            .and_then(|span| span.slice("$.items./needle/i.value")),
        Some("needle")
    );
    assert_eq!(
        inline
            .flags_span()
            .and_then(|span| span.slice("$.items./needle/i.value")),
        Some("i")
    );
    for plain in ["$.items", "ordinary/path", "url:https://example.test/a"] {
        assert!(
            !analyze_regex(plain, RegexContext::JsonPathInline, profile.clone()).is_present(),
            "{plain}"
        );
    }

    assert!(analyze_regex("/needle/i", RegexContext::JsonPathNeedle, profile.clone()).is_present());
    assert!(
        !analyze_regex("/needle", RegexContext::JsonPathNeedle, profile.clone()).is_present(),
        "a leading slash without a closing delimiter is a plain response needle"
    );
    assert!(
        !analyze_regex(
            "url:https://example.test/needle",
            RegexContext::JsonPathNeedle,
            profile,
        )
        .is_present(),
        "URL needles are never blindly parsed as regex text"
    );
}

#[test]
fn returns_opaque_without_claiming_feature_support() {
    let analysis = analyze_regex(
        "/(?<=a)\\q/",
        RegexContext::NetworkPattern,
        RegexProfile::opaque(),
    );
    assert!(analysis.is_opaque());
    assert!(analysis.is_present());
    assert!(!analysis.is_supported());
    assert!(analysis.capabilities().is_empty());
    assert_eq!(analysis.issues().len(), 1);
    assert_eq!(analysis.issues()[0].kind(), RegexIssueKind::OpaqueRegex);
    assert_eq!(analysis.issues()[0].severity(), RegexIssueSeverity::Warning);
    assert_eq!(
        analysis.issues()[0].support(),
        Some(CapabilitySupport::Unknown)
    );
}

#[test]
fn preserves_utf8_byte_relative_spans() {
    let input = "/λ🙂/g";
    let analysis = analyze(input, RegexProfile::ecmascript_legacy());
    let pattern = analysis.pattern_span().expect("pattern");
    let flags = analysis.flags_span().expect("flags");
    assert_eq!((pattern.start(), pattern.end()), (1, 7));
    assert_eq!((flags.start(), flags.end()), (8, 9));
    assert_eq!(pattern.slice(input), Some("λ🙂"));
    assert_eq!(flags.slice(input), Some("g"));
    assert_eq!(
        analysis.span().and_then(|span| span.slice(input)),
        Some(input)
    );
}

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
        CapabilitySupport::Unknown
    );
    for source in ["/a|b/", "/[a-z]/", r"/\p{Letter}/u", r"/\q/u"] {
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
fn public_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RegexProfile>();
    assert_send_sync::<RegexExtraction>();
    assert_send_sync::<adblock_ast::validator::regex::RegexIssue>();
    assert_send_sync::<adblock_ast::validator::regex::RegexLiteral>();
    assert_send_sync::<adblock_ast::validator::regex::RegexAnalysis>();
}

#[test]
fn enumerates_every_modeled_context_once() {
    assert_eq!(RegexContext::ALL.len(), 13);
    let unique: std::collections::HashSet<_> = RegexContext::ALL.iter().copied().collect();
    assert_eq!(unique.len(), RegexContext::ALL.len());
}

#[test]
fn descriptor_paths_preserve_public_compatibility() {
    fn assert_type<T>(_: T) {}

    assert_type::<adblock_ast::validator::regex::RegexContext>(
        adblock_ast::regex::RegexContext::NetworkPattern,
    );
    assert_type::<adblock_ast::validator::regex::RegexCapability>(
        adblock_ast::regex::RegexCapability::Alternation,
    );
    assert_type::<adblock_ast::validator::regex::RegexDuplicateGroupPolicy>(
        adblock_ast::regex::RegexDuplicateGroupPolicy::Allowed,
    );
    assert_type::<adblock_ast::validator::regex::RegexEscapePolicy>(
        adblock_ast::regex::RegexEscapePolicy::IdentityAllowed,
    );

    let profile: adblock_ast::validator::regex::RegexProfile =
        adblock_ast::regex::RegexProfile::default();
    let root_profile: adblock_ast::RegexProfile = profile;
    assert_eq!(
        root_profile.dialect(),
        adblock_ast::validator::regex::RegexDialect::EcmaScript
    );
    assert_eq!(
        adblock_ast::validator::regex::RegexBraceQuantifierPolicy::LegacyLiteral,
        adblock_ast::regex::RegexBraceQuantifierPolicy::LegacyLiteral
    );
    assert_eq!(
        adblock_ast::validator::regex::CapabilitySupport::Supported,
        adblock_ast::regex::CapabilitySupport::Supported
    );
}

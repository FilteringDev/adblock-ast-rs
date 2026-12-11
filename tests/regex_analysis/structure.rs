use super::*;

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

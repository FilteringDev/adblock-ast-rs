use super::shared::span;
use super::*;

fn legacy(input: &str) -> RegexAnalysis {
    analyze_regex(
        input,
        RegexContext::NetworkPattern,
        RegexProfile::ecmascript_legacy(),
    )
}

#[test]
fn tracks_source_ordered_structural_issues() {
    let analysis = legacy(r"/)(abc/");
    assert!(!analysis.is_supported());
    let starts: Vec<_> = analysis
        .issues()
        .iter()
        .map(|issue| issue.span().start())
        .collect();
    assert_eq!(starts, [1, 2]);
    assert_eq!(
        analysis.issues()[0].kind(),
        RegexIssueKind::UnexpectedClosingGroup
    );
    assert_eq!(analysis.issues()[1].kind(), RegexIssueKind::UnclosedGroup);
}

#[test]
fn resolves_ambiguous_braces_by_profile() {
    let strict = analyze_regex(
        "/a{,}/",
        RegexContext::NetworkPattern,
        RegexProfile::ecmascript_unicode(),
    );
    let loose = legacy("/a{,}/");
    assert!(!strict.is_supported());
    assert!(loose.is_supported());
    assert_eq!(
        strict.quantifiers()[0].kind(),
        RegexQuantifierKind::Ambiguous
    );
    assert_eq!(
        loose.quantifiers()[0].kind(),
        RegexQuantifierKind::Ambiguous
    );
}

#[test]
fn keeps_replacement_syntax_separate() {
    let input = r"/a\/b/c\/d$1/gi";
    let analysis = analyze_regex(
        input,
        RegexContext::ReplaceValue,
        RegexProfile::ecmascript_legacy(),
    );
    assert_eq!(analysis.pattern_span(), Some(span(1, 5)));
    assert_eq!(analysis.replacement_span(), Some(span(6, 12)));
    assert_eq!(analysis.flags_span(), Some(span(13, 15)));
    assert_eq!(
        analysis
            .capabilities()
            .iter()
            .filter(|usage| usage.capability() == RegexCapability::ReplacementCapture)
            .count(),
        1
    );
    assert_eq!(
        analysis
            .capabilities()
            .iter()
            .find(|usage| usage.capability() == RegexCapability::ReplacementCapture)
            .expect("replacement capture token")
            .support(),
        CapabilitySupport::NotApplicable
    );
    assert!(
        analysis
            .capabilities()
            .iter()
            .all(|usage| usage.capability() != RegexCapability::NumericBackreference)
    );
}

#[test]
fn extracts_only_from_selected_context() {
    assert!(!legacy("plain").is_present());
    assert!(
        !analyze_regex(
            "abc/foo/",
            RegexContext::DomainItem,
            RegexProfile::ecmascript_legacy(),
        )
        .is_present()
    );
    assert!(
        analyze_regex(
            "$.items./needle/i",
            RegexContext::JsonPathInline,
            RegexProfile::ecmascript_legacy(),
        )
        .is_present()
    );
    assert!(
        !analyze_regex(
            "url:https://example.test/x",
            RegexContext::JsonPathNeedle,
            RegexProfile::ecmascript_legacy(),
        )
        .is_present()
    );
}

#[test]
fn extracts_only_audited_procedural_regex_arguments() {
    let input =
        r#".ad:unknown(/plain/):has-text(/a\/b/i):matches-attr(name=/x[/-]*/):href(/path/)"#;
    let arguments = procedural_regex_arguments(input);
    let values: Vec<_> = arguments
        .iter()
        .map(|argument| &input[argument.start()..argument.end()])
        .collect();
    assert_eq!(values, [r"/a\/b/i", r"/x[/-]*/"]);
    assert!(
        procedural_regex_arguments(".ad:has-text(/abc)").is_empty(),
        "an unterminated slash may be plain pseudo text"
    );
}

#[test]
fn public_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RegexContext>();
    assert_send_sync::<RegexProfile>();
    assert_send_sync::<RegexLiteral>();
    assert_send_sync::<RegexAnalysis>();
    assert_send_sync::<RegexIssue>();
    assert_send_sync::<RegexCapabilityUse>();
}

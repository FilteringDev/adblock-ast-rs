use super::*;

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
    for context in [
        RegexContext::NetworkPattern,
        RegexContext::DomainItem,
        RegexContext::CosmeticDomainItem,
    ] {
        assert!(
            !analyze_regex("/abc/i", context, slash.clone()).is_present(),
            "consumer network envelopes require the final byte to be a slash: {context:?}"
        );
    }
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

use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::converter::{
    ConversionOptions, RawFilterListConverter, RawRuleConverter, RuleConverter, convert_rule,
};
use adblock_ast::errors::ConversionErrorKind;
use adblock_ast::generator::generate_rule;
use adblock_ast::nodes::{CosmeticRule, PseudoClassArgument, Rule, SimpleSelector};
use adblock_ast::parser::{FilterListParseOptions, ParseOptions, parse_rule};

fn parse_structured(input: &str) -> adblock_ast::nodes::Rule {
    parse_rule(
        input,
        &ParseOptions {
            parse_html_filtering_bodies: true,
            ..ParseOptions::default()
        },
    )
    .expect("structured HTML filtering rule")
}

fn convert_structured(input: &str, target: SpecificPlatform) -> String {
    let rule = parse_structured(input);
    let result = convert_rule(&rule, &ConversionOptions::new(target)).expect("HTML conversion");
    assert!(result.converted);
    generate_rule(&result.rules[0]).expect("converted generation")
}

#[test]
fn converts_supported_html_text_pseudos_directly_between_dialects() {
    for (source, target, expected) in [
        (
            "example.org##^script:has-text(12313)",
            SpecificPlatform::AdgExtChrome,
            "example.org$$script:contains(12313)",
        ),
        (
            r#"example.org##^script:has-text(/console\.log\("doubles"\)/i)"#,
            SpecificPlatform::AdgExtChrome,
            r#"example.org$$script:contains(/console\.log\("doubles"\)/i)"#,
        ),
        (
            "example.org##^script[data-test]:contains(ads)",
            SpecificPlatform::AdgExtChrome,
            "example.org$$script[data-test]:contains(ads)",
        ),
        (
            r#"example.org$$script:contains(d.createElement('script'))"#,
            SpecificPlatform::UboExtChrome,
            r#"example.org##^script:has-text(d.createElement('script'))"#,
        ),
        (
            r#"example.org$$script:contains("Sponsored")"#,
            SpecificPlatform::UboExtChrome,
            r#"example.org##^script:has-text("Sponsored")"#,
        ),
        (
            "example.org$$script:has-text(Sponsored)",
            SpecificPlatform::AdgExtChrome,
            "example.org$$script:contains(Sponsored)",
        ),
        (
            "example.org##^div:not(.ad:has-text(foo)) > span",
            SpecificPlatform::AdgExtChrome,
            "example.org$$div:not(.ad:contains(foo)) > span",
        ),
        (
            r#"example.org$$div[tag-content="Sponsored"]"#,
            SpecificPlatform::UboExtChrome,
            "example.org##^div:has-text(Sponsored)",
        ),
        (
            r#"example.org$$div[tag-content="/ads/"]"#,
            SpecificPlatform::UboExtChrome,
            r#"example.org##^div:has-text("/ads/")"#,
        ),
        (
            r#"example.org$$div[tag-content="a.b[0]+$"]"#,
            SpecificPlatform::AdgExtChrome,
            "example.org$$div:contains(a.b[0]+$)",
        ),
        (
            r#"example.org$$div[tag-content=" foo "]"#,
            SpecificPlatform::AdgExtChrome,
            r#"example.org$$div:contains(" foo ")"#,
        ),
        (
            r#"example.org$$div[tag-content=" /ads/ "]"#,
            SpecificPlatform::UboExtChrome,
            r#"example.org##^div:has-text(" /ads/ ")"#,
        ),
        (
            r#"example.com$$script[tag-content="text"][min-length="100000"][max-length="360000"]"#,
            SpecificPlatform::AdgExtChrome,
            "example.com$$script:contains(text):contains(/^(?=.{100000,360000}$).*/s)",
        ),
        (
            r#"example.com$$div[min-length=" 0005"]"#,
            SpecificPlatform::UboExtChrome,
            "example.com##^div:min-text-length(5)",
        ),
    ] {
        assert_eq!(convert_structured(source, target), expected, "{source}");
    }
}

#[test]
fn tag_content_regex_shaped_literals_are_reparsed_as_literals() {
    for (literal, target) in [
        ("/ads/", SpecificPlatform::AdgExtChrome),
        (" /ads/ ", SpecificPlatform::UboExtChrome),
    ] {
        let source = parse_structured(&format!(r#"example.org$$div[tag-content="{literal}"]"#));
        let result = convert_rule(&source, &ConversionOptions::new(target))
            .expect("tag-content literal conversion");
        let generated = generate_rule(&result.rules[0]).expect("converted generation");
        let reparsed = parse_structured(&generated);
        let Rule::Cosmetic(CosmeticRule::HtmlFiltering(html)) = reparsed else {
            panic!("{generated} must remain HTML filtering")
        };
        let Some(SimpleSelector::PseudoClass(pseudo)) = html
            .body
            .parsed_selector
            .as_ref()
            .and_then(|selector| selector.children.first())
            .and_then(|complex| complex.compounds.first())
            .and_then(|compound| compound.children.last())
        else {
            panic!("{generated} must end in a text pseudo-class")
        };
        let Some(PseudoClassArgument::Raw(argument)) = &pseudo.argument else {
            panic!("{generated} must have a raw text argument")
        };
        assert_eq!(argument.value, format!("\"{literal}\""), "{generated}");
    }
}

#[test]
fn rejects_unsupported_or_lossy_html_special_selectors() {
    for (source, target) in [
        (
            "example.org$$div:has-text(foo)",
            SpecificPlatform::UboExtChrome,
        ),
        (
            "example.org##^div:-abp-contains(foo)",
            SpecificPlatform::AdgExtChrome,
        ),
        (
            "example.org##^div:min-text-length(20)",
            SpecificPlatform::AdgExtChrome,
        ),
        (
            "example.org##^div:HAS-TEXT(foo)",
            SpecificPlatform::AdgExtChrome,
        ),
        ("example.org##^div:has-text", SpecificPlatform::AdgExtChrome),
        (
            r#"example.org$$div[tag-content="<b>ads</b>"]"#,
            SpecificPlatform::UboExtChrome,
        ),
        (
            r#"example.org$$div[wildcard="*"]"#,
            SpecificPlatform::AdgExtChrome,
        ),
        (
            r#"example.org$$div[min-length="5x"]"#,
            SpecificPlatform::UboExtChrome,
        ),
        (
            r#"example.org$$div[min-length="10"][max-length="5"]"#,
            SpecificPlatform::AdgExtChrome,
        ),
        (
            r#"example.org$$div[min-length="5"][min-length="10"]"#,
            SpecificPlatform::UboExtChrome,
        ),
        (
            r#"example.org$$div > [max-length="100"]"#,
            SpecificPlatform::UboExtChrome,
        ),
        (
            r#"example.org$$div[min-length="5"][max-length="100"]"#,
            SpecificPlatform::UboExtChrome,
        ),
        (
            r#"example.org$$div[TAG-CONTENT="Sponsored"]"#,
            SpecificPlatform::UboExtChrome,
        ),
        (
            r#"example.org$$div:contains("foo" )"#,
            SpecificPlatform::UboExtChrome,
        ),
        (
            "example.org$$div:contains(foo)",
            SpecificPlatform::WblockExtSafariMacos,
        ),
        ("example.org##^div", SpecificPlatform::WblockExtSafariMacos),
        ("example.org##^div", SpecificPlatform::BraveOsLinux),
    ] {
        let error = convert_rule(&parse_structured(source), &ConversionOptions::new(target))
            .expect_err("lossy HTML selector");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedSyntax,
            "{source} -> {target:?}: {error:?}"
        );
    }
}

#[test]
fn converted_structured_html_regex_is_target_validated() {
    let rule = parse_structured("example.org$$div:contains(/foo/s)");
    let error = RuleConverter::convert(
        &rule,
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect_err("uBO must reject the structured procedural regex");
    assert_eq!(error.kind(), ConversionErrorKind::InvalidRule);
    assert!(error.message().contains("regular expression"));
}

#[test]
fn unstructured_escaped_special_selectors_fail_closed() {
    for (source, target) in [
        (
            r"example.org##^div:min\-text\-length(20)",
            SpecificPlatform::UboExtChrome,
        ),
        (
            r#"example.org$$div[tag\-content="Sponsored"]"#,
            SpecificPlatform::AdgExtChrome,
        ),
    ] {
        let rule = parse_rule(source, &ParseOptions::default()).expect("unstructured HTML");
        let error = RuleConverter::convert(&rule, &ConversionOptions::new(target))
            .expect_err("escaped special selector must not bypass classification");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedSyntax,
            "{source}: {error:?}"
        );
    }

    for (source, target) in [
        (
            r"example.org##^div:min\-text\-length(20)",
            SpecificPlatform::UboExtChrome,
        ),
        (
            r#"example.org$$div[tag\-content="Sponsored"]"#,
            SpecificPlatform::AdgExtChrome,
        ),
    ] {
        let error = RawRuleConverter::convert(
            source,
            &ParseOptions::default(),
            &ConversionOptions::new(target),
        )
        .expect_err("raw escaped special selector");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedSyntax,
            "{source}: {error:?}"
        );
    }
}

#[test]
fn same_syntax_unstructured_special_html_is_not_silently_copied() {
    for (source, target) in [
        (
            "example.org$$div:min-text-length(20)",
            SpecificPlatform::AdgExtChrome,
        ),
        (
            "example.org##^div:-abp-contains(foo)",
            SpecificPlatform::UboExtChrome,
        ),
    ] {
        let rule = parse_rule(source, &ParseOptions::default()).expect("unstructured HTML");
        let error = RuleConverter::convert(&rule, &ConversionOptions::new(target))
            .expect_err("same-syntax AST special marker");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedSyntax,
            "{source}: {error:?}"
        );

        let raw_error = RawRuleConverter::convert(
            source,
            &ParseOptions::default(),
            &ConversionOptions::new(target),
        )
        .expect_err("same-syntax raw special marker");
        assert_eq!(
            raw_error.kind(),
            ConversionErrorKind::UnsupportedSyntax,
            "{source}: {raw_error:?}"
        );
    }

    let rule = parse_rule("example.org$$div:has-text(foo)", &ParseOptions::default())
        .expect("unstructured AdGuard alias");
    assert_eq!(
        RuleConverter::convert(
            &rule,
            &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
        )
        .expect_err("same-syntax AST alias must not bypass structure")
        .kind(),
        ConversionErrorKind::UnsupportedSyntax
    );
}

#[test]
fn same_target_unstructured_markup_tag_content_is_an_exact_noop() {
    let input = r#"example.com$$div[tag-content="<b>ads</b>"]"#;
    let rule = parse_rule(input, &ParseOptions::default()).expect("unstructured markup selector");
    let result = RuleConverter::convert(
        &rule,
        &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
    )
    .expect("same-target markup tag-content no-op");
    assert!(!result.converted);
    assert_eq!(result.result, [rule]);
    assert_eq!(
        generate_rule(&result.result[0]).expect("generated no-op"),
        input
    );
}

#[test]
fn structured_nested_markup_tag_content_is_an_exact_same_target_noop() {
    for input in [
        r#"example.com$$div:not(span[tag-content="<b>ads</b>"])"#,
        r#"example.com$$section:has(span[tag-content="<b>ads</b>"])"#,
    ] {
        let rule = parse_structured(input);
        let result = RuleConverter::convert(
            &rule,
            &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
        )
        .expect("structured nested same-target markup no-op");
        assert!(!result.converted, "{input}");
        assert_eq!(
            generate_rule(&result.result[0]).expect("generated no-op"),
            input
        );
    }
}

#[test]
fn raw_converter_builds_the_supported_html_structure_from_default_text() {
    let adguard = RawRuleConverter::convert_to_adg("example.org##^div:has-text(foo)")
        .expect("raw uBO-to-AdGuard conversion");
    assert!(adguard.converted);
    assert_eq!(adguard.result, ["example.org$$div:contains(foo)"]);

    let normalized = RawRuleConverter::convert_to_adg("example.org$$div:has-text(foo)")
        .expect("raw AdGuard HTML alias normalization");
    assert!(normalized.converted);
    assert_eq!(normalized.result, ["example.org$$div:contains(foo)"]);

    let ublock = RawRuleConverter::convert(
        r#"example.org$$div:contains("foo")"#,
        &ParseOptions::default(),
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect("raw AdGuard-to-uBO conversion");
    assert!(ublock.converted);
    assert_eq!(ublock.result, [r#"example.org##^div:has-text("foo")"#]);

    let markup = RawRuleConverter::convert_to_adg(r#"example.org$$div[tag-content="<b>ads</b>"]"#)
        .expect("raw same-target markup no-op");
    assert!(!markup.converted);
    assert_eq!(
        markup.result,
        [r#"example.org$$div[tag-content="<b>ads</b>"]"#]
    );

    let list = RawFilterListConverter::convert(
        "! header\nexample.org##^div:has-text(foo)",
        &FilterListParseOptions::default(),
        &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
    )
    .expect("raw list conversion");
    assert!(list.converted);
    assert_eq!(list.result, "! header\nexample.org$$div:contains(foo)");
}

#[test]
fn ast_converter_requires_structured_html_before_text_pseudo_rewriting() {
    let raw = parse_rule("example.org##^div:has-text(foo)", &ParseOptions::default())
        .expect("default raw HTML body");
    let error = RuleConverter::convert(
        &raw,
        &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
    )
    .expect_err("unstructured AST stays fail-closed");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);
}

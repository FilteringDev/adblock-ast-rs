use adblock_ast::errors::ParseErrorKind;
use adblock_ast::generator::{generate_cosmetic_rule, generate_rule};
use adblock_ast::nodes::{
    AdblockSyntax, CosmeticRule, CosmeticRuleSeparator, PseudoClassArgument, Rule, RuleCategory,
    RuleMetadata, SimpleSelector, Value,
};
use adblock_ast::parser::{
    ParseMode, ParserOptions, parse_cosmetic_rule, parse_cosmetic_rule_at, parse_filter_list,
    parse_rule,
};

fn html_options() -> ParserOptions {
    ParserOptions {
        parse_html_filtering_bodies: true,
        ..ParserOptions::default()
    }
}

fn cosmetic(input: &str) -> CosmeticRule {
    parse_cosmetic_rule(input, &html_options()).expect(input)
}

fn round_trip(input: &str, expected: &str) {
    let parsed = parse_rule(input, &html_options()).expect(input);
    assert_eq!(parsed.category(), RuleCategory::Cosmetic, "{input}");
    assert_eq!(generate_rule(&parsed).expect(input), expected, "{input}");

    let reparsed = parse_rule(expected, &html_options()).expect(expected);
    assert_eq!(reparsed.syntax(), parsed.syntax(), "{expected}");
    assert_eq!(reparsed.category(), RuleCategory::Cosmetic, "{expected}");
}

#[test]
fn round_trips_every_element_hiding_separator_and_exception() {
    for input in [
        "##.ad",
        "#@#.ad",
        "#?#div:has(.ad)",
        "#@?#div:has(.ad)",
        "[$app=browser]example.org#?#div:has(.ad)",
        "[$domain=example]#@?#div:has(.ad)",
    ] {
        round_trip(input, input);
    }

    assert_eq!(cosmetic("##.ad").metadata().syntax, AdblockSyntax::Common);
    let CosmeticRule::ElementHiding(modified) = cosmetic("[$app=browser]example.org#?#div") else {
        panic!("modified element hiding");
    };
    assert_eq!(modified.metadata.syntax, AdblockSyntax::AdGuard);
}

#[test]
fn round_trips_regex_domain_modifier_without_losing_selector_syntax() {
    let input = r#"[$domain=/anilife[0-9]+\.tv/]##*[class^="partner-banner-"]"#;
    round_trip(input, input);

    let CosmeticRule::ElementHiding(element) = cosmetic(input) else {
        panic!("element hiding");
    };
    let modifiers = element.modifiers.as_ref().expect("AdGuard modifiers");
    assert_eq!(modifiers.children.len(), 1);
    assert_eq!(modifiers.children[0].name.value, "domain");
    assert_eq!(
        modifiers.children[0]
            .value
            .as_ref()
            .expect("domain value")
            .value,
        r#"/anilife[0-9]+\.tv/"#
    );
    assert!(element.domains.children.is_empty());
    assert_eq!(
        element.body.selector.value,
        r#"*[class^="partner-banner-"]"#
    );
}

#[test]
fn identifies_bare_regex_domains_as_ublock_origin_syntax() {
    let input = r#"/anilife[0-9]+\.tv/##*[class^="partner-banner-"]"#;
    round_trip(input, input);

    let CosmeticRule::ElementHiding(element) = cosmetic(input) else {
        panic!("element hiding");
    };
    assert_eq!(element.metadata.syntax, AdblockSyntax::UBlockOrigin);
    assert!(element.modifiers.is_none());
    assert_eq!(element.domains.children.len(), 1);
    assert_eq!(
        element.domains.children[0].value.value,
        r#"/anilife[0-9]+\.tv/"#
    );
    assert_eq!(
        element.body.selector.value,
        r#"*[class^="partner-banner-"]"#
    );

    let malformed_selector = r#"/anilife[0-9]+\.tv/##*[class^="partner-banner-""#;
    let CosmeticRule::ElementHiding(element) = cosmetic(malformed_selector) else {
        panic!("element hiding");
    };
    assert_eq!(element.metadata.syntax, AdblockSyntax::UBlockOrigin);
    assert_eq!(element.body.selector.value, r#"*[class^="partner-banner-""#);

    let tolerant = ParserOptions {
        mode: ParseMode::Tolerant,
        ..ParserOptions::default()
    };
    let Rule::Invalid(invalid) =
        parse_rule(r#"/anilife[0-9]+\.tv/##"#, &tolerant).expect("tolerant rule")
    else {
        panic!("invalid rule");
    };
    assert_eq!(invalid.metadata.syntax, AdblockSyntax::UBlockOrigin);
}

#[test]
fn parses_and_compactly_generates_adguard_and_abp_css_bodies() {
    round_trip(
        " [$app=browser]example.org#$# .banner { color: red; } ",
        "[$app=browser]example.org#$#.banner { color: red; }",
    );
    round_trip(
        "example.org#@$#.banner { remove: true; }",
        "example.org#@$#.banner { remove: true; }",
    );
    round_trip(
        "example.org#$#@media screen and (width > 10px) { .banner { display: none } }",
        "example.org#$#@media screen and (width > 10px) { .banner { display: none } }",
    );
    round_trip(
        "example.org#$?#.banner { color: red }",
        "example.org#$?#.banner { color: red }",
    );
    round_trip(
        "example.org#@$?#.banner { remove: true }",
        "example.org#@$?#.banner { remove: true; }",
    );
    let CosmeticRule::CssInjection(extended) = cosmetic("example.org#$?#.banner { color: red }")
    else {
        panic!("extended AdGuard CSS");
    };
    assert_eq!(extended.metadata.syntax, AdblockSyntax::AdGuard);
    assert_eq!(
        extended.separator.value,
        CosmeticRuleSeparator::AdGuardExtendedCssInjection
    );
    let CosmeticRule::CssInjection(extended_exception) =
        cosmetic("example.org#@$?#.banner { color: red }")
    else {
        panic!("extended AdGuard CSS exception");
    };
    assert_eq!(
        extended_exception.separator.value,
        CosmeticRuleSeparator::AdGuardExtendedCssInjectionException
    );
    round_trip(
        "example.org##.ad { display: none }",
        "example.org##.ad { display: none }",
    );
    round_trip(
        "example.org#@#.ad { remove:true; }",
        "example.org#@#.ad { remove:true; }",
    );
    let CosmeticRule::CssInjection(spaced) = cosmetic("example.org#@#.ad { remove: true; }") else {
        panic!("spaced ABP declaration remains an ordinary style body");
    };
    assert!(!spaced.body.remove);

    let rule = cosmetic("example.org#$#.banner { color: red }");
    let CosmeticRule::CssInjection(mut css) = rule else {
        panic!("CSS injection");
    };
    css.metadata = RuleMetadata::new(AdblockSyntax::AdblockPlus);
    css.separator = Value::new(CosmeticRuleSeparator::ElementHiding);
    assert_eq!(
        generate_cosmetic_rule(&CosmeticRule::CssInjection(css)).unwrap(),
        "example.org##.banner { color: red }"
    );
    let CosmeticRule::CssInjection(abp) = cosmetic("example.org##.ad { color: red }") else {
        panic!("ABP CSS");
    };
    assert_eq!(abp.metadata.syntax, AdblockSyntax::AdblockPlus);
    assert_eq!(abp.separator.value, CosmeticRuleSeparator::ElementHiding);
}

#[test]
fn parses_ubo_actions_and_canonicalizes_prefix_media_ordering() {
    round_trip(
        "example.org##:matches-media(screen) .banner:style(color: red)",
        "example.org##:matches-media(screen) .banner:style(color: red)",
    );
    round_trip(
        "example.org#@#.banner:matches-media((max-width: 10px)):remove()",
        "example.org#@#.banner:matches-media((max-width: 10px)):remove()",
    );
    round_trip(
        "example.org##.banner:matches-media(screen)",
        "example.org##.banner:matches-media(screen)",
    );
    round_trip(
        "example.org##.outer:has-text(x):matches-media(screen) > .child:style(color: red)",
        "example.org##.outer:has-text(x):matches-media(screen) > .child:style(color: red)",
    );

    let CosmeticRule::CssInjection(rule) =
        cosmetic("example.org##:matches-media(screen) .banner:style(display: func((a), 'x)'))")
    else {
        panic!("uBO CSS");
    };
    assert_eq!(rule.body.selector.value, ".banner");
    assert_eq!(
        rule.body.media_query.as_ref().expect("media").value,
        "screen"
    );
    assert_eq!(rule.body.declarations.value, "display: func((a), 'x)')");
}

#[test]
fn parses_extended_ubo_actions_abp_css_and_matches_path_modifiers() {
    round_trip(
        "example.org#?#.réclame:style(color: red)",
        "example.org#?#.réclame:style(color: red)",
    );
    round_trip(
        "example.org#@?#:matches-path(/shop) .réclame:remove()",
        "example.org#@?#:matches-path(/shop) .réclame:remove()",
    );
    round_trip(
        "example.org#?#.réclame { color: red }",
        "example.org#?#.réclame { color: red }",
    );
    round_trip(
        "example.org#?#:not(:matches-path(/ad)) .réclame",
        "example.org#?#:not(:matches-path(/ad)) .réclame",
    );

    let CosmeticRule::ElementHiding(rule) = cosmetic("example.org#?#:matches-path(/shop) .réclame")
    else {
        panic!("matches-path element");
    };
    assert_eq!(rule.metadata.syntax, AdblockSyntax::UBlockOrigin);
    assert_eq!(rule.body.selector.value, ".réclame");
    let modifier = &rule.modifiers.as_ref().expect("modifier").children[0];
    assert_eq!(modifier.name.value, "matches-path");
    assert_eq!(modifier.value.as_ref().expect("value").value, "/shop");
}

#[test]
fn round_trips_raw_javascript_and_html_bodies() {
    round_trip(
        "[$app=browser]example.org#%#const ads = document.querySelectorAll('.ad')",
        "[$app=browser]example.org#%#const ads = document.querySelectorAll('.ad')",
    );
    round_trip(
        "example.org#@%#window.removeAds()",
        "example.org#@%#window.removeAds()",
    );
    round_trip("example.org$$div.ad", "example.org$$div.ad");
    round_trip(
        "example.org$@$script[data-ad]",
        "example.org$@$script[data-ad]",
    );
    round_trip("example.org##^div.ad", "example.org##^div.ad");
    round_trip("example.org#@#^script.ad", "example.org#@#^script.ad");
    round_trip(
        "[$app=browser]example.org$$div.ad",
        "[$app=browser]example.org$$div.ad",
    );

    let CosmeticRule::HtmlFiltering(rule) = cosmetic("example.org##^div.ad") else {
        panic!("HTML filtering");
    };
    assert_eq!(rule.body.selector.value, "div.ad");
}

#[test]
fn html_selector_structure_is_opt_in_and_preserves_raw_text() {
    let raw = parse_cosmetic_rule(
        "example.org$$ div.ad, span[data-kind='ad'] ",
        &ParserOptions::default(),
    )
    .unwrap();
    let CosmeticRule::HtmlFiltering(raw) = raw else {
        panic!("HTML filtering");
    };
    assert_eq!(raw.body.selector.value, "div.ad, span[data-kind='ad']");
    assert!(raw.body.parsed_selector.is_none());
    assert_eq!(
        generate_cosmetic_rule(&CosmeticRule::HtmlFiltering(raw)).unwrap(),
        "example.org$$div.ad, span[data-kind='ad']"
    );

    let parsed = cosmetic("example.org$$ div.ad, span[data-kind='ad'] ");
    let CosmeticRule::HtmlFiltering(html) = parsed else {
        panic!("HTML filtering");
    };
    let list = html
        .body
        .parsed_selector
        .as_ref()
        .expect("structured selector");
    assert_eq!(list.children.len(), 2);
    assert_eq!(html.body.selector.value, list.raw.as_deref().unwrap());
    assert_eq!(list.raw.as_deref(), Some("div.ad, span[data-kind='ad']"));
}

#[test]
fn parses_and_generates_compounds_combinators_and_nested_pseudos() {
    for (input, expected) in [
        (
            r#"example.org$$div.ad#promo[data-kind="ad" i] > a:hover + span"#,
            r#"example.org$$div.ad#promo[data-kind="ad" i] > a:hover + span"#,
        ),
        (
            "example.org$$header .promotion[data-kind=ad], footer>span",
            "example.org$$header .promotion[data-kind=ad], footer > span",
        ),
        (
            "example.org$$div:not(.ad, [hidden]):has(section > span:hover)",
            "example.org$$div:not(.ad, [hidden]):has(section > span:hover)",
        ),
        (
            "example.org$$article:has(> .ad, + [data-slot='ad'])",
            "example.org$$article:has(> .ad, + [data-slot='ad'])",
        ),
        (
            "example.org$$séction.广告[data-值='公开'] ~ lien:focus",
            "example.org$$séction.广告[data-值='公开'] ~ lien:focus",
        ),
        (
            "example.org$$div.\u{a0}:h\\61s(.ad)",
            "example.org$$div.\u{a0}:has(.ad)",
        ),
        (
            "example.org$$div:not(\u{a0})",
            "example.org$$div:not(\u{a0})",
        ),
        (
            r#"example.org$$a[data-label="a\22 b"].\31 0"#,
            r#"example.org$$a[data-label="a\"b"].\31 0"#,
        ),
        (
            r#"example.org$$a[data-kind=ad \69]"#,
            r#"example.org$$a[data-kind=ad i]"#,
        ),
        (
            r#"example.org$$a[data-label="a\0 b"]"#,
            "example.org$$a[data-label=\"a\u{fffd}b\"]",
        ),
    ] {
        round_trip(input, expected);
    }
}

#[test]
fn html_selector_values_decode_css_escapes_from_retained_raw_lexemes() {
    let CosmeticRule::HtmlFiltering(html) =
        cosmetic(r#"example.org$$div.\31 0[data-label="a\22 b"]:h\61s(.ad)"#)
    else {
        panic!("HTML filtering");
    };
    let compound = &html.body.parsed_selector.as_ref().unwrap().children[0].compounds[0];
    let SimpleSelector::Class(class) = &compound.children[1] else {
        panic!("class selector");
    };
    assert_eq!(class.value, "10");
    assert_eq!(class.raw.as_deref(), Some(r".\31 0"));

    let SimpleSelector::Attribute(attribute) = &compound.children[2] else {
        panic!("attribute selector");
    };
    assert_eq!(attribute.value.as_ref().unwrap().value.value, "a\"b");
    assert_eq!(
        attribute.value.as_ref().unwrap().value.raw.as_deref(),
        Some(r#""a\22 b""#)
    );

    let SimpleSelector::PseudoClass(pseudo) = &compound.children[3] else {
        panic!("pseudo-class selector");
    };
    assert_eq!(pseudo.name.value, "has");
    assert_eq!(pseudo.raw.as_deref(), Some(r":h\61s(.ad)"));
}

#[test]
fn html_pseudo_balancing_ignores_closing_parens_in_regex_classes() {
    let input = "example.org##^div:contains(/a[)]b/).ad";
    round_trip(input, input);

    let CosmeticRule::HtmlFiltering(html) = cosmetic(input) else {
        panic!("HTML filtering");
    };
    let pseudo = &html.body.parsed_selector.as_ref().unwrap().children[0].compounds[0].children[1];
    let SimpleSelector::PseudoClass(pseudo) = pseudo else {
        panic!("contains pseudo");
    };
    let PseudoClassArgument::Raw(argument) = pseudo.argument.as_ref().unwrap() else {
        panic!("opaque pseudo argument");
    };
    assert_eq!(argument.value, "/a[)]b/");
}

#[test]
fn html_selector_locations_and_raw_follow_parser_toggles() {
    let options = ParserOptions {
        parse_html_filtering_bodies: true,
        include_locations: true,
        include_raw: true,
        ..ParserOptions::default()
    };
    let located = parse_cosmetic_rule_at("example.org$$div.ad", &options, 40).unwrap();
    let html = located.as_html_filtering().expect("HTML filtering");
    let list = html
        .body
        .parsed_selector
        .as_ref()
        .expect("structured selector");
    assert_eq!(list.span.unwrap().start(), 53);
    assert_eq!(list.span.unwrap().end(), 59);
    assert_eq!(list.raw.as_deref(), Some("div.ad"));
    let SimpleSelector::Class(class) = &list.children[0].compounds[0].children[1] else {
        panic!("class selector");
    };
    assert_eq!(class.value, "ad");
    assert_eq!(class.raw.as_deref(), Some(".ad"));
    assert_eq!(class.span.unwrap().start(), 56);
    assert_eq!(class.span.unwrap().end(), 59);

    let no_lexical = ParserOptions {
        parse_html_filtering_bodies: true,
        include_locations: false,
        include_raw: false,
        ..ParserOptions::default()
    };
    let sparse = parse_cosmetic_rule("example.org$$div.ad", &no_lexical).unwrap();
    let html = sparse.as_html_filtering().expect("HTML filtering");
    let list = html
        .body
        .parsed_selector
        .as_ref()
        .expect("structured selector");
    assert!(list.span.is_none());
    assert!(list.raw.is_none());
    assert!(list.children[0].span.is_none());
    assert!(list.children[0].compounds[0].span.is_none());
    assert!(
        list.children[0].compounds[0]
            .children
            .iter()
            .all(|simple| simple.span().is_none())
    );
}

#[test]
fn html_selector_parsing_rejects_empty_and_malformed_selectors_only_when_opted_in() {
    for selector in [
        "div,",
        ",div",
        "div,,span",
        "div >",
        "div + + span",
        "div||span",
        "div[",
        "div[data=]",
        r#"div[data-kind="ad]"#,
        "div:not(",
        "div:has(.ad",
        "div.class)",
        "div..ad",
        "-1",
        "div.-1",
        "div:nth-child( )",
        "div:has",
        "div:not",
        r"div:h\61s",
        "div:has(.ad >)",
        r"div:h\61s(.ad >)",
    ] {
        let input = format!("example.org$${selector}");
        assert!(
            parse_cosmetic_rule(&input, &ParserOptions::default()).is_ok(),
            "{selector}"
        );
        assert!(
            parse_cosmetic_rule(&input, &html_options()).is_err(),
            "{selector}"
        );
    }
    assert!(
        parse_cosmetic_rule(
            "example.org$$div[data-label=\"line\nbreak\"]",
            &html_options(),
        )
        .is_err()
    );
    assert!(parse_cosmetic_rule("example.org$$div:nth-child(2n\n+1)", &html_options(),).is_err());
    for invalid in [
        "example.org$$div[data-label=\"a\0b\"]",
        "example.org$$div:nth-child(2n\0+1)",
    ] {
        assert!(parse_cosmetic_rule(invalid, &html_options()).is_err());
    }
}

#[test]
fn html_selector_generation_uses_semantic_ast_and_rejects_impossible_states() {
    let parsed = cosmetic("example.org$$div.ad > a[data-kind='ad']");
    let CosmeticRule::HtmlFiltering(mut html) = parsed else {
        panic!("HTML filtering");
    };
    let list = html
        .body
        .parsed_selector
        .as_mut()
        .expect("structured selector");
    let SimpleSelector::Class(class) = &mut list.children[0].compounds[0].children[1] else {
        panic!("class selector");
    };
    class.value = "promotion".to_owned();
    assert_eq!(
        generate_cosmetic_rule(&CosmeticRule::HtmlFiltering(html)).unwrap(),
        "example.org$$div.promotion > a[data-kind='ad']"
    );

    let parsed = cosmetic("example.org$$div.ad");
    let CosmeticRule::HtmlFiltering(mut html) = parsed else {
        panic!("HTML filtering");
    };
    html.body.selector.value = "ignored legacy snapshot".to_owned();
    assert_eq!(
        generate_cosmetic_rule(&CosmeticRule::HtmlFiltering(html)).unwrap(),
        "example.org$$div.ad"
    );

    for invalid in ["2n\n+1", "2n\0+1"] {
        let parsed = cosmetic("example.org$$div:nth-child(2n)");
        let CosmeticRule::HtmlFiltering(mut html) = parsed else {
            panic!("HTML filtering");
        };
        let pseudo =
            &mut html.body.parsed_selector.as_mut().unwrap().children[0].compounds[0].children[1];
        let SimpleSelector::PseudoClass(pseudo) = pseudo else {
            panic!("pseudo-class selector");
        };
        let PseudoClassArgument::Raw(argument) = pseudo.argument.as_mut().unwrap() else {
            panic!("opaque pseudo-class argument");
        };
        argument.value = invalid.to_owned();
        assert!(generate_cosmetic_rule(&CosmeticRule::HtmlFiltering(html)).is_err());
    }

    let parsed = cosmetic("example.org$$div.ad");
    let CosmeticRule::HtmlFiltering(mut html) = parsed else {
        panic!("HTML filtering");
    };
    html.body.parsed_selector.as_mut().unwrap().children.clear();
    assert!(generate_cosmetic_rule(&CosmeticRule::HtmlFiltering(html)).is_err());
}

#[test]
fn scriptlet_bodies_take_precedence_over_raw_and_css_dispatch() {
    for input in [
        "example.org#%#//scriptlet('name')",
        "example.org#@#script:inject(name)",
        "example.org##+js(name)",
        "example.org#$#snippet argument",
        "example.org#$#snippet '{'",
        "example.org#$#snippet arg{",
    ] {
        assert!(
            matches!(cosmetic(input), CosmeticRule::Scriptlet(_)),
            "{input}"
        );
    }
}

#[test]
fn rejects_empty_malformed_and_misordered_bodies() {
    for input in [
        "example.org##",
        "example.org#$#.ad {}",
        "example.org#$# { color: red }",
        "example.org#$#.ad { color: 'red }",
        "example.org##.ad:style()",
        "example.org##.ad:remove(arg)",
        "example.org##.ad:style(x):matches-media(screen)",
        "example.org##.ad:remove():style(x)",
        "example.org##:matches-media() .ad:remove()",
        "example.org##:matches-path() .ad",
        "example.org##:matches-path(/a):not(:matches-path(/b)) .ad",
        "example.org##.ad:matches-path(/a)",
    ] {
        assert!(
            parse_cosmetic_rule(input, &html_options()).is_err(),
            "{input}"
        );
    }
}

#[test]
fn rejects_disabled_product_and_html_syntaxes() {
    let disabled_ubo = ParserOptions {
        parse_ubo_specific_rules: false,
        parse_html_filtering_bodies: true,
        ..ParserOptions::default()
    };
    for input in [
        "example.org##+js(name)",
        "example.org##^div",
        "example.org##.ad:style(display:none)",
        r#"/anilife[0-9]+\.tv/##.ad"#,
    ] {
        assert_eq!(
            parse_cosmetic_rule(input, &disabled_ubo)
                .expect_err(input)
                .kind(),
            ParseErrorKind::UnsupportedSyntax
        );
    }

    let disabled_abp = ParserOptions {
        parse_abp_specific_rules: false,
        ..ParserOptions::default()
    };
    assert_eq!(
        parse_cosmetic_rule("example.org#$#snippet", &disabled_abp)
            .expect_err("disabled ABP")
            .kind(),
        ParseErrorKind::UnsupportedSyntax
    );

    assert!(
        parse_cosmetic_rule("example.org$$div", &ParserOptions::default()).is_ok(),
        "raw HTML body must parse with default options"
    );
    let CosmeticRule::HtmlFiltering(html) = cosmetic("example.org$$div[data-ad]") else {
        panic!("raw HTML filtering");
    };
    assert_eq!(html.metadata.syntax, AdblockSyntax::AdGuard);
    assert_eq!(html.body.selector.value, "div[data-ad]");
    assert!(
        parse_cosmetic_rule("example.org##^div", &ParserOptions::default()).is_ok(),
        "uBO raw HTML body must parse with default options"
    );

    let disabled_abp = ParserOptions {
        parse_abp_specific_rules: false,
        ..ParserOptions::default()
    };
    let CosmeticRule::CssInjection(modified_css) =
        parse_cosmetic_rule("[$app]example.org##.ad { display: none }", &disabled_abp).unwrap()
    else {
        panic!("modified AdGuard CSS");
    };
    assert_eq!(modified_css.metadata.syntax, AdblockSyntax::AdGuard);
}

#[test]
fn rejects_adguard_modifiers_with_ubo_bodies() {
    for input in [
        "[$app]example.org##.ad:style(display:none)",
        "[$app]example.org##^div",
    ] {
        assert_eq!(
            parse_cosmetic_rule(input, &html_options())
                .expect_err(input)
                .kind(),
            ParseErrorKind::InvalidSyntax
        );
    }
}

#[test]
fn raw_and_location_toggles_cover_cosmetic_components() {
    let options = ParserOptions {
        include_locations: false,
        include_raw: false,
        parse_html_filtering_bodies: true,
        ..ParserOptions::default()
    };
    for input in [
        "[$app]example.org##.ad",
        "[$app]example.org#$#@media screen {.ad{color:red}}",
        "example.org##.ad:style(color:red)",
        "example.org##^div",
        "example.org#%#run()",
    ] {
        let rule = parse_cosmetic_rule(input, &options).expect(input);
        assert!(rule.metadata().raw.is_none(), "{input}");
        assert!(rule.metadata().span.is_none(), "{input}");
    }

    let located = parse_cosmetic_rule_at(" example.org## .ad ", &options, 50).unwrap();
    assert!(located.metadata().span.is_none());
    let locations =
        parse_cosmetic_rule_at(" example.org## .ad ", &ParserOptions::default(), 50).unwrap();
    let rule = locations.as_element_hiding().expect("element");
    assert_eq!(rule.metadata.span.unwrap().start(), 50);
    assert_eq!(rule.separator.span.unwrap().start(), 62);
    assert_eq!(rule.body.selector.span.unwrap().start(), 65);
}

#[test]
fn rule_integration_discriminates_comments_network_and_tolerant_errors() {
    let list = parse_filter_list(
        "! ## comment\nexample.org##.ad\n||example.org^\nexample.org##.ad:remove(arg)\nexample.org$$div >\n",
        &ParserOptions {
            mode: ParseMode::Tolerant,
            parse_html_filtering_bodies: true,
            ..ParserOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(list.children[0], Rule::Comment(_)));
    assert!(matches!(list.children[1], Rule::Cosmetic(_)));
    assert!(matches!(list.children[2], Rule::Network(_)));
    assert!(matches!(list.children[3], Rule::Invalid(_)));
    assert!(matches!(list.children[4], Rule::Invalid(_)));
    assert!(matches!(list.children[5], Rule::Empty(_)));
}

#[test]
fn generation_rejects_inconsistent_separator_and_empty_semantics() {
    let CosmeticRule::ElementHiding(mut element) = cosmetic("example.org##.ad") else {
        panic!("element");
    };
    element.separator = Value::new(CosmeticRuleSeparator::ElementHidingException);
    assert!(generate_cosmetic_rule(&CosmeticRule::ElementHiding(element)).is_err());

    let CosmeticRule::ElementHiding(mut element) = cosmetic("example.org##.ad") else {
        panic!("element");
    };
    element.body.selector.value.clear();
    assert!(generate_cosmetic_rule(&CosmeticRule::ElementHiding(element)).is_err());
}

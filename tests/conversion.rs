use std::sync::Arc;

use adblock_ast::compatibility_tables::{
    Platform, PlatformDefinition, PlatformRegistry, SpecificPlatform,
};
use adblock_ast::converter::{
    ConversionOptions, FilterListConversionResult, RuleConversionResult, convert_filter_list,
    convert_rule,
};
use adblock_ast::errors::ConversionErrorKind;
use adblock_ast::generator::{generate_filter_list, generate_rule};
use adblock_ast::nodes::{AdblockProduct, NewLine};
use adblock_ast::parser::{ParseMode, ParserOptions, parse_filter_list, parse_rule};
use adblock_ast::validator::{ValidationOptions, validate_rule};
fn parse(input: &str) -> adblock_ast::nodes::Rule {
    parse_rule(input, &ParserOptions::default()).expect("valid test rule")
}

fn convert(input: &str, target: SpecificPlatform) -> (RuleConversionResult, Vec<String>) {
    let rule = parse(input);
    let before = rule.clone();
    let result = convert_rule(&rule, &conversion_options(target))
        .unwrap_or_else(|error| panic!("{input} -> {target:?}: {error:?}"));
    assert_eq!(rule, before, "conversion mutated its input");
    let generated = result
        .rules
        .iter()
        .map(|rule| generate_rule(rule).expect("generator-valid output"))
        .collect();
    (result, generated)
}

fn target_validation(platform: SpecificPlatform) -> ValidationOptions {
    let mut options = ValidationOptions::new(platform);
    if platform.product() == AdblockProduct::AdGuard {
        options = options
            .with_filter_list_trusted(true)
            .with_trusted_resource_eligible(true);
    }
    options
}

fn conversion_options(platform: SpecificPlatform) -> ConversionOptions {
    let options = ConversionOptions::new(platform);
    if platform.product() == AdblockProduct::AdGuard {
        return options
            .with_filter_list_trusted(true)
            .with_trusted_resource_eligible(true);
    }
    options
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn public_contract_defaults_are_safe_and_types_are_send_sync() {
    assert_send_sync::<ConversionOptions>();
    assert_send_sync::<RuleConversionResult>();
    assert_send_sync::<FilterListConversionResult>();
    assert_eq!(
        ConversionOptions::default(),
        ConversionOptions::new(SpecificPlatform::AdgExtChrome)
    );
}

#[test]
fn runtime_targets_convert_by_descriptor_output_syntax() {
    for (target, source, expected) in [
        (
            SpecificPlatform::AdgExtChromeMv3,
            "example.org##+js(set-constant.js, ads, true)",
            "example.org#%#//scriptlet('set-constant', 'ads', 'true')",
        ),
        (
            SpecificPlatform::UboExtChromeMv3,
            "example.org#%#//scriptlet('set-constant', 'ads', 'emptyArr')",
            "example.org##+js(set-constant.js, ads, [])",
        ),
        (
            SpecificPlatform::AbpExtChromeMv3,
            "example.org##+js(set-constant.js, ads, true)",
            "example.org#$#override-property-read ads true",
        ),
        (
            SpecificPlatform::WblockExtSafariMacos,
            "example.org#%#//scriptlet('set-constant', 'ads', 'emptyArr')",
            "example.org##+js(set-constant.js, ads, [])",
        ),
    ] {
        let (result, generated) = convert(source, target);
        assert_eq!(generated, [expected], "{source} -> {target:?}");
        assert!(result.converted);
        assert_eq!(result.target, target);
        assert_eq!(result.target_syntax, target.output_syntax());
        assert_eq!(
            result.target_platform.product(),
            Some(target.product()),
            "actual product identity must remain distinct from output dialect"
        );
    }

    let same_ubo = parse("example.org##+js(set-constant.js, ads, true)");
    let unchanged = convert_rule(
        &same_ubo,
        &ConversionOptions::new(SpecificPlatform::WblockExtSafariVisionos),
    )
    .expect("wBlock accepts its uBlock Origin output dialect");
    assert!(!unchanged.converted);
}

#[test]
fn wblock_content_blockers_reject_extension_runtime_scriptlets() {
    for target in [
        SpecificPlatform::WblockCbMacos,
        SpecificPlatform::WblockCbIos,
        SpecificPlatform::WblockCbIpados,
        SpecificPlatform::WblockCbVisionos,
    ] {
        let error = convert_rule(
            &parse("example.org#%#//scriptlet('set-constant', 'ads', 'true')"),
            &ConversionOptions::new(target),
        )
        .expect_err("native WebKit output cannot execute scriptlets");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedSyntax,
            "{target:?}: {error:?}"
        );
    }
}

#[test]
fn firefox_network_converts_without_inheriting_brave_resources() {
    let (network, generated) = convert("||example.org^$script", SpecificPlatform::FirefoxOsWindows);
    assert_eq!(generated, ["||example.org^$script"]);
    assert_eq!(
        network.target_platform.product(),
        Some(AdblockProduct::Firefox)
    );

    let error = convert_rule(
        &parse("example.org##+js(set-constant.js, ads, true)"),
        &ConversionOptions::new(SpecificPlatform::FirefoxOsWindows),
    )
    .expect_err("Firefox consumer has no admitted scriptlet resources");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);

    let hosts = parse_rule(
        "0.0.0.0 example.org",
        &ParserOptions {
            parse_host_rules: true,
            ..ParserOptions::default()
        },
    )
    .expect("hosts parser");
    let hosts_error = convert_rule(
        &hosts,
        &ConversionOptions::new(SpecificPlatform::FirefoxOsWindows),
    )
    .expect_err("Firefox ETP consumer does not select hosts-list parsing");
    assert_eq!(hosts_error.kind(), ConversionErrorKind::UnsupportedSyntax);
}

#[test]
fn unavailable_runtime_targets_fail_before_conversion_or_noop() {
    for target in [
        SpecificPlatform::AdgExtFirefoxMv3,
        SpecificPlatform::AbpExtFirefoxMv3,
    ] {
        for input in [
            "! comment",
            "example.org#%#//scriptlet('set-constant', 'ads', 'true')",
            "example.org#$#override-property-read ads true",
        ] {
            let error = convert_rule(&parse(input), &ConversionOptions::new(target))
                .expect_err("unavailable target");
            assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);
            assert!(error.message().contains("unavailable"));
        }
    }
}

#[test]
fn custom_runtime_targets_retain_identity_and_availability() {
    let registry = Arc::new(
        PlatformRegistry::builder()
            .with_platform(PlatformDefinition::new(
                "managed_wblock",
                SpecificPlatform::WblockCbMacos,
            ))
            .with_platform(PlatformDefinition::new(
                "managed_unavailable",
                SpecificPlatform::AdgExtFirefoxMv3,
            ))
            .build()
            .expect("custom runtime catalog bases"),
    );
    let wblock =
        ConversionOptions::for_platform(Platform::custom("managed_wblock"), Arc::clone(&registry))
            .expect("available custom wBlock");
    let result = convert_rule(&parse("||example.org^$script"), &wblock)
        .expect("custom wBlock network output");
    assert_eq!(
        generate_rule(&result.rules[0]).unwrap(),
        "||example.org^$script"
    );
    let scriptlet_error = convert_rule(
        &parse("example.org#%#//scriptlet('set-constant', 'ads', 'true')"),
        &wblock,
    )
    .expect_err("custom wBlock content blocker has no scriptlet runtime");
    assert_eq!(
        scriptlet_error.kind(),
        ConversionErrorKind::UnsupportedSyntax
    );

    let unavailable =
        ConversionOptions::for_platform(Platform::custom("managed_unavailable"), registry)
            .expect("known unavailable custom target remains registered");
    let error = convert_rule(&parse("! comment"), &unavailable).expect_err("unavailable custom");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);
}

#[test]
fn mv3_runtime_targets_reject_regex_domain_values() {
    for (source, target) in [
        (
            r#"[$domain=/anilife[0-9]+\.(com|tv)/]##*[class^="partner-banner-"]"#,
            SpecificPlatform::AdgExtChromeMv3,
        ),
        (
            r#"/anilife[0-9]+\.(com|tv)/##.ad"#,
            SpecificPlatform::UboExtChromeMv3,
        ),
        (
            r#"ads$domain=/anilife[0-9]+\.(com|tv)/"#,
            SpecificPlatform::AbpExtChromeMv3,
        ),
    ] {
        let error = convert_rule(&parse(source), &ConversionOptions::new(target))
            .expect_err("MV3 regex domain");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedRegex,
            "{source} on {target:?}: {error:?}"
        );
    }
}

#[test]
fn same_syntax_comments_empty_and_invalid_are_exact_owned_clones() {
    let tolerant = ParserOptions {
        mode: ParseMode::Tolerant,
        ..ParserOptions::default()
    };
    for input in [
        "#%#//scriptlet(\"set-constant\", \"ads\", \"false\")",
        "! comment\r\n",
        "",
    ] {
        let input = input.trim_end_matches(&['\r', '\n'][..]);
        let rule = parse_rule(input, &tolerant).expect("input");
        let result = convert_rule(&rule, &conversion_options(SpecificPlatform::AdgExtChrome))
            .expect("no-op");
        assert!(!result.converted);
        assert_eq!(result.rules, [rule]);
    }

    let invalid = parse_rule("ads$", &tolerant).expect("tolerant invalid");
    let result = convert_rule(
        &invalid,
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .unwrap();
    assert!(!result.converted);
    assert_eq!(result.rules, [invalid]);
}

#[test]
fn raw_conversion_fails_closed_when_regex_capability_is_visible() {
    let raw_options = ParserOptions {
        ignore_network: true,
        ..ParserOptions::default()
    };
    let plain = parse_rule("||example.org^", &raw_options).unwrap();
    assert!(
        convert_rule(&plain, &ConversionOptions::default())
            .unwrap()
            .rules
            == [plain.clone()]
    );

    let regex = parse_rule("/(?<=a)b/", &raw_options).unwrap();
    let error = convert_rule(
        &regex,
        &ConversionOptions::new(SpecificPlatform::AdgExtChromeMv3),
    )
    .expect_err("raw target regex cannot be inspected");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedRegex);
    let exception = parse_rule("@@/(?<=a)b/", &raw_options).unwrap();
    assert_eq!(
        convert_rule(
            &exception,
            &ConversionOptions::new(SpecificPlatform::AdgExtChromeMv3),
        )
        .expect_err("raw exception regex cannot bypass target validation")
        .kind(),
        ConversionErrorKind::UnsupportedRegex
    );
    for input in [r"/(?<=a)b/$script", r"@@/(?<=a)b/$script"] {
        let rule = parse_rule(input, &raw_options).unwrap();
        assert_eq!(
            convert_rule(
                &rule,
                &ConversionOptions::new(SpecificPlatform::AdgExtChromeMv3),
            )
            .expect_err("raw regex modifier suffix")
            .kind(),
            ConversionErrorKind::UnsupportedRegex,
            "{input}"
        );
    }

    let header = parse_rule("ads$header=x:/abc/", &raw_options).unwrap();
    let error = convert_rule(&header, &ConversionOptions::default())
        .expect_err("raw header regex cannot be target-validated");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedRegex);
    let json_replace = parse_rule(r"ads$replace=json:$.items./abc/", &raw_options).unwrap();
    assert_eq!(
        convert_rule(
            &json_replace,
            &ConversionOptions::new(SpecificPlatform::UboExtFirefox),
        )
        .expect_err("raw JSON replacement regex")
        .kind(),
        ConversionErrorKind::UnsupportedRegex
    );

    let cosmetic_options = ParserOptions {
        ignore_cosmetic: true,
        ..ParserOptions::default()
    };
    let cosmetic = parse_rule(r#"/domain\.example/##.ad"#, &cosmetic_options).unwrap();
    let error = convert_rule(&cosmetic, &ConversionOptions::default())
        .expect_err("raw cosmetic regex domain cannot be target-validated");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedRegex);
    let wrapped = parse_rule(
        r#"[$domain=/domain\.example/|plain.example]##.ad"#,
        &cosmetic_options,
    )
    .unwrap();
    assert_eq!(
        convert_rule(&wrapped, &ConversionOptions::default())
            .expect_err("raw wrapped regex domain cannot bypass target validation")
            .kind(),
        ConversionErrorKind::UnsupportedRegex
    );
    let matches_path =
        parse_rule("example.org##:matches-path(/abc/) .ad", &cosmetic_options).unwrap();
    assert_eq!(
        convert_rule(&matches_path, &ConversionOptions::default())
            .expect_err("raw matches-path regex")
            .kind(),
        ConversionErrorKind::UnsupportedRegex
    );
    let scriptlet = parse_rule(
        "example.org#%#//scriptlet('prevent-fetch', '/abc/')",
        &cosmetic_options,
    )
    .unwrap();
    assert_eq!(
        convert_rule(&scriptlet, &ConversionOptions::default())
            .expect_err("raw scriptlet regex")
            .kind(),
        ConversionErrorKind::UnsupportedRegex
    );
}

#[test]
fn unchanged_built_in_targets_still_validate_concrete_support() {
    let rule = parse(r#"[$domain=/anilife[0-9]+\.(com|tv)/]##*[class^="partner-banner-"]"#);
    assert!(validate_rule(&rule, &target_validation(SpecificPlatform::AdgExtChrome),).is_valid());

    let supported =
        convert_rule(&rule, &conversion_options(SpecificPlatform::AdgExtChrome)).unwrap();
    assert!(!supported.converted);
    assert_eq!(supported.rules.as_slice(), std::slice::from_ref(&rule));

    let unsupported =
        convert_rule(&rule, &ConversionOptions::new(SpecificPlatform::AdgCbIos)).unwrap_err();
    assert_eq!(unsupported.kind(), ConversionErrorKind::UnsupportedRegex);
    assert!(unsupported.message().contains("regular expression"));
}

#[test]
fn regex_target_validation_applies_to_unchanged_and_changed_outputs() {
    let lookbehind = parse(r"/(?<=a)b/");
    let legacy = convert_rule(
        &lookbehind,
        &conversion_options(SpecificPlatform::AdgExtChrome),
    )
    .unwrap();
    assert!(!legacy.converted);
    assert_eq!(legacy.rules.as_slice(), std::slice::from_ref(&lookbehind));

    let mv3 = convert_rule(
        &lookbehind,
        &ConversionOptions::new(SpecificPlatform::AdgExtChromeMv3),
    )
    .expect_err("declarative RE2 rejects lookbehind");
    assert_eq!(mv3.kind(), ConversionErrorKind::UnsupportedRegex);

    let wblock = convert_rule(
        &lookbehind,
        &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos),
    )
    .expect_err("wBlock Rust stage rejects lookbehind");
    assert_eq!(wblock.kind(), ConversionErrorKind::UnsupportedRegex);

    let opaque = convert_rule(
        &parse("/abc/"),
        &ConversionOptions::new(SpecificPlatform::AdgOsWindows),
    )
    .expect_err("opaque CoreLibrary regex cannot be proven");
    assert_eq!(opaque.kind(), ConversionErrorKind::UnsupportedRegex);

    let changed = parse("example.org#%#//scriptlet('prevent-fetch', '/(?<=a)b/', 'text/plain')");
    let converted = convert_rule(
        &changed,
        &ConversionOptions::new(SpecificPlatform::UboExtChromeMv3),
    )
    .expect("scriptlet runtime remains JavaScript rather than RE2");
    assert!(converted.converted);
    assert_eq!(
        generate_rule(&converted.rules[0]).unwrap(),
        "example.org##+js(prevent-fetch.js, /(?<=a)b/, text/plain)"
    );

    let malformed = convert_rule(
        &parse("example.org#%#//scriptlet('prevent-fetch', '/(abc/')"),
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect_err("converted malformed scriptlet regex");
    assert_eq!(malformed.kind(), ConversionErrorKind::InvalidRule);
}

#[test]
fn converts_scriptlet_names_and_special_values_between_adguard_and_ubo() {
    let (_, ubo) = convert(
        "example.org#%#//scriptlet('set-constant', 'ads', 'emptyArr')",
        SpecificPlatform::UboExtChrome,
    );

    let (_, quoted_ubo) = convert(
        r#"example.org#%#//scriptlet("set-constant", "foo", "a'b")"#,
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(
        quoted_ubo,
        ["example.org##+js(set-constant.js, foo, 'a\\'b')"]
    );
    parse_rule(&quoted_ubo[0], &ParserOptions::default()).expect("quoted UBO output reparses");
    for value in ["a;b", "a\tb"] {
        let source = format!("example.org#%#//scriptlet('set-constant', 'slot', '{value}')");
        let (_, output) = convert(&source, SpecificPlatform::AbpExtChrome);
        assert_eq!(output.len(), 1);
        let reparsed =
            parse_rule(&output[0], &ParserOptions::default()).expect("strict ABP output");
        assert_eq!(
            generate_rule(&reparsed).unwrap(),
            output[0],
            "ABP delimiter was not escaped safely"
        );
    }
    assert_eq!(ubo, ["example.org##+js(set-constant.js, ads, [])"]);

    let (_, adg) = convert(
        "example.org##+js(set-constant.js, ads, [])",
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(
        adg,
        ["example.org#%#//scriptlet('set-constant', 'ads', 'emptyArr')"]
    );

    let (_, prevent) = convert(
        "example.org#%#//scriptlet('prevent-fetch', '*')",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(prevent, ["example.org##+js(prevent-fetch.js, /^/)"]);
}

#[test]
fn covers_adguard_ubo_and_abp_target_combinations_and_noops() {
    let cases = [
        (
            "example.org#%#//scriptlet('set-constant', 'ads', 'true')",
            SpecificPlatform::AbpExtChrome,
            "example.org#$#override-property-read ads true",
        ),
        (
            "example.org##+js(set-constant.js, ads, true)",
            SpecificPlatform::AbpExtChrome,
            "example.org#$#override-property-read ads true",
        ),
        (
            "example.org#$#override-property-read ads true",
            SpecificPlatform::UboExtChrome,
            "example.org##+js(set-constant.js, ads, true)",
        ),
    ];
    for (input, target, expected) in cases {
        let (_, output) = convert(input, target);
        assert_eq!(output, [expected], "{input}");
    }

    for (input, target) in [
        (
            "example.org##+js(set-constant.js, ads, true)",
            SpecificPlatform::UboExtChrome,
        ),
        (
            "example.org#$#override-property-read ads true",
            SpecificPlatform::AbpExtChrome,
        ),
    ] {
        let rule = parse(input);
        let result = convert_rule(&rule, &ConversionOptions::new(target)).unwrap();
        assert!(!result.converted);
        assert_eq!(result.rules, [rule]);
    }
}

#[test]
fn supported_scriptlet_round_trips_are_semantically_stable() {
    let adguard = parse("example.org#%#//scriptlet('set-constant', 'ads', 'emptyObj')");
    let ubo = convert_rule(
        &adguard,
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .unwrap();
    let round_trip = convert_rule(
        &ubo.rules[0],
        &conversion_options(SpecificPlatform::AdgExtChrome),
    )
    .unwrap();
    assert_eq!(
        generate_rule(&round_trip.rules[0]).unwrap(),
        generate_rule(&adguard).unwrap()
    );

    let original = parse("example.org##+js(set-constant.js, ads, {})");
    let adguard = convert_rule(
        &original,
        &conversion_options(SpecificPlatform::AdgExtChrome),
    )
    .unwrap();
    let round_trip = convert_rule(
        &adguard.rules[0],
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .unwrap();
    assert_eq!(
        generate_rule(&round_trip.rules[0]).unwrap(),
        generate_rule(&original).unwrap()
    );
}

#[test]
fn supports_aliases_and_rejects_unknown_or_missing_scriptlets() {
    let (_, alias) = convert(
        "example.org##+js(ubo-aopr.js, foo)",
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(
        alias,
        ["example.org#%#//scriptlet('abort-on-property-read', 'foo')"]
    );

    let unknown = convert_rule(
        &parse("example.org#%#//scriptlet('not-a-real-scriptlet')"),
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect_err("unknown");
    assert_eq!(unknown.kind(), ConversionErrorKind::UnsupportedScriptlet);
    assert!(unknown.span().is_some());

    let unavailable = convert_rule(
        &parse("example.org#%#//scriptlet('inject-css-in-shadow-dom', '.ad')"),
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect_err("unavailable");
    assert_eq!(
        unavailable.kind(),
        ConversionErrorKind::UnsupportedScriptlet
    );

    let escaped = convert_rule(
        &parse(r#"example.org#%#//scriptlet('set-constant', 'foo', 'a\,b')"#),
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect_err("an odd delimiter escape is not reversible in uBO");
    assert_eq!(escaped.kind(), ConversionErrorKind::UnsupportedScriptlet);
    assert!(escaped.span().is_some());

    assert!(
        parse_rule(
            r#"example.org#$#override-property-read foo bar\"#,
            &ParserOptions::default()
        )
        .is_err(),
        "an ABP trailing escape is not a complete token"
    );
}

#[test]
fn expands_abp_calls_and_escapes_single_call_arguments() {
    let (result, output) = convert(
        r#"example.org#$#log; override-property-read test\ prop false"#,
        SpecificPlatform::AdgExtChrome,
    );
    assert!(result.converted);
    assert_eq!(
        output,
        [
            "example.org#%#//scriptlet('log')",
            "example.org#%#//scriptlet('set-constant', 'test prop', 'false')"
        ]
    );

    let (_, escaped) = convert(
        r#"example.org#$#override-property-read hello\ world false"#,
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(
        escaped,
        ["example.org##+js(set-constant.js, hello world, false)"]
    );

    let (_, adg_empty) = convert(
        "example.org##+js(json-prune.js, ads, , stack)",
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(
        adg_empty,
        ["example.org#%#//scriptlet('json-prune', 'ads', '', 'stack')"]
    );
    let adg_reparsed =
        parse_rule(&adg_empty[0], &ParserOptions::default()).expect("strict AdGuard output");
    assert!(generate_rule(&adg_reparsed).is_ok());

    let (_, abp_empty) = convert(
        "example.org##+js(aopr.js, ads,)",
        SpecificPlatform::AbpExtChrome,
    );
    assert_eq!(abp_empty, ["example.org#$#abort-on-property-read ads ''"]);
    parse_rule(&abp_empty[0], &ParserOptions::default()).expect("strict ABP output");
}

#[test]
fn remaps_remove_and_prune_response_arguments() {
    let (_, remove) = convert(
        r#"example.com##+js(rc, .locked, body\, html, stay)"#,
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(
        remove,
        ["example.com#%#//scriptlet('remove-class', '.locked', 'body, html', 'stay')"]
    );

    let (_, pruned) = convert(
        "example.com##+js(json-prune-fetch-response, a, b, propsToMatch, /foo, stackToMatch, /bar/)",
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(
        pruned,
        ["example.com#%#//scriptlet('json-prune-fetch-response', 'a', 'b', '/foo', '/bar/')"]
    );

    let (_, reverse) = convert(
        "example.com#%#//scriptlet('json-prune-fetch-response', 'a', 'b', '/foo', '/bar/')",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(
        reverse,
        [
            "example.com##+js(json-prune-fetch-response.js, a, b, propsToMatch, /foo, stackToMatch, /bar/)"
        ]
    );
}

#[test]
fn rejects_scriptlet_modifiers_except_the_domain_bridge() {
    let (_, bridged) = convert(
        "[$domain=one.example|~two.example]example.org#%#//scriptlet('set-constant', 'x', 'true')",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(
        bridged,
        ["example.org,one.example,~two.example##+js(set-constant.js, x, true)"]
    );

    let (_, regex_bridge) = convert(
        r#"[$domain=/anilife[0-9]+\.(com|tv)/|other.example]##*[class^="partner-banner-"]"#,
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(
        regex_bridge,
        [r#"/anilife[0-9]+\.(com|tv)/,other.example##*[class^="partner-banner-"]"#]
    );

    let error = convert_rule(
        &parse("[$path=/page]example.org#%#//scriptlet('set-constant', 'x', 'true')"),
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect_err("path is not a domain bridge");
    assert_eq!(error.kind(), ConversionErrorKind::IncompatibleModifier);
}

#[test]
fn converts_network_modifiers_redirects_and_rejects_hosts() {
    let (result, generated) = convert(
        "||example.com^$1p,redirect=1x1.gif",
        SpecificPlatform::AdgExtChrome,
    );
    assert!(result.converted);
    assert_eq!(
        generated,
        ["||example.com^$~third-party,redirect=1x1-transparent.gif"]
    );

    let (_, ubo) = convert(
        "||example.com^$xmlhttprequest,redirect=nooptext",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(ubo, ["||example.com^$xhr,redirect=noop.txt"]);
    let (_, noop_with_type) = convert(
        "||example.com^$image,redirect=nooptext",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(noop_with_type, ["||example.com^$image,redirect=noop.txt"]);
    let (_, noop_without_type) = convert(
        "||example.com^$redirect=nooptext",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(
        noop_without_type,
        ["||example.com^$redirect=noop.txt,image,media,subdocument,stylesheet,script,xhr,other"]
    );
    let (_, abp) = convert(
        "||example.com^$redirect=1x1-transparent.gif",
        SpecificPlatform::AbpExtChrome,
    );
    assert_eq!(
        abp,
        ["||example.com^$rewrite=abp-resource:1x1-transparent-gif"]
    );
    let (_, priority) = convert(
        "||example.com^$script,redirect=noop.js:42",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(priority, ["||example.com^$script,redirect=noop.js:42"]);
    let (_, adg_priority) = convert(
        "||example.com^$script,redirect=noop.js:42",
        SpecificPlatform::AdgExtChrome,
    );
    let (_, rewrite_to_adg) = convert(
        "||example.com^$rewrite=abp-resource:blank-js",
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(rewrite_to_adg, ["||example.com^$redirect=noopjs"]);
    assert_eq!(adg_priority, ["||example.com^$script,redirect=noopjs"]);

    let (_, first) = convert("ads$~1p", SpecificPlatform::UboExtChrome);
    assert_eq!(first, ["ads$3p"]);
    let (_, third) = convert("ads$~third-party", SpecificPlatform::UboExtChrome);
    assert_eq!(third, ["ads$first-party"]);
    let (_, abp_first) = convert("ads$1p", SpecificPlatform::AbpExtChrome);
    assert_eq!(abp_first, ["ads$~third-party"]);
    let (_, csp) = convert(
        "||example.com^$inline-font,inline-script",
        SpecificPlatform::AdgExtChrome,
    );
    let error = convert_rule(
        &parse("ads$~inline-font"),
        &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
    )
    .expect_err("negated inline CSP has no equivalent");
    assert_eq!(error.kind(), ConversionErrorKind::IncompatibleModifier);
    let error = convert_rule(
        &parse("||example.com^$redirect-rule=nooptext"),
        &ConversionOptions::new(SpecificPlatform::AbpExtChrome),
    )
    .expect_err("ABP has no redirect-rule equivalent");
    assert_eq!(error.kind(), ConversionErrorKind::IncompatibleModifier);
    assert_eq!(
        csp,
        [
            "||example.com^$csp=font-src 'self' 'unsafe-eval' http: https: data: blob: mediastream: filesystem:; script-src 'self' 'unsafe-eval' http: https: data: blob: mediastream: filesystem:"
        ]
    );

    let host_options = ParserOptions {
        parse_host_rules: true,
        ..ParserOptions::default()
    };
    let host = parse_rule("0.0.0.0 ads.example", &host_options).unwrap();
    let error = convert_rule(
        &host,
        &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
    )
    .expect_err("hosts are unsupported");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);
}

#[test]
fn converts_cosmetic_variants_and_preserves_structured_html_authority() {
    let (_, css) = convert(
        "example.org##.ad:style(display: none !important)",
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(css, ["example.org#$#.ad { display: none !important }"]);

    let (_, reverse) = convert(
        "example.org#$#.ad { display: none }",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(reverse, ["example.org##.ad:style(display: none)"]);

    let parser = ParserOptions {
        parse_html_filtering_bodies: true,
        ..ParserOptions::default()
    };
    let html = parse_rule("example.org$$div.ad", &parser).unwrap();
    let converted = convert_rule(
        &html,
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect("ordinary structured selector");
    assert_eq!(
        generate_rule(&converted.rules[0]).unwrap(),
        "example.org##^div.ad"
    );
    let adblock_ast::nodes::Rule::Cosmetic(adblock_ast::nodes::CosmeticRule::HtmlFiltering(body)) =
        &converted.rules[0]
    else {
        panic!("HTML rule");
    };
    assert!(body.body.parsed_selector.is_some());
    assert!(body.body.selector.raw.is_none());

    let special = parse("example.org$$div:contains(ad)");
    let error = convert_rule(
        &special,
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect_err("special HTML selector is outside the bounded subset");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);
}

#[test]
fn jsonpath_conversion_is_dialect_aware_and_conservative() {
    let (_, legacy) = convert(
        "example.org##+js(json-prune, ads.items[0])",
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(
        legacy,
        ["example.org#%#//scriptlet('json-prune', 'ads.items[0]')"]
    );

    let v2 = parse("example.org##+js(json-prune, v2:$.ads[0])");
    let denied = convert_rule(&v2, &ConversionOptions::new(SpecificPlatform::AdgExtChrome))
        .expect_err("v2 requires trust");
    assert_eq!(denied.kind(), ConversionErrorKind::UnsupportedJsonPath);

    let trusted = ConversionOptions::new(SpecificPlatform::AdgExtChrome)
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true)
        .with_jsonpath_assignment_allowed(true);
    let converted = convert_rule(&v2, &trusted).expect("bounded trusted v2 conversion");
    assert_eq!(
        generate_rule(&converted.rules[0]).unwrap(),
        "example.org#%#//scriptlet('json-prune', '$.ads[0]', '', '', 'jsonpath')"
    );

    let abp = parse("example.org#$#json-prune $.ads");
    let error = convert_rule(
        &abp,
        &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
    )
    .expect_err("ABP raw path is conservative");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedJsonPath);

    let assignment = parse("example.org##+js(json-prune, ads=1)");
    let error =
        convert_rule(&assignment, &trusted).expect_err("assignment is outside conversion subset");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedJsonPath);
}

#[test]
fn filter_list_conversion_is_ordered_transactional_and_preserves_newlines() {
    let input = "! header\r\n#$#log; log\r\nx##+js(ubo-aopr.js, ad)\rfinal";
    let list = parse_filter_list(input, &ParserOptions::default()).unwrap();
    let before = list.clone();
    let converted =
        convert_filter_list(&list, &conversion_options(SpecificPlatform::AdgExtChrome)).unwrap();
    assert_eq!(list, before);
    assert!(converted.converted);
    let generated = generate_filter_list(&converted.filter_list).unwrap();
    assert_eq!(
        generated,
        "! header\r\n#%#//scriptlet('log')\r\n#%#//scriptlet('log')\r\nx#%#//scriptlet('abort-on-property-read', 'ad')\rfinal"
    );
    assert_eq!(
        converted.filter_list.children[1].newline(),
        Some(NewLine::CrLf)
    );
    assert_eq!(
        converted.filter_list.children[2].newline(),
        Some(NewLine::CrLf)
    );
    assert_eq!(converted.filter_list.children[4].newline(), None);
    assert!(converted.filter_list.span.is_none());
    assert!(converted.filter_list.raw.is_none());

    for newline in ["\r\n", "\n", "\r"] {
        let input = format!("#$#log; log{newline}trailing");
        let list = parse_filter_list(&input, &ParserOptions::default()).unwrap();
        let converted =
            convert_filter_list(&list, &conversion_options(SpecificPlatform::AdgExtChrome))
                .unwrap();
        assert_eq!(
            generate_filter_list(&converted.filter_list).unwrap(),
            format!("#%#//scriptlet('log'){newline}#%#//scriptlet('log'){newline}trailing")
        );
    }
    let no_final = parse_filter_list("#$#log; log", &ParserOptions::default()).unwrap();
    let converted = convert_filter_list(
        &no_final,
        &conversion_options(SpecificPlatform::AdgExtChrome),
    )
    .expect("no final newline");
    assert_eq!(
        generate_filter_list(&converted.filter_list).unwrap(),
        "#%#//scriptlet('log')\n#%#//scriptlet('log')"
    );

    let transaction = parse_filter_list(
        "#$#log; log\n0.0.0.0 ads.example\n",
        &ParserOptions {
            parse_host_rules: true,
            ..ParserOptions::default()
        },
    )
    .unwrap();
    let snapshot = transaction.clone();
    assert!(convert_filter_list(&transaction, &ConversionOptions::default()).is_err());
    assert_eq!(transaction, snapshot);
}

#[test]
fn converted_outputs_are_generator_and_validator_valid_and_have_cleared_rule_sources() {
    let (result, _) = convert(
        "example.org##+js(set-constant.js, ads, [])",
        SpecificPlatform::AdgExtChrome,
    );
    let rule = &result.rules[0];
    assert!(rule.metadata().span.is_none());
    assert!(rule.metadata().raw.is_none());
    assert!(generate_rule(rule).is_ok());
    assert!(validate_rule(rule, &target_validation(SpecificPlatform::AdgExtChrome)).is_valid());
    let scriptlet = rule.as_cosmetic().unwrap().as_scriptlet().unwrap();
    assert!(scriptlet.body.span.is_none());
    assert!(scriptlet.body.raw.is_none());
    assert!(
        scriptlet
            .body
            .children
            .iter()
            .all(|call| call.span.is_none() && call.raw.is_none())
    );
}

#[test]
fn common_network_modifier_conversion_is_product_specific() {
    let adg = convert("ads$document", SpecificPlatform::AdgExtChrome).1;
    assert_eq!(adg, ["ads$document"]);

    let ubo = convert("ads$document", SpecificPlatform::UboExtChrome).1;
    assert_eq!(ubo, ["ads$document"]);

    let error = convert_rule(
        &parse("ads$doctype"),
        &ConversionOptions::new(SpecificPlatform::AbpExtChrome),
    )
    .expect_err("unknown modifier");
    assert_eq!(error.kind(), ConversionErrorKind::IncompatibleModifier);
    assert_ne!(error.span(), None);
}

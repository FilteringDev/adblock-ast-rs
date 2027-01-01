use adblock_ast::compatibility_tables::{ResourceType, SpecificPlatform, redirects};
use adblock_ast::converter::{ConversionOptions, convert_rule};
use adblock_ast::errors::{ConversionErrorKind, ValidationErrorKind};
use adblock_ast::generator::generate_rule;
use adblock_ast::nodes::{CosmeticRule, Parameter, PseudoClassArgument, Rule, SimpleSelector};
use adblock_ast::parser::{ParserOptions, parse_rule};
use adblock_ast::validator::{ValidationOptions, validate_rule};

fn parse(input: &str) -> adblock_ast::nodes::Rule {
    parse_rule(input, &ParserOptions::default()).expect("valid test rule")
}

#[test]
fn conversion_follows_webkit_runtime_and_safari_dnr_lanes() {
    for target in [
        SpecificPlatform::WblockCbMacos,
        SpecificPlatform::WblockCbIos,
        SpecificPlatform::WblockCbIpados,
        SpecificPlatform::WblockCbVisionos,
    ] {
        for (input, expected) in [
            (
                "example.org##.ad:has-text(sponsored):remove()",
                ConversionErrorKind::UnsupportedSyntax,
            ),
            (
                "example.org#$#.ad { color: red }",
                ConversionErrorKind::UnsupportedSyntax,
            ),
            (
                r#"/ads[0-9]+\.example/##.ad"#,
                ConversionErrorKind::UnsupportedRegex,
            ),
            (
                "ads$redirect=noop.js",
                ConversionErrorKind::UnsupportedSyntax,
            ),
            (
                "ads$removeparam=utm_source",
                ConversionErrorKind::UnsupportedSyntax,
            ),
            (
                "example.org$$div.ad",
                ConversionErrorKind::UnsupportedSyntax,
            ),
        ] {
            let error = convert_rule(&parse(input), &ConversionOptions::new(target))
                .expect_err("native WebKit lane must reject runtime or DNR-only output");
            assert_eq!(error.kind(), expected, "{input} -> {target:?}: {error:?}");
        }
    }

    for (input, expected) in [
        ("ads$redirect=noop.js", "ads$redirect=noop.js,script"),
        ("ads$removeparam=utm_source", "ads$removeparam=utm_source"),
    ] {
        let result = convert_rule(
            &parse(input),
            &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos),
        )
        .expect("Safari DNR action");
        assert_eq!(
            generate_rule(&result.rules[0]).expect("generated output"),
            expected
        );
    }

    let trusted = ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos)
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true);
    let untrusted_error = convert_rule(
        &parse("example.org#%#globalThis.ads = false"),
        &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos),
    )
    .expect_err("raw JavaScript requires exact trust");
    assert_eq!(
        untrusted_error.kind(),
        ConversionErrorKind::InvalidConfiguration
    );
    let trusted_error = convert_rule(&parse("example.org#%#globalThis.ads = false"), &trusted)
        .expect_err("raw JavaScript has no safe uBlock output bridge");
    assert_eq!(trusted_error.kind(), ConversionErrorKind::UnsupportedSyntax);

    for input in [
        "##.ad:has-text(sponsored)",
        "##.ad:remove()",
        "##.ad { display: none }",
    ] {
        assert_eq!(
            convert_rule(
                &parse(input),
                &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos),
            )
            .expect_err("generic wBlock procedural input")
            .kind(),
            ConversionErrorKind::UnsupportedSyntax
        );
    }

    let ignored = parse_rule(
        "example.org#%#globalThis.ads = false",
        &ParserOptions {
            ignore_cosmetic: true,
            ..ParserOptions::default()
        },
    )
    .expect("intentionally raw cosmetic");
    let raw_error = convert_rule(
        &ignored,
        &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos),
    )
    .expect_err("raw cosmetic cannot leak through wBlock conversion");
    assert_eq!(raw_error.kind(), ConversionErrorKind::UnsupportedSyntax);
}

#[test]
fn scriptlet_conversion_emits_only_admitted_ubo_spellings() {
    let options = ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos);
    for (input, expected) in [
        (
            "example.org#$#override-property-read ads true",
            "example.org##+js(set-constant.js, ads, true)",
        ),
        (
            "example.org#%#//scriptlet('prevent-fab-3.2.0')",
            "example.org##+js(nofab.js)",
        ),
    ] {
        let result = convert_rule(&parse(input), &options)
            .unwrap_or_else(|error| panic!("{input}: {error:?}"));
        assert_eq!(
            generate_rule(&result.rules[0]).expect("generated output"),
            expected
        );
    }
    for input in [
        "example.org#%#//scriptlet('prevent-popads-net')",
        "example.org#%#//scriptlet('log', 'ads')",
    ] {
        let error = convert_rule(&parse(input), &options).expect_err("no wBlock spelling exists");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedScriptlet,
            "{input}: {error:?}"
        );
    }
}

#[test]
fn exact_domain_scoped_script_text_html_lowers_through_scriptlet_conversion() {
    for (input, output, semantic_text) in [
        (
            "example.org##^script:has-text(ads)",
            "example.org##+js(remove-node-text, script, ads)",
            "ads",
        ),
        (
            "example.org##^script:has-text(/ads/)",
            "example.org##+js(remove-node-text, script, /ads/)",
            "/ads/",
        ),
        (
            r#"example.org##^script:has-text("/ads/")"#,
            r"example.org##+js(remove-node-text, script, \/ads\/)",
            r"\/ads\/",
        ),
        (
            r#"example.org##^script:has-text("a.b[0]+$")"#,
            r"example.org##+js(remove-node-text, script, a\.b\[0\]\+\$)",
            r"a\.b\[0\]\+\$",
        ),
        (
            "example.org##^script:has-text(' foo ')",
            "example.org##+js(remove-node-text, script, ' foo ')",
            " foo ",
        ),
        (
            "example.org##^script:has-text( ads )",
            "example.org##+js(remove-node-text, script, ads)",
            "ads",
        ),
        (
            r#"example.org##^script:has-text(" /ads/ ")"#,
            r"example.org##+js(remove-node-text, script, ' \/ads\/ ')",
            " \\/ads\\/ ",
        ),
    ] {
        let rule = parse_rule(
            input,
            &ParserOptions {
                parse_html_filtering_bodies: true,
                ..ParserOptions::default()
            },
        )
        .expect("structured wBlock HTML input");
        let result = convert_rule(
            &rule,
            &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos),
        )
        .unwrap_or_else(|error| panic!("{input}: {error:?}"));
        assert!(result.converted);
        assert_eq!(result.rules.len(), 1);
        assert_eq!(
            generate_rule(&result.rules[0]).expect("generated scriptlet"),
            output,
            "{input}"
        );

        let reparsed = parse_rule(output, &ParserOptions::default())
            .unwrap_or_else(|error| panic!("{output}: {error:?}"));
        let Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) = reparsed else {
            panic!("{output} must parse as a scriptlet")
        };
        let Some(Parameter::Value(text_match)) = scriptlet
            .body
            .children
            .first()
            .and_then(|call| call.children.get(2))
        else {
            panic!("{output} must contain a text-match argument")
        };
        assert_eq!(text_match.value, semantic_text, "{input}");
    }
}

#[test]
fn wblock_html_lowering_rejects_non_exact_shapes_and_values() {
    let options = ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos);
    for input in [
        "##^script:has-text(ads)",
        "~example.org##^script:has-text(ads)",
        "example.*##^script:has-text(ads)",
        "example.org#@#^script:has-text(ads)",
        "example.org##^div:has-text(ads)",
        "example.org##^script:contains(ads)",
        r"example.org##^scr\ipt:has-text(ads)",
        r"example.org##^script:has\-text(ads)",
        "example.org##^script:has-text(foo,bar)",
        "example.org##^script.foo:has-text(ads)",
        "example.org##^script:has-text(ads):hover",
        "example.org##^script:has-text(ads) > div",
        "example.org##^script:has-text(ads),script:has-text(other)",
        "example.org##^div",
        "example.org$$div.ad",
    ] {
        let parser = ParserOptions {
            parse_html_filtering_bodies: true,
            ..ParserOptions::default()
        };
        let parsed = parse_rule(input, &parser).unwrap_or_else(|error| {
            panic!("{input} should parse before fail-closed conversion: {error:?}")
        });
        let error = match convert_rule(&parsed, &options) {
            Ok(result) => panic!("{input}: unexpectedly {result:?}"),
            Err(error) => error,
        };
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedSyntax,
            "{input}: {error:?}"
        );
    }
    let malformed = parse("/ads/$uritransform=not-a-transform");
    let error = convert_rule(
        &malformed,
        &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos)
            .with_filter_list_trusted(true),
    )
    .expect_err("malformed transform must not use the runtime regex waiver");
    assert_ne!(
        error.kind(),
        ConversionErrorKind::UnsupportedRegex,
        "{error:?}"
    );

    for input in [
        "example.org##^script:has-text()",
        r#"example.org##^script:has-text("ads""#,
        "example.org##^script:has-text(ads):remove()",
        "example.org##^script:has-text(/[/)",
    ] {
        assert!(
            parse_rule(
                input,
                &ParserOptions {
                    parse_html_filtering_bodies: true,
                    ..ParserOptions::default()
                },
            )
            .is_err(),
            "{input} must fail closed during structured parsing"
        );
    }
    let invalid_regex = "example.org##^script:has-text(/ads/z)";
    let source = parse_rule(
        invalid_regex,
        &ParserOptions {
            parse_html_filtering_bodies: true,
            ..ParserOptions::default()
        },
    )
    .expect("unsupported regex must still parse as source HTML");
    let error = convert_rule(&source, &options).expect_err("target must reject regex flags");
    assert_eq!(error.kind(), ConversionErrorKind::InvalidRule);
}

#[test]
fn wblock_source_html_preserves_literal_versus_regex_has_text_typing() {
    for (input, is_regex) in [
        ("example.org##^script:has-text(/ads/)", true),
        (r#"example.org##^script:has-text("/ads/")"#, false),
    ] {
        let source = parse_rule(
            input,
            &ParserOptions {
                parse_html_filtering_bodies: true,
                ..ParserOptions::default()
            },
        )
        .expect("structured source");
        let Rule::Cosmetic(CosmeticRule::HtmlFiltering(html)) = source else {
            panic!("{input} must be HTML filtering")
        };
        let Some(SimpleSelector::PseudoClass(pseudo)) = html
            .body
            .parsed_selector
            .as_ref()
            .and_then(|selector| selector.children.first())
            .and_then(|complex| complex.compounds.first())
            .and_then(|compound| compound.children.last())
        else {
            panic!("{input} must end in has-text")
        };
        assert_eq!(
            matches!(
                &pseudo.argument,
                Some(PseudoClassArgument::Raw(argument))
                    if !adblock_ast::validator::regex::analyze_regex(
                        argument.value.as_str(),
                        adblock_ast::regex::RegexContext::ProceduralSelector,
                        adblock_ast::regex::RegexProfile::ecmascript_legacy(),
                    )
                    .is_present()
            ),
            !is_regex,
            "{input}"
        );
    }
}

const URI_TRANSFORM: &str =
    r"/^https:\/\/example\.org\/(.*)/$uritransform=//https:\/\/target\.example\/$1/";

fn trusted(platform: SpecificPlatform) -> ValidationOptions {
    ValidationOptions::new(platform)
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true)
}

#[test]
fn uri_transform_requires_trust_on_the_safari_dnr_lane_only() {
    let platform = SpecificPlatform::WblockExtSafariMacos;
    let rule = parse(URI_TRANSFORM);
    let accepted = validate_rule(&rule, &trusted(platform));
    assert!(accepted.is_valid(), "{:?}", accepted.errors);

    let trusted_list_only = ValidationOptions::new(platform).with_filter_list_trusted(true);
    assert!(
        validate_rule(&rule, &trusted_list_only).is_valid(),
        "trusted-list provenance is sufficient for wBlock URL transforms"
    );
    for options in [
        ValidationOptions::new(platform),
        ValidationOptions::new(platform).with_trusted_resource_eligible(true),
    ] {
        let result = validate_rule(&rule, &options);
        assert_eq!(
            result
                .errors
                .iter()
                .map(|error| error.kind())
                .collect::<Vec<_>>(),
            [ValidationErrorKind::TrustRequired]
        );
    }

    // Native content blockers never reach the DNR lane, whatever the trust.
    for options in [
        ValidationOptions::new(SpecificPlatform::WblockCbMacos),
        trusted(SpecificPlatform::WblockCbMacos),
    ] {
        let result = validate_rule(&rule, &options);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .all(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform),
            "{:?}",
            result.errors
        );
    }
}

#[test]
fn uri_transform_conversion_requires_only_trusted_list_provenance() {
    let platform = SpecificPlatform::WblockExtSafariMacos;
    let rule = parse(URI_TRANSFORM);
    let converted = convert_rule(
        &rule,
        &ConversionOptions::new(platform).with_filter_list_trusted(true),
    )
    .expect("trusted wBlock URL transform conversion");
    assert_eq!(converted.rules.len(), 1);
    assert_eq!(generate_rule(&converted.rules[0]).unwrap(), URI_TRANSFORM);

    let error = convert_rule(&rule, &ConversionOptions::new(platform))
        .expect_err("untrusted wBlock URL transform");
    assert_eq!(
        error.kind(),
        ConversionErrorKind::InvalidConfiguration,
        "{error:?}"
    );
    let resource_only = ConversionOptions::new(platform).with_trusted_resource_eligible(true);
    let error = convert_rule(&rule, &resource_only)
        .expect_err("trusted-resource eligibility is not filter-list trust");
    assert_eq!(
        error.kind(),
        ConversionErrorKind::InvalidConfiguration,
        "{error:?}"
    );
}

#[test]
fn uri_transform_values_follow_the_safari_dnr_contract() {
    let options = trusted(SpecificPlatform::WblockExtSafariMacos);
    for input in [
        "/ads/$uritransform=//ok/",
        "/ads/$uritransform=//ok/gi",
        "/ads/$uritransform=///",
        r"/ads/$uritransform=//a\/b/",
        "/ads/$uritransform='//ok/'",
        "@@ads$uritransform",
        "@@/ads/$uritransform=//ok/",
    ] {
        let result = validate_rule(&parse(input), &options);
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
    for input in [
        // The rule pattern is the DNR regex, so it must be one.
        "ads$uritransform=//ok/",
        "/ads/$uritransform",
        "/ads/$uritransform=/ads/ok/",
        "/ads/$uritransform=//ok",
        r"/ads/$uritransform=//ok\/",
        "/ads/$uritransform=//ok/x",
        "/ads/$uritransform=ok",
        "/ads/$uritransform='//ok/",
        "@@ads$uritransform=/ads/ok/",
    ] {
        let result = validate_rule(&parse(input), &options);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::InvalidValue),
            "{input}: {:?}",
            result.errors
        );
    }
}

#[test]
fn uri_transform_rejects_whole_action_and_parser_conflicts() {
    let options = trusted(SpecificPlatform::WblockExtSafariMacos);
    for input in [
        "/ads/$uritransform=//ok/,redirect=noop.js",
        "/ads/$uritransform=//ok/,redirect-rule=noop.js",
        "/ads/$uritransform=//ok/,rewrite=noop.js",
        "/ads/$uritransform=//ok/,removeparam=utm_source",
        "/ads/$uritransform=//ok/,csp=default-src%20none",
        "/ads/$uritransform=//ok/,popup",
        "/ads/$uritransform=//ok/,ping",
        "/ads/$uritransform=//ok/,requestheader=user-agent:x",
        "/ads/$uritransform=//ok/,responseheader=set-cookie:x",
        "/ads/$uritransform=//ok/,websocket",
    ] {
        let rule = parse(input);
        let result = validate_rule(&rule, &options);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::InvalidValue),
            "{input}: {:?}",
            result.errors
        );
        let error = convert_rule(
            &rule,
            &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos)
                .with_filter_list_trusted(true),
        )
        .expect_err("conflicting transform must not reach the regex-warning waiver");
        assert_ne!(
            error.kind(),
            ConversionErrorKind::UnsupportedRegex,
            "{input}: {error:?}"
        );
    }

    for input in [
        "/ads/$uritransform=//ok/,script",
        "/ads/$uritransform=//ok/,~ping",
        "/ads/$uritransform=//ok/,~popup",
        "/ads/$uritransform=//ok/,~object",
        "/ads/$uritransform=//ok/,css",
        "/ads/$uritransform=//ok/,frame",
        "/ads/$uritransform=//ok/,main_frame",
        "/ads/$uritransform=//ok/,sub_frame",
        "/ads/$uritransform=//ok/,~main_frame",
        "/ads/$uritransform=//ok/,~sub_frame",
        "/ads/$uritransform=//ok/,xhr",
        "/ads/$uritransform=//ok/,domain=example.org",
        "/ads/$uritransform=//ok/,to=example.org",
        "/ads/$uritransform=//ok/,third-party",
        "/ads/$uritransform=//ok/,~third-party",
    ] {
        let result = validate_rule(&parse(input), &options);
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
}

#[test]
fn uri_transform_rejects_positive_only_types_and_unmapped_raw_options() {
    let options = trusted(SpecificPlatform::WblockExtSafariMacos);
    for input in [
        "/ads/$uritransform=//ok/,popup",
        "/ads/$uritransform=//ok/,popunder",
        "/ads/$uritransform=//ok/,object",
        "/ads/$uritransform=//ok/,object-subrequest",
        "/ads/$uritransform=//ok/,ping",
        "/ads/$uritransform=//ok/,beacon",
        "/ads/$uritransform=//ok/,websocket",
        "/ads/$uritransform=//ok/,all",
        "/ads/$uritransform=//ok/,reason=transform",
        "/ads/$uritransform=//ok/,stylesheet=exact",
    ] {
        let result = validate_rule(&parse(input), &options);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::InvalidValue),
            "{input}: {:?}",
            result.errors
        );
    }
}

#[test]
fn uri_transform_rejects_parser_only_raw_option_aliases() {
    let options = trusted(SpecificPlatform::WblockExtSafariMacos);
    for input in [
        "/ads/$uritransform=//ok/,1p",
        "/ads/$uritransform=//ok/,3p",
        "/ads/$uritransform=//ok/,first-party",
        "/ads/$uritransform=//ok/,from=example.org",
        "/ads/$uritransform=//ok/,~1p",
        "/ads/$uritransform=//ok/,~3p",
        "/ads/$uritransform=//ok/,~first-party",
    ] {
        let result = validate_rule(&parse(input), &options);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::InvalidValue),
            "{input}: {:?}",
            result.errors
        );
    }
}

#[test]
fn redirects_use_the_exact_wblock_resource_names() {
    let platform = SpecificPlatform::WblockExtSafariMacos;
    let options = ValidationOptions::new(platform);
    assert_eq!(redirects().all_for_platform(platform).len(), 112);
    assert_eq!(
        redirects()
            .single("noop.js", platform)
            .expect("wBlock stand-in")
            .resource_types,
        [ResourceType::Script, ResourceType::XmlHttpRequest]
    );
    for input in [
        "ads$redirect=noop.js",
        "ads$redirect=noopjs:100",
        "ads$redirect=NoopJS",
        "ads$redirect=google-ima3-dai",
    ] {
        let result = validate_rule(&parse(input), &options);
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
    for input in [
        "ads$redirect=click2load.html",
        "ads$redirect=noop-0.1s.mp3",
        "ads$redirect=brave-fix.js",
    ] {
        assert!(
            !validate_rule(&parse(input), &options).is_valid(),
            "{input}"
        );
    }
}

#[test]
fn redirect_conversion_emits_only_admitted_wblock_names() {
    let options = ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos);
    for (input, expected) in [
        ("ads$redirect=noopjs", "ads$redirect=noop.js,script"),
        (
            "ads$redirect=noop-0.1s.mp3:5",
            "ads$redirect=noopmp3-0.1s:5,media",
        ),
        // No uBO metadata exists, and wBlock narrows a typeless rule itself.
        (
            "ads$redirect=google-ima3-dai",
            "ads$redirect=google-ima3-dai",
        ),
    ] {
        let result = convert_rule(&parse(input), &options)
            .unwrap_or_else(|error| panic!("{input}: {error:?}"));
        assert_eq!(
            generate_rule(&result.rules[0]).expect("generated output"),
            expected
        );
    }
    let error = convert_rule(&parse("ads$redirect=click2load.html"), &options)
        .expect_err("wBlock bundles no click2load stand-in");
    assert_eq!(error.kind(), ConversionErrorKind::IncompatibleModifier);
}

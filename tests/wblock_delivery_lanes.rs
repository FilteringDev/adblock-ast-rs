use adblock_ast::compatibility_tables::{ResourceType, SpecificPlatform, redirects};
use adblock_ast::converter::{ConversionOptions, convert_rule};
use adblock_ast::errors::{ConversionErrorKind, ValidationErrorKind};
use adblock_ast::generator::generate_rule;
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

    for options in [
        ValidationOptions::new(platform),
        ValidationOptions::new(platform).with_filter_list_trusted(true),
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

use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::converter::{ConversionOptions, convert_rule};
use adblock_ast::errors::ConversionErrorKind;
use adblock_ast::generator::generate_rule;
use adblock_ast::parser::{ParserOptions, parse_rule};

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

use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::converter::{ConversionOptions, convert_rule};
use adblock_ast::errors::ConversionErrorKind;
use adblock_ast::generator::generate_rule;
use adblock_ast::parser::{ParserOptions, parse_rule};

fn parse(input: &str) -> adblock_ast::nodes::Rule {
    parse_rule(input, &ParserOptions::default()).expect("valid source rule")
}

#[test]
fn brave_rejects_html_filtering_conversion_and_unsafe_cosmetic_actions() {
    for input in ["example.org##^script:has-text(ads)", "example.org$$div.ad"] {
        let error = convert_rule(
            &parse(input),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect_err("Brave HTML filtering is unsupported");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedSyntax,
            "{input}: {error:?}"
        );
    }

    for input in [
        r#"example.org##.ad:remove-attr("data-ad")"#,
        "example.org##.ad:remove-class(/sponsor/)",
        "example.org##.ad:style(background: URL(x))",
    ] {
        let error = convert_rule(
            &parse(input),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect_err("Brave action is rejected after target validation");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::InvalidRule,
            "{input}: {error:?}"
        );
    }
    let allowed = convert_rule(
        &parse("example.org##.ad:style(top: 0 / /x)"),
        &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
    )
    .expect("Brave parser does not treat slash spacing as a comment");
    assert_eq!(
        generate_rule(&allowed.rules[0]).unwrap(),
        "example.org##.ad:style(top: 0 / /x)"
    );
    for input in [
        "example.org##.ad:remove-attr(data-ad)",
        r#"example.org##.ad:remove-class( "sponsor")"#,
        "example.org##.ad:remove-class( /sponsor/)",
    ] {
        let converted = convert_rule(
            &parse(input),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect("Brave accepts plain and leading-space action arguments");
        assert_eq!(generate_rule(&converted.rules[0]).unwrap(), input);
    }
}

#[test]
fn brave_conversion_does_not_widen_the_pinned_resource_catalog() {
    for name in [
        "opencmp-reject.js",
        "rcs-reject.js",
        "usercentrics-reject-unblock.js",
    ] {
        let scriptlet = convert_rule(
            &parse(&format!("example.org##+js({name})")),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect_err("cache-only scriptlet resource must remain unknown");
        assert_eq!(scriptlet.kind(), ConversionErrorKind::UnsupportedScriptlet);

        let redirect = convert_rule(
            &parse(&format!("||example.org^$script,redirect={name}")),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect_err("cache-only redirect resource must remain unknown");
        assert_eq!(redirect.kind(), ConversionErrorKind::IncompatibleModifier);
    }
}

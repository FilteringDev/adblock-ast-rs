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
        "##.ad:has-text(sponsored)",
        "##.a:has-text(sponsored),.b",
        "##+js(brave-fix.js)",
        "##.ad { color: red }",
    ] {
        let error = convert_rule(
            &parse(input),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect_err("Brave generic procedural or scriptlet rule is unsupported");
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
fn brave_conversion_uses_exact_paired_resource_names() {
    for name in [
        "complianz-reject-unblock.js",
        "cookiebot-reject-unblock.js",
        "sirdata-reject-unblock.js",
        "sirdata-reject.js",
        "trustcommander-reject.js",
    ] {
        let scriptlet = convert_rule(
            &parse(&format!("example.org##+js({name})")),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect("paired scriptlet resource name");
        assert_eq!(
            generate_rule(&scriptlet.rules[0]).unwrap(),
            format!("example.org##+js({name})")
        );

        let redirect = convert_rule(
            &parse(&format!("||example.org^$script,redirect={name}")),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect("paired redirect resource name");
        assert_eq!(
            generate_rule(&redirect.rules[0]).unwrap(),
            format!("||example.org^$script,redirect={name}")
        );
    }

    let scriptlet = convert_rule(
        &parse("example.org##+js(not-a-brave-resource.js)"),
        &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
    )
    .expect_err("unproved scriptlet resource must remain unknown");
    assert_eq!(scriptlet.kind(), ConversionErrorKind::UnsupportedScriptlet);

    let redirect = convert_rule(
        &parse("||example.org^$script,redirect=not-a-brave-resource.js"),
        &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
    )
    .expect_err("unproved redirect resource must remain unknown");
    assert_eq!(redirect.kind(), ConversionErrorKind::IncompatibleModifier);
}

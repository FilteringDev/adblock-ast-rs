use adblock_ast::compatibility_tables::{SpecificPlatform, redirects};
use adblock_ast::converter::{ConversionOptions, convert_rule};
use adblock_ast::errors::ConversionErrorKind;
use adblock_ast::generator::generate_rule;
use adblock_ast::parser::{ParserOptions, parse_rule};

fn parse(input: &str) -> adblock_ast::nodes::Rule {
    parse_rule(input, &ParserOptions::default()).expect("valid source rule")
}

fn generate(input: &str, target: SpecificPlatform) -> String {
    let options = trusted_conversion_options(target);
    let converted = convert_rule(&parse(input), &options).expect("conversion");
    assert_eq!(converted.rules.len(), 1);
    generate_rule(&converted.rules[0]).expect("generated output")
}

fn trusted_conversion_options(target: SpecificPlatform) -> ConversionOptions {
    ConversionOptions::new(target)
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true)
}

#[test]
fn tokenizer_fixed_scriptlet_delimiters_remain_stable_across_products() {
    for (input, target, expected) in [
        (
            "example.org#%#//scriptlet('set-constant', 'slot', 'x##y#$#z')",
            SpecificPlatform::UboExtChrome,
            "example.org##+js(set-constant.js, slot, x##y#$#z)",
        ),
        (
            r"example.org##+js(set-constant.js, slot, a\,b)",
            SpecificPlatform::AdgExtChrome,
            "example.org#%#//scriptlet('set-constant', 'slot', 'a,b')",
        ),
        (
            "example.org#$#override-property-read 'x#$#y' true",
            SpecificPlatform::AdgExtChrome,
            "example.org#%#//scriptlet('set-constant', 'x#$#y', 'true')",
        ),
        (
            "example.org#%#//scriptlet('set-constant', 'slot', 'a;b')",
            SpecificPlatform::AbpExtChrome,
            "example.org#$#override-property-read slot 'a;b'",
        ),
    ] {
        assert_eq!(generate(input, target), expected, "{input} -> {target:?}");
    }
}

#[test]
fn abp_multicall_regression_preserves_quoted_and_escaped_arguments() {
    let converted = convert_rule(
        &parse(
            r"example.org#$#override-property-read 'first value' true; override-property-read second\ value false",
        ),
        &trusted_conversion_options(SpecificPlatform::AdgExtChrome),
    )
    .expect("ABP conversion");
    let output: Vec<_> = converted
        .rules
        .iter()
        .map(|rule| generate_rule(rule).expect("generated call"))
        .collect();
    assert_eq!(
        output,
        [
            "example.org#%#//scriptlet('set-constant', 'first value', 'true')",
            "example.org#%#//scriptlet('set-constant', 'second value', 'false')",
        ]
    );
}

#[test]
fn independently_admitted_ubo_trusted_scriptlet_is_not_cross_converted() {
    let rule =
        parse("example.org##+js(trusted-prevent-dom-bypass, Node.prototype.appendChild, fetch)");
    let trusted = ConversionOptions::new(SpecificPlatform::UboExtChrome)
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true);
    let unchanged = convert_rule(&rule, &trusted).expect("trusted uBO no-op");
    assert!(!unchanged.converted);
    assert_eq!(unchanged.rules.as_slice(), std::slice::from_ref(&rule));

    for target in [
        SpecificPlatform::AdgExtChrome,
        SpecificPlatform::AbpExtChrome,
        SpecificPlatform::BraveOsLinux,
    ] {
        let options = ConversionOptions::new(target)
            .with_filter_list_trusted(true)
            .with_trusted_resource_eligible(true);
        let error = convert_rule(&rule, &options).expect_err("uBO-only trusted resource");
        assert!(
            matches!(
                error.kind(),
                ConversionErrorKind::UnsupportedScriptlet | ConversionErrorKind::UnsupportedSyntax
            ),
            "{target:?}: {error:?}"
        );
    }
}

#[test]
fn brave_redirect_conversion_uses_the_manifest_backed_table() {
    for target in [
        SpecificPlatform::BraveOsLinux,
        SpecificPlatform::BraveOsWindows,
        SpecificPlatform::BraveOsMacos,
        SpecificPlatform::BraveOsAndroid,
        SpecificPlatform::BraveOsIos,
    ] {
        let converted = convert_rule(
            &parse("||example.org^$script,redirect=brave-fix.js"),
            &ConversionOptions::new(target),
        )
        .expect("pinned Brave manifest redirect");
        assert_eq!(
            generate_rule(&converted.rules[0]).unwrap(),
            "||example.org^$script,redirect=brave-fix.js"
        );
    }

    for resource in ["noop.js", "set-constant"] {
        let error = convert_rule(
            &parse(&format!("||example.org^$script,redirect={resource}")),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect_err("unrelated legacy resource must not leak into Brave");
        assert_eq!(error.kind(), ConversionErrorKind::IncompatibleModifier);
    }

    for resource in redirects().all_for_platform(SpecificPlatform::BraveOsLinux) {
        let name = resource.metadata.name;
        let input = format!("||example.org^$script,redirect={name}");
        let converted = convert_rule(
            &parse(&input),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert_eq!(generate_rule(&converted.rules[0]).unwrap(), input, "{name}");
    }
}

#[test]
fn brave_scriptlet_conversion_preserves_exact_resource_identity() {
    for target in [
        SpecificPlatform::BraveOsLinux,
        SpecificPlatform::BraveOsWindows,
        SpecificPlatform::BraveOsMacos,
        SpecificPlatform::BraveOsAndroid,
        SpecificPlatform::BraveOsIos,
    ] {
        let converted = convert_rule(
            &parse("example.org##+js(brave-fix.js, argument)"),
            &ConversionOptions::new(target),
        )
        .expect("Brave JavaScript resource injection identity");
        assert_eq!(
            generate_rule(&converted.rules[0]).unwrap(),
            "example.org##+js(brave-fix.js, argument)"
        );
        let extensionless = convert_rule(
            &parse("example.org##+js(brave-fix, argument)"),
            &ConversionOptions::new(target),
        )
        .expect("Brave canonicalizes extensionless resource lookup at runtime");
        assert!(!extensionless.converted);
        assert_eq!(
            generate_rule(&extensionless.rules[0]).unwrap(),
            "example.org##+js(brave-fix, argument)"
        );
        let converted = convert_rule(
            &parse("example.org#$#brave-fix.js argument"),
            &ConversionOptions::new(target),
        )
        .expect("Brave JavaScript resource injection from Adblock Plus syntax");
        assert_eq!(
            generate_rule(&converted.rules[0]).unwrap(),
            "example.org##+js(brave-fix.js, argument)"
        );
    }
}

#[test]
fn brave_scriptlet_conversion_enforces_runtime_argument_boundary() {
    for input in [
        r#"example.org##+js(brave-fix.js, { "one": true })"#,
        "example.org##+js(brave-fix, {})",
    ] {
        let error = convert_rule(
            &parse(input),
            &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
        )
        .expect_err("Brave rejects one object-syntax scriptlet argument");
        assert_eq!(error.kind(), ConversionErrorKind::InvalidRule);
        assert!(error.message().contains("object-syntax"), "{error:?}");
    }
    let two_arguments = convert_rule(
        &parse(r#"example.org##+js(brave-fix.js, { "one": true }, second)"#),
        &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
    )
    .expect("Brave permits variadic ordinary arguments");
    assert_eq!(
        generate_rule(&two_arguments.rules[0]).unwrap(),
        r#"example.org##+js(brave-fix.js, { "one": true }, second)"#
    );
}

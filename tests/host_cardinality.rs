use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::converter::{ConversionOptions, RawRuleConverter, convert_rule};
use adblock_ast::errors::{ConversionErrorKind, ValidationErrorKind};
use adblock_ast::generator::generate_rule;
use adblock_ast::nodes::{NetworkRule, Rule, RuleCategory, SourceSpan};
use adblock_ast::parser::{ParseErrorHandler, ParseMode, ParserOptions, parse_rule, parse_rule_at};
use adblock_ast::validator::{ValidationOptions, validate_rule};

const BRAVE: [SpecificPlatform; 5] = [
    SpecificPlatform::BraveOsLinux,
    SpecificPlatform::BraveOsWindows,
    SpecificPlatform::BraveOsMacos,
    SpecificPlatform::BraveOsAndroid,
    SpecificPlatform::BraveOsIos,
];

const WBLOCK: [SpecificPlatform; 8] = [
    SpecificPlatform::WblockCbMacos,
    SpecificPlatform::WblockCbIos,
    SpecificPlatform::WblockCbIpados,
    SpecificPlatform::WblockCbVisionos,
    SpecificPlatform::WblockExtSafariMacos,
    SpecificPlatform::WblockExtSafariIos,
    SpecificPlatform::WblockExtSafariIpados,
    SpecificPlatform::WblockExtSafariVisionos,
];

fn hosts_options() -> ParserOptions {
    ParserOptions {
        parse_host_rules: true,
        ..ParserOptions::default()
    }
}

fn parse_host(input: &str) -> Rule {
    parse_rule(input, &hosts_options()).expect("valid hosts rule")
}

fn span(start: usize, end: usize) -> SourceSpan {
    SourceSpan::new(start, end).expect("valid test span")
}

fn consumers() -> impl Iterator<Item = SpecificPlatform> {
    BRAVE.into_iter().chain(WBLOCK)
}

#[test]
fn owned_parser_preserves_multiple_hostnames_in_strict_and_tolerant_modes() {
    let input = " \t127.0.0.1\tone.example  two.example # aliases";
    let strict = parse_rule(input, &hosts_options()).expect("strict hosts rule");
    assert!(matches!(
        strict,
        Rule::Network(NetworkRule::Host(ref host)) if host.hostnames.children.len() == 2
    ));
    assert_eq!(
        generate_rule(&strict).unwrap(),
        "127.0.0.1 one.example two.example # aliases"
    );

    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let handler: Arc<ParseErrorHandler> = Arc::new(move |_| {
        observed.fetch_add(1, Ordering::Relaxed);
    });
    let tolerant = parse_rule(
        input,
        &ParserOptions {
            mode: ParseMode::Tolerant,
            on_parse_error: Some(handler),
            ..hosts_options()
        },
    )
    .expect("tolerant hosts rule");

    assert_eq!(tolerant, strict);
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let Rule::Network(NetworkRule::Host(host)) = &tolerant else {
        panic!("expected owned hosts AST");
    };
    assert_eq!(
        host.hostnames.raw.as_deref(),
        Some("one.example  two.example")
    );
    let first = input.find("one.example").unwrap();
    let second = input.find("two.example").unwrap();
    assert_eq!(
        host.hostnames.children[0].span,
        Some(span(first, first + "one.example".len()))
    );
    assert_eq!(
        host.hostnames.children[1].span,
        Some(span(second, second + "two.example".len()))
    );
}

#[test]
fn consumer_validation_limits_hostnames_at_the_first_excess_span() {
    let input = "127.0.0.1 one.example two.example three.example";
    let base = 40;
    let rule = parse_rule_at(input, &hosts_options(), base).expect("hosts rule");

    for target in consumers() {
        let single = parse_host("0.0.0.0 one.example");
        assert!(
            validate_rule(&single, &ValidationOptions::new(target)).is_valid(),
            "{target:?} rejected one hostname"
        );

        let result = validate_rule(&rule, &ValidationOptions::new(target));
        assert_eq!(result.errors.len(), 1, "{target:?}: {result:?}");
        assert_eq!(
            result.errors[0].kind(),
            ValidationErrorKind::UnsupportedPlatform
        );
        assert!(result.errors[0].message().contains("only one hostname"));
        assert_eq!(
            result.errors[0].span(),
            Some(span(
                base + input.find("two.example").unwrap(),
                base + input.find("two.example").unwrap() + "two.example".len()
            ))
        );
    }

    for target in [
        SpecificPlatform::AdgExtChrome,
        SpecificPlatform::UboExtChrome,
        SpecificPlatform::AbpExtChrome,
    ] {
        let result = validate_rule(&rule, &ValidationOptions::new(target));
        assert_eq!(result.errors.len(), 1, "{target:?}: {result:?}");
        assert_eq!(
            result.errors[0].kind(),
            ValidationErrorKind::UnsupportedPlatform
        );
        assert!(
            result.errors[0].message().contains("rule-family:Host"),
            "{target:?}: {result:?}"
        );
    }
}

#[test]
fn firefox_hosts_family_remains_fail_closed() {
    for target in [
        SpecificPlatform::FirefoxOsLinux,
        SpecificPlatform::FirefoxOsWindows,
        SpecificPlatform::FirefoxOsMacos,
        SpecificPlatform::FirefoxOsAndroid,
    ] {
        for input in ["0.0.0.0 one.example", "0.0.0.0 one.example two.example"] {
            let result = validate_rule(&parse_host(input), &ValidationOptions::new(target));
            assert_eq!(result.errors.len(), 1, "{target:?}: {result:?}");
            assert_eq!(
                result.errors[0].kind(),
                ValidationErrorKind::UnsupportedPlatform
            );
            assert!(result.errors[0].message().contains("rule-family:Host"));
        }
    }
}

#[test]
fn consumer_hostname_admission_matches_parser_constraints() {
    for target in BRAVE {
        for hostname in ["localhost", "intranet"] {
            let result = validate_rule(
                &parse_host(&format!("127.0.0.1 {hostname}")),
                &ValidationOptions::new(target),
            );
            assert_eq!(
                result.errors[0].kind(),
                ValidationErrorKind::UnsupportedPlatform,
                "{target:?}: {hostname}: {result:?}"
            );
        }
        assert!(
            validate_rule(
                &parse_host("127.0.0.1 ads.example"),
                &ValidationOptions::new(target),
            )
            .is_valid()
        );
    }

    for target in WBLOCK {
        for hostname in ["localhost", "Ads.example.com", "ads.example.a"] {
            let result = validate_rule(
                &parse_host(&format!("127.0.0.1 {hostname}")),
                &ValidationOptions::new(target),
            );
            assert_eq!(
                result.errors[0].kind(),
                ValidationErrorKind::UnsupportedPlatform,
                "{target:?}: {hostname}: {result:?}"
            );
        }
        for hostname in ["ads.example", "ads_site.example.com", "single"] {
            assert!(
                validate_rule(
                    &parse_host(&format!("127.0.0.1 {hostname}")),
                    &ValidationOptions::new(target),
                )
                .is_valid(),
                "{target:?}: {hostname}"
            );
        }
    }
}

#[test]
fn raw_conversion_cannot_bypass_consumer_hostname_admission() {
    for (target, input) in [
        (SpecificPlatform::BraveOsLinux, "127.0.0.1 localhost"),
        (
            SpecificPlatform::WblockExtSafariMacos,
            "127.0.0.1 Ads.example",
        ),
    ] {
        let result = validate_rule(
            &parse_rule(
                input,
                &ParserOptions {
                    ignore_network: true,
                    ..ParserOptions::default()
                },
            )
            .unwrap(),
            &ValidationOptions::new(target),
        );
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform),
            "{target:?}: {result:?}"
        );
        assert!(
            RawRuleConverter::convert(
                input,
                &ParserOptions::default(),
                &ConversionOptions::new(target),
            )
            .is_err()
        );
    }
}

#[test]
fn raw_hosts_keep_baseline_hostname_validation() {
    let input = format!("127.0.0.1 {}.example", "a".repeat(64));
    let raw = parse_rule(
        &input,
        &ParserOptions {
            ignore_network: true,
            ..ParserOptions::default()
        },
    )
    .unwrap();
    let result = validate_rule(
        &raw,
        &ValidationOptions::new(SpecificPlatform::BraveOsLinux),
    );
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.kind() == ValidationErrorKind::InvalidValue),
        "{result:?}"
    );
}

#[test]
fn ast_conversion_accepts_one_hostname_and_rejects_excess_hosts() {
    for target in consumers() {
        let single = parse_host("127.0.0.1 one.example # local");
        let result = convert_rule(&single, &ConversionOptions::new(target))
            .expect("single-host consumer conversion");
        assert!(!result.converted);
        assert_eq!(result.rules, [single]);

        let input = "127.0.0.1 one.example two.example";
        let error = convert_rule(&parse_host(input), &ConversionOptions::new(target))
            .expect_err("multi-host consumer conversion");
        assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);
        assert!(error.message().contains("only one hostname"));
        assert_eq!(
            error.span(),
            Some(span(input.find("two.example").unwrap(), input.len()))
        );
    }

    let multi = parse_host("127.0.0.1 one.example two.example");
    assert_eq!(
        convert_rule(
            &multi,
            &ConversionOptions::new(SpecificPlatform::UboExtChrome)
        )
        .expect_err("non-consumer conversion keeps the existing fail-closed boundary")
        .kind(),
        ConversionErrorKind::UnsupportedSyntax
    );
    assert_eq!(
        convert_rule(
            &multi,
            &ConversionOptions::new(SpecificPlatform::FirefoxOsLinux)
        )
        .expect_err("Firefox hosts remain unsupported")
        .kind(),
        ConversionErrorKind::UnsupportedSyntax
    );
}

#[test]
fn raw_conversion_rejects_extra_hostnames_before_target_validation() {
    let input = "  127.0.0.1 one.example\t two.example # aliases";
    let raw = parse_rule_at(
        input,
        &ParserOptions {
            ignore_network: true,
            ..ParserOptions::default()
        },
        30,
    )
    .expect("intentionally raw network");
    assert_eq!(raw.category(), RuleCategory::Raw);

    let second = input.find("two.example").unwrap();
    for target in consumers() {
        let validation = validate_rule(&raw, &ValidationOptions::new(target));
        assert_eq!(validation.errors.len(), 1, "{target:?}: {validation:?}");
        assert_eq!(
            validation.errors[0].kind(),
            ValidationErrorKind::UnsupportedPlatform
        );
        assert_eq!(
            validation.errors[0].span(),
            Some(span(30 + second, 30 + second + "two.example".len()))
        );

        let error = convert_rule(&raw, &ConversionOptions::new(target))
            .expect_err("raw multi-host conversion");
        assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);
        assert!(error.message().contains("only 1 hostname"));
        assert_eq!(
            error.span(),
            Some(span(30 + second, 30 + second + "two.example".len()))
        );
    }
}

#[test]
fn raw_facade_enforces_hosts_cardinality_with_and_without_hosts_parsing() {
    let input = "127.0.0.1 one.example two.example";
    for target in consumers() {
        let single = RawRuleConverter::convert(
            "127.0.0.1 one.example",
            &hosts_options(),
            &ConversionOptions::new(target),
        )
        .expect("single semantic hosts rule");
        assert!(!single.converted);
        assert_eq!(single.result, ["127.0.0.1 one.example"]);

        for options in [hosts_options(), ParserOptions::default()] {
            let parsed = parse_rule(input, &options).expect("raw facade source");
            assert!(!validate_rule(&parsed, &ValidationOptions::new(target)).is_valid());
            let error = RawRuleConverter::convert(input, &options, &ConversionOptions::new(target))
                .expect_err("raw conversion cannot bypass host cardinality");
            assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);
            assert!(
                error.message().contains("only one hostname")
                    || error.message().contains("only 1 hostname")
            );
        }
    }
}

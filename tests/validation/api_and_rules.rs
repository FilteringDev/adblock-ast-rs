use super::*;

#[test]
fn public_api_is_send_sync_and_defaults_are_safe() {
    assert_send_sync::<ValidationOptions>();
    assert_send_sync::<ValidationResult>();
    let defaults = ValidationOptions::default();
    assert_eq!(defaults.platform, SpecificPlatform::AdgExtChrome);
    assert!(
        defaults
            .regex_behavior(RegexContext::NetworkPattern)
            .unwrap()
            .behavior()
            .is_supported()
    );
    assert!(!defaults.filter_list_trusted);
    assert!(!defaults.trusted_resource_eligible);
    assert!(!defaults.jsonpath_assignment_allowed);
    let invalid = ValidationOptions {
        jsonpath_assignment_allowed: true,
        ..ValidationOptions::default()
    };
    let result = validate_rule(
        &Rule::Empty(EmptyRule::new(RuleMetadata::new(AdblockSyntax::Common))),
        &invalid,
    );
    assert_eq!(
        result.errors[0].kind(),
        ValidationErrorKind::InvalidConfiguration
    );
}

#[test]
fn validates_runtime_catalog_syntax_availability_and_domain_capabilities() {
    let wblock = options(SpecificPlatform::WblockExtSafariMacos);
    for input in [
        "||example.org^$domain=example.org",
        "example.org#%#//scriptlet('set-constant', 'ads', 'true')",
        "example.org##+js(set-constant.js, ads, true)",
    ] {
        let result = validate_rule(&parse(input), &wblock);
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
    assert!(
        !validate_rule(
            &parse("example.org#$#override-property-read ads true"),
            &wblock,
        )
        .is_valid()
    );

    for platform in [
        SpecificPlatform::WblockCbMacos,
        SpecificPlatform::WblockCbIos,
        SpecificPlatform::WblockCbIpados,
        SpecificPlatform::WblockCbVisionos,
    ] {
        for input in [
            "example.org#%#//scriptlet('set-constant', 'ads', 'true')",
            "example.org##+js(set-constant.js, ads, true)",
        ] {
            let result = validate_rule(&parse(input), &options(platform));
            assert!(
                !result.is_valid(),
                "{platform:?} must not inherit extension scriptlets: {result:?}"
            );
        }
    }

    let regex_adguard =
        parse(r#"[$domain=/anilife[0-9]+\.(com|tv)/]##*[class^="partner-banner-"]"#);
    assert!(validate_rule(&regex_adguard, &wblock).is_valid());
    for platform in [
        SpecificPlatform::AdgExtChromeMv3,
        SpecificPlatform::UboExtChromeMv3,
        SpecificPlatform::AbpExtChromeMv3,
    ] {
        let result = validate_rule(&regex_adguard, &options(platform));
        assert!(
            !result.is_valid(),
            "regex domains must be rejected on {platform:?}"
        );
    }

    for platform in [
        SpecificPlatform::AdgExtFirefoxMv3,
        SpecificPlatform::AbpExtFirefoxMv3,
    ] {
        let result = validate_rule(&parse("||example.org^"), &options(platform));
        assert_eq!(result.errors.len(), 1);
        assert_eq!(
            result.errors[0].kind(),
            ValidationErrorKind::UnsupportedPlatform
        );
        assert!(result.errors[0].message().contains("unavailable"));
    }
}

#[test]
fn enforces_wblock_delivery_lanes_and_raw_javascript_trust() {
    let extension = options(SpecificPlatform::WblockExtSafariMacos);
    for input in [
        "example.org##.ad:has-text(sponsored):remove()",
        "example.org#$#.ad { color: red }",
        "ads$redirect=noop.js",
        "ads$removeparam=utm_source",
    ] {
        assert!(
            validate_rule(&parse(input), &extension).is_valid(),
            "{input}: {:?}",
            validate_rule(&parse(input), &extension).errors
        );
    }

    for platform in [
        SpecificPlatform::WblockCbMacos,
        SpecificPlatform::WblockCbIos,
        SpecificPlatform::WblockCbIpados,
        SpecificPlatform::WblockCbVisionos,
    ] {
        for input in [
            "example.org##.ad:has-text(sponsored):remove()",
            "example.org#$#.ad { color: red }",
            r#"/ads[0-9]+\.example/##.ad"#,
            "ads$redirect=noop.js",
            "ads$removeparam=utm_source",
            "example.org$$div.ad",
            "example.org#%#globalThis.ads = false",
        ] {
            let result = validate_rule(&parse(input), &options(platform));
            assert!(!result.is_valid(), "{input} leaked to {platform:?}");
        }
    }

    let raw_javascript = parse("example.org#%#globalThis.ads = false");
    for candidate in [
        extension.clone(),
        extension.clone().with_filter_list_trusted(true),
        extension.clone().with_trusted_resource_eligible(true),
    ] {
        assert!(
            validate_rule(&raw_javascript, &candidate)
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::TrustRequired)
        );
    }
    let trusted = extension
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true);
    assert!(validate_rule(&raw_javascript, &trusted).is_valid());
    assert!(
        validate_rule(
            &parse("example.org#@%#globalThis.ads = false"),
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .is_valid()
    );

    for platform in [
        SpecificPlatform::WblockExtSafariIos,
        SpecificPlatform::WblockExtSafariIpados,
        SpecificPlatform::WblockExtSafariVisionos,
    ] {
        assert!(!validate_rule(&parse("example.org$$div.ad"), &options(platform),).is_valid());
    }

    let raw = parse_rule(
        "example.org#%#globalThis.ads = false",
        &ParserOptions {
            ignore_cosmetic: true,
            ..ParserOptions::default()
        },
    )
    .expect("intentionally raw cosmetic");
    assert!(validate_rule(&raw, &trusted).errors.iter().any(|error| {
        error.kind() == ValidationErrorKind::UnsupportedPlatform
            && error.message().contains("semantic inspection")
    }));
}

#[test]
fn brave_targets_validate_native_syntax_and_rust_regex_boundaries() {
    for platform in [
        SpecificPlatform::BraveOsLinux,
        SpecificPlatform::BraveOsWindows,
        SpecificPlatform::BraveOsMacos,
        SpecificPlatform::BraveOsAndroid,
        SpecificPlatform::BraveOsIos,
    ] {
        for input in [
            "||example.org^$domain=example.org",
            "||example.org^$redirect=brave-fix.js",
        ] {
            let result = validate_rule(&parse(input), &options(platform));
            assert!(
                result.is_valid(),
                "{platform:?} {input}: {:?}",
                result.errors
            );
        }
        for input in [
            "example.org##+js(set-constant.js, ads, true)",
            "example.org#$#override-property-read ads true",
        ] {
            assert!(
                !validate_rule(&parse(input), &options(platform)).is_valid(),
                "Brave has no admitted scriptlet template for {input}"
            );
        }

        let regex_domain =
            parse(r#"[$domain=/anilife[0-9]+\.(com|tv)/]##*[class^="partner-banner-"]"#);
        assert!(!validate_rule(&regex_domain, &options(platform)).is_valid());

        let lookahead = parse("/a(?=b)/");
        assert!(!validate_rule(&lookahead, &options(platform)).is_valid());
    }
}

#[test]
fn abp_structural_validation_requires_runtime_admission_domains() {
    let abp = options(SpecificPlatform::AbpExtChrome);
    for input in [
        "#?#.ad:-abp-has(.sponsor)",
        "~example.org#?#.ad:-abp-has(.sponsor)",
    ] {
        let result = validate_rule(&parse(input), &abp);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("active dotted")),
            "{input}: {result:?}"
        );
    }
    assert!(validate_rule(&parse("example.org#?#.ad:-abp-has(.sponsor)"), &abp,).is_valid());
}

#[test]
fn firefox_targets_validate_only_the_etp_network_boundary() {
    for platform in [
        SpecificPlatform::FirefoxOsLinux,
        SpecificPlatform::FirefoxOsWindows,
        SpecificPlatform::FirefoxOsMacos,
        SpecificPlatform::FirefoxOsAndroid,
    ] {
        assert!(validate_rule(&parse("||example.org^$script"), &options(platform)).is_valid());
        assert!(validate_rule(&parse("/ads[0-9]+/"), &options(platform)).is_valid());
        for unsupported in [
            "example.org##+js(set-constant.js, ads, true)",
            "||example.org/ads.js^$redirect=noop.js",
            "/a(?=b)/",
            r#"[$domain=/ads[0-9]+\.example/]##.ad"#,
        ] {
            assert!(
                !validate_rule(&parse(unsupported), &options(platform)).is_valid(),
                "{platform:?} accepted unsupported input {unsupported}"
            );
        }
        let hosts = parse_rule(
            "0.0.0.0 example.org",
            &ParserOptions {
                parse_host_rules: true,
                ..ParserOptions::default()
            },
        )
        .expect("hosts parser");
        assert!(
            !validate_rule(&hosts, &options(platform)).is_valid(),
            "{platform:?} must reject hosts-format input"
        );
    }
}

#[test]
fn dispatches_all_rule_categories_and_preserves_inputs() {
    let parser_options = ParserOptions {
        parse_host_rules: true,
        ..ParserOptions::default()
    };
    let valid_inputs = [
        ("", &parser_options),
        ("! comment", &parser_options),
        ("example.org##.ad", &parser_options),
        ("example.org#$#.ad { color: red }", &parser_options),
        ("example.org#%#console.log('x')", &parser_options),
        ("example.org$$div.ad", &parser_options),
        (
            "example.org#%#//scriptlet('set-constant', 'x', '1')",
            &parser_options,
        ),
        ("||example.org^$important", &parser_options),
        ("$important", &parser_options),
        ("0.0.0.0 example.org", &parser_options),
    ];
    for (input, parser_options) in valid_inputs {
        let rule = parse_rule(input, parser_options).expect(input);
        let before = rule.clone();
        let validation_options = if matches!(rule, Rule::Network(NetworkRule::Host(_))) {
            options(SpecificPlatform::BraveOsLinux)
        } else {
            trusted_adguard()
        };
        let result = validate_rule(&rule, &validation_options);
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
        assert_eq!(rule, before, "validation mutated {input}");
    }

    let tolerant = ParserOptions {
        mode: ParseMode::Tolerant,
        ..ParserOptions::default()
    };
    let invalid = parse_rule("ads$", &tolerant).expect("tolerant invalid");
    let result = validate_rule(&invalid, &ValidationOptions::default());
    assert_eq!(result.errors[0].kind(), ValidationErrorKind::InvalidValue);
    assert_eq!(
        result.errors[0].span(),
        invalid.as_invalid().expect("invalid rule").error.span()
    );
}

#[test]
fn validates_manually_invalid_ast_states_with_narrow_spans() {
    let separator_span = SourceSpan::new(10, 13).expect("span");
    let body_span = SourceSpan::new(13, 13).expect("span");
    let mut malformed = ElementHidingRule {
        metadata: RuleMetadata::new(AdblockSyntax::Common),
        modifiers: Some(ModifierList::new(Vec::new())),
        domains: Default::default(),
        separator: Value::new(CosmeticRuleSeparator::AdGuardScriptletInjection)
            .with_span(separator_span),
        exception: false,
        body: ElementHidingRuleBody::new("").with_span(body_span),
    };
    malformed.body.selector = malformed
        .body
        .selector
        .with_span(SourceSpan::new(13, 13).unwrap());
    let result = validate_rule(
        &Rule::Cosmetic(CosmeticRule::ElementHiding(malformed)),
        &ValidationOptions::default(),
    );
    assert!(result.errors.len() >= 3);
    assert_eq!(result.errors[0].span(), Some(separator_span));

    let no_pattern =
        BasicNetworkRule::new(RuleMetadata::new(AdblockSyntax::Common), false, "", None);
    let result = validate_rule(
        &Rule::Network(NetworkRule::Basic(no_pattern)),
        &ValidationOptions::default(),
    );
    assert!(!result.is_valid());
    assert!(result.errors[0].span().is_none());

    let wildcard_host = HostRule::new(
        RuleMetadata::new(AdblockSyntax::Common),
        "0.0.0.0",
        HostnameList::new(vec![Value::new("*")]),
        None,
    );
    assert!(
        !validate_rule(
            &Rule::Network(NetworkRule::Host(wildcard_host)),
            &ValidationOptions::default(),
        )
        .is_valid()
    );

    let mut relabeled_element = parse("example.org##.ad");
    let Rule::Cosmetic(CosmeticRule::ElementHiding(element)) = &mut relabeled_element else {
        panic!("element hiding");
    };
    element.metadata.syntax = AdblockSyntax::AdGuard;
    assert!(
        !validate_rule(&relabeled_element, &ValidationOptions::default()).is_valid(),
        "AdGuard element hiding needs its modifier-wrapped pattern"
    );

    let mut css_with_wrong_separator = parse("example.org#?#.ad { color: red }");
    let Rule::Cosmetic(CosmeticRule::CssInjection(css)) = &mut css_with_wrong_separator else {
        panic!("CSS injection");
    };
    css.metadata.syntax = AdblockSyntax::AdGuard;
    assert!(!validate_rule(&css_with_wrong_separator, &ValidationOptions::default(),).is_valid());

    let hosts = parse_rule(
        "127.0.0.1 localhost 127.0.0.2 ::1 täst.example",
        &ParserOptions {
            parse_host_rules: true,
            ..ParserOptions::default()
        },
    )
    .expect("hosts grammar accepted by parser");
    assert!(!validate_rule(&hosts, &ValidationOptions::default()).is_valid());

    let mut relabeled_javascript = parse("example.org#%#console.log('x')");
    let Rule::Cosmetic(CosmeticRule::JsInjection(javascript)) = &mut relabeled_javascript else {
        panic!("JavaScript injection");
    };
    javascript.metadata.syntax = AdblockSyntax::Common;
    assert!(
        !validate_rule(
            &relabeled_javascript,
            &options(SpecificPlatform::UboExtChrome),
        )
        .is_valid()
    );
}

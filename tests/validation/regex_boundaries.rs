use super::*;

#[test]
fn validates_regex_domain_modifier_values_on_supported_platforms() {
    let adguard_cosmetic =
        parse(r#"[$domain=/anilife[0-9]+\.(com|tv)/|example.org]##*[class^="partner-banner-"]"#);
    assert!(validate_rule(&adguard_cosmetic, &options(SpecificPlatform::AdgExtChrome)).is_valid());
    assert!(!validate_rule(&adguard_cosmetic, &options(SpecificPlatform::AdgCbIos)).is_valid());

    for input in [
        r#"ads$domain=/anilife[0-9]+\.(com|tv)/"#,
        r#"ads$domain=~/anilife[0-9]+\.(com|tv)/|example.org"#,
    ] {
        for platform in [
            SpecificPlatform::AdgOsWindows,
            SpecificPlatform::AdgOsMac,
            SpecificPlatform::AdgOsAndroid,
            SpecificPlatform::AdgExtChrome,
            SpecificPlatform::AdgExtOpera,
            SpecificPlatform::AdgExtEdge,
            SpecificPlatform::AdgExtFirefox,
            SpecificPlatform::UboExtChrome,
            SpecificPlatform::UboExtOpera,
            SpecificPlatform::UboExtEdge,
            SpecificPlatform::UboExtFirefox,
        ] {
            assert!(
                validate_rule(&parse(input), &options(platform)).is_valid(),
                "{input} on {platform:?}"
            );
        }

        for platform in [
            SpecificPlatform::AdgCbAndroid,
            SpecificPlatform::AdgCbIos,
            SpecificPlatform::AdgCbSafari,
            SpecificPlatform::AbpExtChrome,
            SpecificPlatform::AbpExtOpera,
            SpecificPlatform::AbpExtEdge,
            SpecificPlatform::AbpExtFirefox,
            SpecificPlatform::AdgExtChromeMv3,
            SpecificPlatform::AdgExtOperaMv3,
            SpecificPlatform::AdgExtEdgeMv3,
            SpecificPlatform::UboExtChromeMv3,
            SpecificPlatform::UboExtOperaMv3,
            SpecificPlatform::UboExtEdgeMv3,
            SpecificPlatform::UboExtFirefoxMv3,
            SpecificPlatform::UboExtSafariMv3,
            SpecificPlatform::AbpExtChromeMv3,
            SpecificPlatform::AbpExtOperaMv3,
            SpecificPlatform::AbpExtEdgeMv3,
        ] {
            assert!(
                !validate_rule(&parse(input), &options(platform)).is_valid(),
                "{input} on {platform:?}"
            );
        }
        for platform in [
            SpecificPlatform::WblockCbMacos,
            SpecificPlatform::WblockCbIos,
            SpecificPlatform::WblockCbIpados,
            SpecificPlatform::WblockCbVisionos,
            SpecificPlatform::WblockExtSafariMacos,
            SpecificPlatform::WblockExtSafariIos,
            SpecificPlatform::WblockExtSafariIpados,
            SpecificPlatform::WblockExtSafariVisionos,
        ] {
            assert!(
                validate_rule(&parse(input), &options(platform)).is_valid(),
                "{input} on {platform:?}"
            );
        }
    }

    assert!(
        !validate_rule(
            &parse(r#"ads$domain=/unterminated|example.org"#),
            &options(SpecificPlatform::AdgExtChrome),
        )
        .is_valid()
    );
    assert!(
        !validate_rule(
            &parse(r#"ads$domain=/with-invalid-flag/x|example.org"#),
            &options(SpecificPlatform::AdgExtChrome),
        )
        .is_valid()
    );
}

#[test]
fn admits_safari_ascii_ranges_without_claiming_adguard_android_webkit() {
    let rule = parse("/[a-z]/");
    assert!(validate_rule(&rule, &options(SpecificPlatform::AdgCbIos)).is_valid());
    assert!(validate_rule(&rule, &options(SpecificPlatform::AdgCbSafari)).is_valid());
    assert!(!validate_rule(&rule, &options(SpecificPlatform::AdgCbAndroid)).is_valid());
}

#[test]
fn warnings_do_not_affect_validity_and_regex_formats_are_not_overclaimed() {
    let copied_regex = parse("ads$redirect=noopjs");
    let result = validate_rule(&copied_regex, &ValidationOptions::default());
    assert!(result.is_valid());
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.kind() == ValidationWarningKind::UnverifiedModifierValue)
    );
}

#[test]
fn keeps_flagged_slash_network_text_outside_consumer_regex_validation() {
    for platform in [
        SpecificPlatform::UboExtChromeMv3,
        SpecificPlatform::AbpExtChromeMv3,
    ] {
        let result = validate_rule(&parse(r"/\q/i"), &options(platform));
        assert!(
            result.is_valid(),
            "{platform:?} treated flagged slash text as a regex: {result:?}"
        );
    }
    assert!(
        !validate_rule(&parse(r"/\q/"), &options(SpecificPlatform::UboExtChromeMv3),).is_valid(),
        "a committed slash envelope remains an MV3 regex"
    );
}

#[test]
fn wblock_webkit_rejects_repetition_expanded_alternative_products() {
    assert!(
        validate_rule(
            &parse("/(a|b){4}/"),
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .is_valid()
    );
    assert!(
        !validate_rule(
            &parse("/(a|b){5}/"),
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .is_valid()
    );
}

#[test]
fn brave_matches_path_does_not_inherit_network_rust_regex_evidence() {
    let rule = parse("example.org##:matches-path(/shop/) .ad");
    let result = validate_rule(&rule, &options(SpecificPlatform::BraveOsLinux));
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform),
        "{result:?}"
    );
}

#[test]
fn validates_every_regex_bearing_ast_context_with_narrow_spans() {
    for (input, platform, context) in [
        ("/(abc/", SpecificPlatform::AdgExtChrome, "network pattern"),
        (
            "ads$domain=/(abc/",
            SpecificPlatform::AdgExtChrome,
            "domain item",
        ),
        (
            "/(abc/##.ad",
            SpecificPlatform::UboExtChrome,
            "cosmetic domain item",
        ),
        (
            "ads$header=x:/(abc/",
            SpecificPlatform::AdgExtChrome,
            "header",
        ),
        ("ads$hls=/(abc/", SpecificPlatform::AdgOsWindows, "HLS"),
        (
            "ads$removeparam=/(abc/",
            SpecificPlatform::UboExtChrome,
            "removeparam",
        ),
        (
            "ads$replace=/(abc/x/",
            SpecificPlatform::AdgOsWindows,
            "replace",
        ),
        (
            "ads$urltransform=/(abc/x/",
            SpecificPlatform::AdgExtChrome,
            "urltransform",
        ),
        (
            "example.org#?#:matches-path(/a{2,1}/) .ad",
            SpecificPlatform::UboExtChrome,
            "matches-path",
        ),
        (
            "example.org##.ad:has-text(/a{2,1}/)",
            SpecificPlatform::UboExtChrome,
            "procedural selector",
        ),
        (
            "example.org#%#//scriptlet('json-prune', '$.items./(abc/', '')",
            SpecificPlatform::AdgExtChrome,
            "JSONPath inline",
        ),
        (
            "example.org#%#//scriptlet('json-prune', '$.items./safe/./(bad/', '')",
            SpecificPlatform::AdgExtChrome,
            "second JSONPath inline",
        ),
        (
            "example.org#%#//scriptlet('json-prune', 'items', '/(abc/')",
            SpecificPlatform::AdgExtChrome,
            "JSONPath needle",
        ),
        (
            "example.org##+js(prevent-fetch.js, /(abc/)",
            SpecificPlatform::UboExtChrome,
            "scriptlet regex argument",
        ),
        (
            "example.org#%#//scriptlet('abort-current-inline-script', 'property', '/(abc/')",
            SpecificPlatform::AdgExtChrome,
            "scriptlet search argument",
        ),
        (
            "example.org##+js(adjust-setTimeout.js, /(abc/)",
            SpecificPlatform::UboExtChrome,
            "scriptlet callback matcher",
        ),
        (
            "example.org#%#//scriptlet('prevent-window-open', '!/(abc/')",
            SpecificPlatform::AdgExtChrome,
            "inverted scriptlet matcher",
        ),
    ] {
        let rule = parse_rule(input, &ParserOptions::default())
            .unwrap_or_else(|error| panic!("{context}: {input}: {error}"));
        let result = validate_rule(&rule, &options(platform));
        let error = result
            .errors
            .iter()
            .find(|error| {
                error.kind() == ValidationErrorKind::InvalidValue
                    && error.message().contains("regular expression")
            })
            .unwrap_or_else(|| panic!("{context} on {platform:?}: {result:?}"));
        let span = error.span().expect("regex errors retain a source span");
        assert!(
            span.start() > 0 && span.end() <= input.len() && span.len() < input.len(),
            "{context}: {error:?}"
        );
    }
}

#[test]
fn validates_modifier_regex_variants_and_urltransform_pipelines() {
    let ubo = options(SpecificPlatform::UboExtFirefox);
    for input in [
        r"ads$replace=json:$.items./needle/i",
        r"ads$replace=jsonl:$.items./needle/i",
    ] {
        let result = validate_rule(&parse(input), &ubo);
        assert!(result.is_valid(), "{input}: {result:?}");
    }

    let adguard = options(SpecificPlatform::AdgExtChromeMv3);
    for input in [
        r"ads$urltransform=/old/new/gi",
        r"ads$urltransform=/old/a\/b/gi",
    ] {
        assert!(
            validate_rule(&parse(input), &adguard).is_valid(),
            "{input}: {:?}",
            validate_rule(&parse(input), &adguard).errors
        );
    }
    assert!(
        validate_rule(
            &parse(r"ads$urltransform=/old/new/gi|pct"),
            &options(SpecificPlatform::AdgExtFirefox),
        )
        .is_valid(),
        "the non-DNR JavaScript profile retains URL-transform pipeline operations"
    );
    for input in [
        r"ads$urltransform=/old/new/gi|unknown",
        r"ads$urltransform=/old/new/gi||pct",
        r"ads$urltransform=/old/new/gi|pct",
        r"ads$urltransform=b64|/old/new/gi",
        r"ads$urltransform=/(abc/replacement/gi",
        r"ads$urltransform=/(a)/$12/",
        r"ads$urltransform=/(a)/$0/",
        r"ads$urltransform=/(a)/$&/",
        r"ads$urltransform=/(a)/$<name>/",
    ] {
        assert!(
            !validate_rule(&parse(input), &adguard).is_valid(),
            "{input}"
        );
    }
}

#[test]
fn maps_target_profile_support_and_opaque_uncertainty_distinctly() {
    let lookbehind = parse(r"/(?<=a)b/");
    let legacy = validate_rule(&lookbehind, &options(SpecificPlatform::AdgExtChrome));
    assert!(legacy.is_valid());
    assert!(!legacy.has_warnings());

    for platform in [
        SpecificPlatform::AdgExtChromeMv3,
        SpecificPlatform::UboExtChromeMv3,
        SpecificPlatform::AbpExtChromeMv3,
        SpecificPlatform::WblockExtSafariMacos,
    ] {
        let result = validate_rule(&lookbehind, &options(platform));
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform),
            "{platform:?}: {result:?}"
        );
    }

    let opaque = validate_rule(&lookbehind, &options(SpecificPlatform::AdgOsWindows));
    assert!(opaque.is_valid());
    assert!(
        opaque
            .warnings
            .iter()
            .any(|warning| warning.kind() == ValidationWarningKind::UnverifiedRegex)
    );
    assert!(
        validate_rule(&parse("/(abc/"), &options(SpecificPlatform::AdgOsWindows))
            .errors
            .iter()
            .any(|error| error.kind() == ValidationErrorKind::InvalidValue)
    );
    assert!(
        validate_rule(&parse(r"/\xZ/"), &options(SpecificPlatform::AdgOsWindows))
            .errors
            .iter()
            .any(|error| error.kind() == ValidationErrorKind::InvalidValue)
    );
    assert_eq!(
        validate_rule(&parse(r"/a{,}/"), &options(SpecificPlatform::AdgExtChrome)).errors,
        []
    );
    assert!(
        validate_rule(
            &parse(r"/a{,}/"),
            &options(SpecificPlatform::AdgExtChromeMv3),
        )
        .errors
        .iter()
        .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform)
    );
    for source in [r"/\q/", r"/(?<name>a)(?<name>b)/"] {
        let legacy = validate_rule(&parse(source), &options(SpecificPlatform::AdgExtChrome));
        assert!(legacy.is_valid(), "{source}: {legacy:?}");
        let duplicate_warning = source.contains("name>");
        if duplicate_warning {
            assert!(legacy.has_warnings());
        }
    }
    assert!(
        validate_rule(&parse(r"/\q/"), &options(SpecificPlatform::AdgExtChromeMv3),)
            .errors
            .iter()
            .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform)
    );
    assert!(
        validate_rule(
            &parse(r"/(?<name>a)(?<name>b)/"),
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .errors
        .iter()
        .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform)
    );

    for source in [r"/\xZ/", r"/\u{110000}/"] {
        let result = validate_rule(&parse(source), &options(SpecificPlatform::AdgExtChrome));
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::InvalidValue),
            "{source}: {result:?}"
        );
    }
    for source in [r"/\q/", r"/a{,}/"] {
        assert!(
            validate_rule(&parse(source), &options(SpecificPlatform::AdgExtChromeMv3),)
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform),
            "{source}"
        );
    }
    assert!(
        validate_rule(
            &parse(r"ads$header=x:/a/z"),
            &options(SpecificPlatform::AdgExtChrome)
        )
        .errors
        .iter()
        .any(|error| error.kind() == ValidationErrorKind::InvalidValue)
    );

    let registry = Arc::new(
        PlatformRegistry::builder()
            .with_platform(
                PlatformDefinition::new("staged", SpecificPlatform::AdgExtChrome)
                    .with_regex_override(
                        RegexContext::HeaderValue,
                        RegexContextBehavior::pipeline([
                            RegexStageProfile::new(
                                RegexStage::SourceJavaScript,
                                RegexEngine::JavaScript,
                                RegexProfile::ecmascript_legacy(),
                            ),
                            RegexStageProfile::new(
                                RegexStage::DeclarativeNetwork,
                                RegexEngine::Re2,
                                RegexProfile::re2(),
                            ),
                        ]),
                    ),
            )
            .build()
            .unwrap(),
    );
    let staged = ValidationOptions::for_platform(Platform::custom("staged"), registry).unwrap();
    assert!(
        validate_rule(&parse(r"ads$header=x:/a/g"), &staged)
            .errors
            .iter()
            .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform),
        "a flag admitted by source JavaScript but rejected by RE2 is a target failure"
    );
}

#[test]
fn keeps_wblock_translation_evidence_separate_from_runtime_syntax() {
    for input in [
        r"/a|b/",
        r"/a\d+\w*/",
        r"/\bfoo/",
        r"/foo\b/",
        r"/\b\d/",
        r"/\d\b/",
        r"/\b\w/",
        r"/\w\b/",
        r"/\b[0-9]/",
        r"/[0-9]\b/",
        r"/a{32}/",
    ] {
        for platform in [
            SpecificPlatform::WblockCbMacos,
            SpecificPlatform::WblockExtSafariMacos,
        ] {
            assert!(
                validate_rule(&parse(input), &options(platform)).is_valid(),
                "{input} on {platform:?}"
            );
        }
    }

    for input in [
        r"/(?=a)/",
        r"/(?<=a)/",
        r"/(a)\1/",
        r"/\b[^0-9]/",
        r"/[^0-9]\b/",
        r"/\b[\D]/",
        r"/[\D]\b/",
        r"/a{33}/",
        r"/.{13}/",
    ] {
        let result = validate_rule(&parse(input), &options(SpecificPlatform::WblockCbMacos));
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform),
            "{input}: {result:?}"
        );
    }

    let rewritten = validate_rule(
        &parse(r"/^(?!ads).*/"),
        &options(SpecificPlatform::WblockCbMacos),
    );
    assert!(rewritten.is_valid(), "{rewritten:?}");
    assert!(
        rewritten
            .warnings
            .iter()
            .any(|warning| warning.kind() == ValidationWarningKind::UnverifiedRegex)
    );
    let extension = validate_rule(
        &parse(r"/^(?!ads).*/"),
        &options(SpecificPlatform::WblockExtSafariMacos),
    );
    assert!(extension.is_valid(), "{extension:?}");
    assert!(
        extension
            .warnings
            .iter()
            .any(|warning| warning.kind() == ValidationWarningKind::UnverifiedRegex),
        "the extension network path is still bounded by WebKit translation"
    );
}

#[test]
fn marks_abp2dnr_capacity_separately_from_static_syntax() {
    let ordinary = validate_rule(
        &parse(r"/a{,}/"),
        &options(SpecificPlatform::AbpExtChromeMv3),
    );
    assert!(ordinary.is_valid(), "{ordinary:?}");
    assert!(
        ordinary
            .warnings
            .iter()
            .any(|warning| warning.kind() == ValidationWarningKind::UnverifiedRegexCapacity)
    );
    assert!(
        !ordinary
            .warnings
            .iter()
            .any(|warning| warning.kind() == ValidationWarningKind::UnverifiedRegex)
    );

    for input in [r"/\q/", r"/(?<name>a)/", r"/a(?=b)/"] {
        let rejected = validate_rule(&parse(input), &options(SpecificPlatform::AbpExtChromeMv3));
        assert!(
            rejected
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform),
            "{input}: {rejected:?}"
        );
        assert!(
            !rejected
                .warnings
                .iter()
                .any(|warning| warning.kind() == ValidationWarningKind::UnverifiedRegexCapacity)
        );
    }
}

#[test]
fn abp_dnr_rejects_non_ascii_regex_before_browser_translation() {
    assert!(validate_rule(&parse("/café/"), &options(SpecificPlatform::AbpExtChrome)).is_valid());
    assert!(
        !validate_rule(
            &parse("/café/"),
            &options(SpecificPlatform::AbpExtChromeMv3)
        )
        .is_valid()
    );
}

#[test]
fn abp_dnr_rejects_non_ascii_plain_network_and_domains() {
    for input in ["café", "ads$domain=café.example"] {
        assert!(
            !validate_rule(&parse(input), &options(SpecificPlatform::AbpExtChromeMv3),).is_valid(),
            "{input}"
        );
        assert!(
            validate_rule(&parse(input), &options(SpecificPlatform::AbpExtChrome),).is_valid(),
            "{input}"
        );
    }
}

#[test]
fn ignores_ordinary_paths_strings_urls_and_unknown_pseudos() {
    for (input, platform) in [
        ("/assets/image.js", SpecificPlatform::AdgExtChromeMv3),
        (
            "ads$header=x-content:text/plain",
            SpecificPlatform::AdgExtChrome,
        ),
        (
            "ads$removeparam=utm_source/path",
            SpecificPlatform::UboExtChrome,
        ),
        (
            "example.org#?#:matches-path(/shop) .ad",
            SpecificPlatform::UboExtChrome,
        ),
        (
            "example.org##.ad:unknown(/(abc/)",
            SpecificPlatform::UboExtChrome,
        ),
        (
            "example.org#%#//scriptlet('json-prune', 'items', 'url:https://example.test/a/b')",
            SpecificPlatform::AdgExtChrome,
        ),
        (
            "example.org##+js(prevent-fetch.js, https://example.test/path)",
            SpecificPlatform::UboExtChrome,
        ),
    ] {
        let result = validate_rule(&parse(input), &options(platform));
        assert!(
            !result
                .errors
                .iter()
                .any(|error| error.message().contains("regular expression")),
            "{input}: {result:?}"
        );
    }
}

#[test]
fn rejects_unterminated_scriptlet_regex_values() {
    let input = "example.org##+js(prevent-fetch.js, /(abc/)";
    let result = validate_rule(&parse(input), &options(SpecificPlatform::UboExtChrome));
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.kind() == ValidationErrorKind::InvalidValue
                && error.message().contains("regular expression")),
        "{input}: {result:?}"
    );
}

#[test]
fn incomplete_custom_regex_configuration_fails_at_the_validation_boundary() {
    let registry = Arc::new(
        PlatformRegistry::builder()
            .platform(
                PlatformDefinition::new("empty_regex_pipeline", SpecificPlatform::AdgExtChrome)
                    .with_regex_override(
                        RegexContext::NetworkPattern,
                        RegexContextBehavior::Pipeline(Vec::new()),
                    ),
            )
            .build()
            .unwrap(),
    );
    let options =
        ValidationOptions::for_platform(Platform::custom("empty_regex_pipeline"), registry)
            .unwrap();
    let result = validate_rule(&parse("/abc/"), &options);
    assert_eq!(
        result.errors[0].kind(),
        ValidationErrorKind::InvalidConfiguration
    );
}

#[test]
fn independent_modifier_validation_rejects_unavailable_targets() {
    let modifier = adblock_ast::parser::parse_modifier("script").expect("modifier");
    let result = adblock_ast::validator::ModifierValidator::validate(
        &modifier,
        false,
        &options(SpecificPlatform::AbpExtFirefoxMv3),
        adblock_ast::validator::ModifierValidationScope::Network,
    );
    assert_eq!(result.errors.len(), 1);
    assert_eq!(
        result.errors[0].kind(),
        ValidationErrorKind::UnsupportedPlatform
    );
    assert!(result.errors[0].message().contains("unavailable"));
}

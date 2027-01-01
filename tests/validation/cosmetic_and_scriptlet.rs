use super::*;

#[test]
fn scriptlet_aliases_platform_arity_and_empty_arguments_are_validated() {
    let adg = parse("#%#//scriptlet('set-constant.js', 'ads', 'false')");
    assert!(validate_rule(&adg, &trusted_adguard()).is_valid());
    let ubo = parse("##+js(set-constant.js, ads, false)");
    assert!(validate_rule(&ubo, &options(SpecificPlatform::UboExtChrome)).is_valid());
    let mut relabeled = ubo.clone();
    let Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) = &mut relabeled else {
        panic!("scriptlet");
    };
    scriptlet.metadata.syntax = AdblockSyntax::Common;
    assert!(
        !validate_rule(&relabeled, &ValidationOptions::default()).is_valid(),
        "separator semantics cannot be hidden behind Common syntax"
    );
    let wrong_target = validate_rule(&ubo, &ValidationOptions::default());
    assert_eq!(
        wrong_target.errors[0].kind(),
        ValidationErrorKind::UnsupportedPlatform
    );
    let unavailable = validate_rule(
        &parse("#$#json-prune.js $.ads"),
        &options(SpecificPlatform::AbpExtChrome),
    );
    assert!(!unavailable.is_valid());

    let too_many = validate_rule(
        &parse("#%#//scriptlet('set-constant', 'a', 'b', '', '', '', 'extra')"),
        &trusted_adguard(),
    );
    assert!(
        too_many
            .errors
            .iter()
            .any(|error| error.message().contains("at most"))
    );
    let too_many_after_mode = validate_rule(
        &parse("#%#//scriptlet('json-prune', '$.a', '', '', 'jsonpath', 'extra')"),
        &trusted_adguard(),
    );
    assert_eq!(
        too_many_after_mode
            .errors
            .iter()
            .filter(|error| error.message().contains("at most"))
            .count(),
        1
    );
    let omitted_contract = parse("#%#//scriptlet('amazon-apstag', 'one', 'two', 'three')");
    assert!(validate_rule(&omitted_contract, &trusted_adguard()).is_valid());
    let missing_required = validate_rule(
        &parse("##+js(set-constant.js,,false)"),
        &options(SpecificPlatform::UboExtChrome),
    );
    assert!(!missing_required.is_valid());
    let quoted_empty_required = validate_rule(
        &parse("##+js(set-constant.js,'',false)"),
        &options(SpecificPlatform::UboExtChrome),
    );
    assert!(!quoted_empty_required.is_valid());
    let optional_empty = validate_rule(
        &parse("#%#//scriptlet('json-prune', '', '')"),
        &trusted_adguard(),
    );
    assert!(optional_empty.is_valid());

    let missing = parse("##+js(set-constant.js)");
    let result = validate_rule(&missing, &options(SpecificPlatform::UboExtChrome));
    assert!(result.errors.iter().all(|error| error.span().is_some()));
}

#[test]
fn adguard_javascript_injections_require_trusted_filter_lists() {
    for input in [
        "example.org#%#globalThis.ads = false",
        "#%#//scriptlet('set-constant', 'ads', 'false')",
    ] {
        let rule = parse(input);
        for candidate in [
            ValidationOptions::default(),
            ValidationOptions::default().with_filter_list_trusted(true),
            ValidationOptions::default().with_trusted_resource_eligible(true),
        ] {
            let result = validate_rule(&rule, &candidate);
            assert!(
                result
                    .errors
                    .iter()
                    .any(|error| error.kind() == ValidationErrorKind::TrustRequired),
                "{input}: {:?}",
                result.errors
            );
        }
        let trusted = ValidationOptions::default()
            .with_filter_list_trusted(true)
            .with_trusted_resource_eligible(true);
        assert!(
            validate_rule(&rule, &trusted).is_valid(),
            "{input}: {:?}",
            validate_rule(&rule, &trusted).errors
        );
    }

    for exception in [
        "example.org#@%#globalThis.ads = false",
        "#@%#//scriptlet('set-constant', 'ads', 'false')",
    ] {
        assert!(
            validate_rule(&parse(exception), &ValidationOptions::default()).is_valid(),
            "{exception}"
        );
    }
}

#[test]
fn abp_monitoring_and_race_snippets_are_admitted_without_domains() {
    for input in [
        "#$#log-if-selector-exists .ad",
        "#$#log-if-script-loads foo.js label",
        "#$#race start; log-if-script-loads foo.js label; race stop",
    ] {
        let result = validate_rule(&parse(input), &options(SpecificPlatform::AbpExtChrome));
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
    assert!(
        !validate_rule(
            &parse("#$#logger value"),
            &options(SpecificPlatform::AbpExtChrome),
        )
        .is_valid()
    );
}

#[test]
fn adguard_cookie_and_storage_scriptlet_values_are_product_specific() {
    for input in [
        "#%#//scriptlet('set-cookie', 'consent', 'NECESSARY')",
        "#%#//scriptlet('ubo-set-cookie.js', 'consent', 'APPROVED')",
        r#"#%#//scriptlet('set-cookie-reload', 'consent', '"-32767"')"#,
        "#%#//scriptlet('set-local-storage-item', 'consent', '$remove$')",
        "#%#//scriptlet('set-local-storage-item', 'consent', '[]')",
        "#%#//scriptlet('set-local-storage-item', 'consent', '{}')",
        r#"#%#//scriptlet('set-local-storage-item', 'consent', '""')"#,
        "#%#//scriptlet('set-session-storage-item', 'consent', '')",
    ] {
        let result = validate_rule(&parse(input), &trusted_adguard());
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
    for input in [
        "#%#//scriptlet('set-cookie', 'consent', 'custom')",
        "#%#//scriptlet('set-cookie', 'consent', '32768')",
        "#%#//scriptlet('set-cookie', 'consent', '[]')",
        "#%#//scriptlet('set-cookie', 'consent', '$remove$')",
        "#%#//scriptlet('set-local-storage-item', 'consent', '-32768')",
        "#%#//scriptlet('set-local-storage-item', 'consent', '+1')",
        "#%#//scriptlet('set-session-storage-item', 'consent', 'custom')",
        r#"#%#//scriptlet('set-session-storage-item', 'consent', '"$remove$"')"#,
    ] {
        let result = validate_rule(&parse(input), &trusted_adguard());
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("requires a limited AdGuard")),
            "{input}: {:?}",
            result.errors
        );
    }
    let ubo = validate_rule(
        &parse("##+js(set-cookie.js, consent, custom)"),
        &options(SpecificPlatform::UboExtChrome),
    );
    assert!(ubo.is_valid());
    let brave = validate_rule(
        &parse("example.org##+js(brave-fix.js, value)"),
        &options(SpecificPlatform::BraveOsLinux),
    );
    assert!(brave.is_valid());
    let missing_storage = validate_rule(
        &parse("#%#//scriptlet('set-local-storage-item', 'consent')"),
        &trusted_adguard(),
    );
    assert!(
        missing_storage
            .errors
            .iter()
            .any(|error| error.message().contains("explicit value parameter"))
    );
    let trusted = validate_rule(
        &parse("#%#//scriptlet('trusted-set-cookie', 'session', 'custom')"),
        &ValidationOptions::default()
            .with_filter_list_trusted(true)
            .with_trusted_resource_eligible(true),
    );
    assert!(trusted.is_valid());
}

#[test]
fn wblock_cookie_storage_values_and_trust_are_exactly_scoped() {
    let wblock = options(SpecificPlatform::WblockExtSafariMacos);
    for input in [
        "example.org##+js(set-cookie.js, consent, NECESSARY)",
        "example.org##+js(set-cookie-reload.js, consent, -32767)",
        "example.org##+js(set-local-storage-item.js, consent, emptyArr)",
        r#"example.org##+js(set-session-storage-item.js, consent, "")"#,
    ] {
        let result = validate_rule(&parse(input), &wblock);
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
    for input in [
        "example.org##+js(set-cookie.js, consent, oK)",
        "example.org##+js(set-cookie.js, consent, custom)",
        "example.org##+js(set-local-storage-item.js, consent, custom)",
    ] {
        let result = validate_rule(&parse(input), &wblock);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("limited wBlock")),
            "{input}: {:?}",
            result.errors
        );
    }
    assert!(
        !validate_rule(
            &parse("example.org##+js(set-cookie.js.js, consent, necessary)"),
            &wblock,
        )
        .is_valid()
    );
    assert!(
        !validate_rule(
            &parse("example.org##+js(ubo-set-cookie, consent, necessary)"),
            &wblock,
        )
        .is_valid()
    );
    assert!(
        !validate_rule(
            &parse("example.org##+js(set-cookie.js, consent, necessary, /nested)"),
            &wblock,
        )
        .is_valid()
    );

    let adguard_set_attr = parse("#%#//scriptlet('set-attr', '.ad', 'data-state', 'custom')");
    let untrusted = validate_rule(&adguard_set_attr, &wblock);
    assert!(
        untrusted
            .errors
            .iter()
            .any(|error| error.kind() == ValidationErrorKind::TrustRequired)
    );
    let trusted = wblock
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true);
    assert!(
        validate_rule(&adguard_set_attr, &trusted).is_valid(),
        "{:?}",
        validate_rule(&adguard_set_attr, &trusted).errors
    );
    assert!(
        !validate_rule(
            &parse("example.org##+js(set-attr.js, .ad, data-state, custom)"),
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .is_valid()
    );
    for input in [
        "example.org##+js(set-attr.js, .ad, data-state, true)",
        "example.org##+js(set-attr.js, .ad, data-state, 0)",
        "example.org##+js(set-attr.js, .ad, data-state, [custom])",
        "example.org##+js(nano-sib, 1000)",
        "example.org##+js(nofab.js)",
    ] {
        assert!(
            validate_rule(
                &parse(input),
                &options(SpecificPlatform::WblockExtSafariMacos),
            )
            .is_valid(),
            "{input}: {:?}",
            validate_rule(
                &parse(input),
                &options(SpecificPlatform::WblockExtSafariMacos),
            )
            .errors
        );
    }
    assert!(
        !validate_rule(
            &parse("example.org##+js(prevent-popads-net)"),
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .is_valid(),
        "wBlock must not inherit the unrelated uBO corpus spelling"
    );
    assert!(
        !validate_rule(
            &parse("example.org#$#override-property-read ads false"),
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .is_valid(),
        "wBlock does not admit ABP snippet injection"
    );

    let trusted_cookie = parse("example.org##+js(trusted-set-cookie.js, session, custom)");
    assert!(
        validate_rule(
            &trusted_cookie,
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .errors
        .iter()
        .any(|error| error.kind() == ValidationErrorKind::TrustRequired),
        "{:?}",
        validate_rule(
            &trusted_cookie,
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .errors
    );
    assert!(
        validate_rule(&trusted_cookie, &trusted).is_valid(),
        "{:?}",
        validate_rule(&trusted_cookie, &trusted).errors
    );
    assert!(
        validate_rule(
            &parse("example.org#@#+js(trusted-set-cookie.js, session, custom)"),
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .is_valid()
    );
    assert!(
        !validate_rule(
            &parse("example.org##+js(trusted-set-cookie.js, session, custom, 2months, /)",),
            &trusted,
        )
        .is_valid()
    );
}

#[test]
fn brave_resource_scriptlets_observe_exact_name_and_argument_boundaries() {
    for input in [
        "example.org##+js(brave-fix.js)",
        "example.org##+js(brave-fix)",
        "example.org##+js(brave-fix.js, value, another)",
        r#"example.org##+js(brave-fix.js, { "one": true }, second)"#,
    ] {
        let result = validate_rule(&parse(input), &options(SpecificPlatform::BraveOsLinux));
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
    for input in [
        r#"example.org##+js(brave-fix.js, { "one": true })"#,
        "example.org##+js(brave-fix.js, {})",
    ] {
        let result = validate_rule(&parse(input), &options(SpecificPlatform::BraveOsLinux));
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("object-syntax")),
            "{input}: {:?}",
            result.errors
        );
    }
    for name in [
        "opencmp-reject.js",
        "rcs-reject.js",
        "usercentrics-reject-unblock.js",
    ] {
        let input = format!("example.org##+js({name})");
        assert!(
            validate_rule(&parse(&input), &options(SpecificPlatform::BraveOsLinux)).is_valid(),
            "{name}"
        );
    }
    assert!(
        !validate_rule(
            &parse("example.org##+js(not-a-brave-resource.js)"),
            &options(SpecificPlatform::BraveOsLinux),
        )
        .is_valid()
    );
    assert!(
        validate_rule(
            &parse("example.org##+js(brave-fix.js, value)"),
            &ValidationOptions::new(SpecificPlatform::BraveOsLinux)
                .with_filter_list_trusted(true)
                .with_trusted_resource_eligible(true),
        )
        .is_valid()
    );
}

#[test]
fn brave_rejects_html_filtering_and_unsafe_action_arguments() {
    for input in ["example.org##^script:has-text(ads)", "example.org$$div.ad"] {
        let result = validate_rule(&parse(input), &options(SpecificPlatform::BraveOsLinux));
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::UnsupportedPlatform),
            "{input}: {:?}",
            result.errors
        );
    }

    for input in [
        r#"example.org##.ad:remove-attr("data-ad")"#,
        "example.org##.ad:remove-class(/sponsor/)",
    ] {
        let result = validate_rule(&parse(input), &options(SpecificPlatform::BraveOsLinux));
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("quoted or regex")),
            "{input}: {:?}",
            result.errors
        );
    }
    let unsafe_style = validate_rule(
        &parse("example.org##.ad:style(background: URL(x))"),
        &options(SpecificPlatform::BraveOsLinux),
    );
    assert!(
        unsafe_style
            .errors
            .iter()
            .any(|error| error.message().contains("unsafe")),
        "{unsafe_style:?}"
    );
    assert!(
        validate_rule(
            &parse("example.org##.ad:style(top: 0 / /x)"),
            &options(SpecificPlatform::BraveOsLinux),
        )
        .is_valid()
    );
    let leading_space = validate_rule(
        &parse(r#"example.org##.ad:remove-attr( "data-ad")"#),
        &options(SpecificPlatform::BraveOsLinux),
    );
    assert!(leading_space.is_valid(), "{leading_space:?}");
}

#[test]
fn empty_exception_scope_and_unknown_names_are_distinguished() {
    for (input, platform) in [
        ("#@%#//scriptlet()", SpecificPlatform::AdgExtChrome),
        (
            "example.org#@%#//scriptlet()",
            SpecificPlatform::AdgExtChrome,
        ),
        ("#@#+js()", SpecificPlatform::UboExtChrome),
        ("example.org#@#+js()", SpecificPlatform::UboExtChrome),
    ] {
        let result = validate_rule(&parse(input), &options(platform));
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
    for (input, platform) in [
        ("#%#//scriptlet()", SpecificPlatform::AdgExtChrome),
        ("##+js()", SpecificPlatform::UboExtChrome),
        ("#%#//scriptlet('')", SpecificPlatform::AdgExtChrome),
    ] {
        let result = validate_rule(&parse(input), &options(platform));
        assert!(!result.is_valid(), "{input}");
    }
    let mut empty_name_with_argument = parse("#@#+js()");
    let Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) = &mut empty_name_with_argument else {
        panic!("scriptlet");
    };
    scriptlet.body.children.push(ParameterList::new(vec![
        Parameter::empty(None, false),
        Parameter::Value(ScriptletArgument::new("ads", QuoteKind::Unquoted)),
    ]));
    assert!(
        !validate_rule(
            &empty_name_with_argument,
            &options(SpecificPlatform::UboExtChrome),
        )
        .is_valid()
    );
    let unknown = validate_rule(
        &parse("#%#//scriptlet('not-a-scriptlet')"),
        &ValidationOptions::default(),
    );
    assert_eq!(
        unknown.errors[0].kind(),
        ValidationErrorKind::UnsupportedScriptlet
    );
}

#[test]
fn trusted_scriptlet_context_permissions_are_independent() {
    let rule = parse("#%#//scriptlet('trusted-set-cookie', 'session', 'value')");
    let neither = validate_rule(&rule, &ValidationOptions::default());
    assert_eq!(
        neither
            .errors
            .iter()
            .filter(|error| error.kind() == ValidationErrorKind::TrustRequired)
            .count(),
        2
    );
    let list_only = validate_rule(
        &rule,
        &ValidationOptions::default().with_filter_list_trusted(true),
    );
    assert!(!list_only.is_valid());
    assert_eq!(list_only.errors.len(), 1);
    let resources_only = validate_rule(
        &rule,
        &ValidationOptions::default().with_trusted_resource_eligible(true),
    );
    assert!(!resources_only.is_valid());
    assert_eq!(resources_only.errors.len(), 1);
    assert!(
        validate_rule(
            &rule,
            &ValidationOptions::default()
                .with_filter_list_trusted(true)
                .with_trusted_resource_eligible(true),
        )
        .is_valid()
    );
}

#[test]
fn validates_new_untrusted_ubo_scriptlet_with_exact_arity() {
    let rule = parse("##+js(zee-media-video.js)");
    assert!(validate_rule(&rule, &options(SpecificPlatform::UboExtChrome)).is_valid());
    let extra = validate_rule(
        &parse("##+js(zee-media-video.js, value)"),
        &options(SpecificPlatform::UboExtChrome),
    );
    assert!(
        extra
            .errors
            .iter()
            .any(|error| error.message().contains("at most"))
    );
}

#[test]
fn validates_pinned_ubo_trusted_resource_catalog_rows() {
    let ubo = options(SpecificPlatform::UboExtChrome);
    let dom_bypass =
        parse("example.org##+js(trusted-prevent-dom-bypass, Node.prototype.appendChild, fetch)");
    let denied = validate_rule(&dom_bypass, &ubo);
    assert!(
        denied
            .errors
            .iter()
            .any(|error| error.kind() == ValidationErrorKind::TrustRequired)
    );
    let trusted = ubo
        .clone()
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true);
    assert!(validate_rule(&dom_bypass, &trusted).is_valid());

    let variadic = parse(
        "example.org##+js(trusted-replace-outbound-text, JSON.stringify, /token/, value, condition, /enabled/)",
    );
    assert!(
        validate_rule(&variadic, &trusted).is_valid(),
        "uBO rest arguments are part of the admitted contract"
    );
    let invalid_override =
        parse("example.org##+js(trusted-override-element-method, , a[target], throw)");
    assert!(!validate_rule(&invalid_override, &trusted).is_valid());
    let selector_override = parse(
        "example.org##+js(trusted-override-element-method, HTMLAnchorElement.prototype.click, a[target], throw, extra)",
    );
    assert!(validate_rule(&selector_override, &trusted).is_valid());

    for target in [
        SpecificPlatform::AdgExtChrome,
        SpecificPlatform::AbpExtChrome,
        SpecificPlatform::BraveOsLinux,
    ] {
        assert!(
            !validate_rule(
                &dom_bypass,
                &ValidationOptions::new(target)
                    .with_filter_list_trusted(true)
                    .with_trusted_resource_eligible(true)
            )
            .is_valid(),
            "uBO-only trusted row leaked to {target:?}"
        );
    }
}

#[test]
fn committed_ubo_resource_trust_is_registration_exact() {
    let untrusted = options(SpecificPlatform::UboExtChrome);
    let trusted = untrusted
        .clone()
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true);

    assert!(
        validate_rule(
            &parse("example.org##+js(trusted-prevent-xhr, arbitrary)"),
            &untrusted,
        )
        .is_valid(),
        "the trusted- prefix does not itself grant trust requirements"
    );

    for input in [
        "example.org##+js(prevent-clipboard-write)",
        "ads$script,redirect=google-ima3-dai",
    ] {
        let denied = validate_rule(&parse(input), &untrusted);
        assert!(
            denied
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::TrustRequired),
            "{input}: {:?}",
            denied.errors
        );
        assert!(
            validate_rule(&parse(input), &trusted).is_valid(),
            "{input}: trusted context must admit the exact resource"
        );
    }
    for input in [
        "example.org#@#+js(prevent-clipboard-write)",
        "@@||example.org^$script,redirect=google-ima3-dai",
        "||example.org^$script,redirect=google-ima3-dai,badfilter",
    ] {
        assert!(
            validate_rule(&parse(input), &untrusted).is_valid(),
            "uBO trust bypass for {input}: {:?}",
            validate_rule(&parse(input), &untrusted).errors
        );
    }
}

#[test]
fn validates_adguard_ubo_and_abp_jsonpath_dialects() {
    let adg_supported = parse("#%#//scriptlet('json-prune', '$.ads[0].name', '$.required')");
    assert!(validate_rule(&adg_supported, &trusted_adguard()).is_valid());
    let adg_guard = parse("#%#//scriptlet('json-prune', '[?(@.required)]$.ads', '')");
    assert!(validate_rule(&adg_guard, &trusted_adguard()).is_valid());
    let regex = analyze_jsonpath_with_mode(
        "$.items./a=b/",
        None,
        JsonPathDialect::AdGuard,
        ArgumentRole::JsonPath,
        JsonPathMode::Auto,
    );
    assert_eq!(regex.state(), JsonPathAnalysisState::Supported);
    assert_eq!(regex.operation(), JsonPathOperation::Prune);
    let current = analyze_jsonpath_with_mode(
        "@.ads",
        None,
        JsonPathDialect::AdGuard,
        ArgumentRole::JsonPath,
        JsonPathMode::Auto,
    );
    assert_eq!(current.syntax(), Some(JsonPathSyntax::AdGuardJsonPath));
    let deeply_nested = format!("$.items={}0{}", "[".repeat(512), "]".repeat(512));
    let depth_limited = analyze_jsonpath_with_mode(
        &deeply_nested,
        None,
        JsonPathDialect::AdGuard,
        ArgumentRole::JsonPath,
        JsonPathMode::JsonPath,
    );
    assert_eq!(depth_limited.state(), JsonPathAnalysisState::Malformed);
    let explicit_jsonpath = parse("#%#//scriptlet('json-prune', '$.ads', '', '', 'jsonpath')");
    assert!(validate_rule(&explicit_jsonpath, &trusted_adguard()).is_valid());
    let explicit_legacy = parse("#%#//scriptlet('json-prune', '$.ads', '', '', 'legacy')");
    let result = validate_rule(&explicit_legacy, &trusted_adguard());
    assert!(result.is_valid());
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.kind() == ValidationWarningKind::UnsupportedJsonPath)
    );
    let invalid_mode = parse("#%#//scriptlet('json-prune', '$.ads', '', '', 'automatic')");
    assert!(!validate_rule(&invalid_mode, &ValidationOptions::default()).is_valid());
    let adg_unsupported = parse("#%#//scriptlet('json-prune', '$.ads[0:2]')");
    let result = validate_rule(&adg_unsupported, &trusted_adguard());
    assert!(result.is_valid());
    assert_eq!(
        result.warnings[0].kind(),
        ValidationWarningKind::UnsupportedJsonPath
    );
    let adg_malformed = parse("#%#//scriptlet('json-prune', '$.ads[')");
    assert!(!validate_rule(&adg_malformed, &ValidationOptions::default()).is_valid());

    let ubo = options(SpecificPlatform::UboExtChrome);
    let legacy = parse("##+js(json-prune.js, ads.items[0])");
    assert!(validate_rule(&legacy, &ubo).is_valid());
    let v2 = parse("##+js(json-prune.js, v2:$.items[?(@.kind==1)])");
    assert!(
        !validate_rule(&v2, &ubo).is_valid(),
        "v2 mode is trust-gated"
    );
    let trusted = ubo
        .clone()
        .with_filter_list_trusted(true)
        .with_trusted_resource_eligible(true)
        .with_jsonpath_assignment_allowed(true);
    assert!(validate_rule(&v2, &trusted).is_valid());
    let v2_assignment = parse("##+js(json-prune.js, v2:$.items=0)");
    assert!(!validate_rule(&v2_assignment, &ubo).is_valid());
    assert!(validate_rule(&v2_assignment, &trusted).is_valid());

    let abp = options(SpecificPlatform::AbpExtChrome);
    let raw = parse("example.org#$#json-prune ads.items[0]");
    assert!(validate_rule(&raw, &abp).is_valid());
    let advanced = parse("example.org#$#json-prune ads[?(.active)]");
    let result = validate_rule(&advanced, &abp);
    assert!(result.is_valid());
    assert!(!result.warnings.is_empty());

    for input in [
        "#$#json-prune ads.items[0]",
        "~example.org#$#json-prune ads.items[0]",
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
    for input in [
        "localhost#$#json-prune ads.items[0]",
        "#@$#json-prune ads.items[0]",
        "#$#log-if-foo",
    ] {
        let result = validate_rule(&parse(input), &abp);
        assert!(
            result
                .errors
                .iter()
                .all(|error| !error.message().contains("active dotted")),
            "{input}: {result:?}"
        );
    }
    let regex_domain = parse(r"/host[#$]name,com/,plain##+js(set-constant.js, ads, false)");
    assert!(
        validate_rule(&regex_domain, &ubo).is_valid(),
        "parser-supported regex cosmetic domains remain valid"
    );
    let malformed_filter = analyze_jsonpath_with_mode(
        "$.ads[?(@.active]",
        None,
        JsonPathDialect::UBlockOrigin,
        ArgumentRole::JsonPath,
        JsonPathMode::Auto,
    );
    assert_eq!(malformed_filter.state(), JsonPathAnalysisState::Malformed);
}

#[test]
fn validates_parser_and_generator_cosmetic_invariants_together() {
    let ubo = options(SpecificPlatform::UboExtChrome);
    let matches_path = parse("example.org#?#:matches-path(/shop) .ad");
    assert!(validate_rule(&matches_path, &ubo).is_valid());
    let media_only = parse("example.org##:matches-media(screen) .banner");
    assert!(validate_rule(&media_only, &ubo).is_valid());

    let mut ubo_scriptlet_with_modifier =
        parse("[$app=browser]example.org#%#//scriptlet('set-constant', 'ads', 'false')");
    let Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) = &mut ubo_scriptlet_with_modifier
    else {
        panic!("scriptlet");
    };
    scriptlet.metadata.syntax = AdblockSyntax::UBlockOrigin;
    scriptlet.separator.value = CosmeticRuleSeparator::ElementHiding;
    assert!(!validate_rule(&ubo_scriptlet_with_modifier, &ubo).is_valid());

    let mut empty_abp = parse("#@$#snippet argument");
    let Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) = &mut empty_abp else {
        panic!("Adblock Plus scriptlet");
    };
    scriptlet.body.children.clear();
    assert!(!validate_rule(&empty_abp, &options(SpecificPlatform::AbpExtChrome),).is_valid());

    let structured_options = ParserOptions {
        parse_html_filtering_bodies: true,
        ..ParserOptions::default()
    };
    let mut invalid_selector = parse_rule("example.org$$.ad", &structured_options).unwrap();
    let Rule::Cosmetic(CosmeticRule::HtmlFiltering(html)) = &mut invalid_selector else {
        panic!("HTML filtering");
    };
    html.body.parsed_selector = Some(SelectorList::new(Vec::new()));
    assert!(!validate_rule(&invalid_selector, &ValidationOptions::default()).is_valid());

    let mut authoritative_selector = parse_rule("example.org$$.ad", &structured_options).unwrap();
    let Rule::Cosmetic(CosmeticRule::HtmlFiltering(html)) = &mut authoritative_selector else {
        panic!("HTML filtering");
    };
    html.body.selector.value.clear();
    assert!(validate_rule(&authoritative_selector, &ValidationOptions::default()).is_valid());

    let mut empty_media = parse("example.org#$#.ad { color: red }");
    let Rule::Cosmetic(CosmeticRule::CssInjection(css)) = &mut empty_media else {
        panic!("CSS injection");
    };
    css.body.media_query = Some(Value::new(""));
    assert!(!validate_rule(&empty_media, &ValidationOptions::default()).is_valid());

    let mut multiple_calls = parse("#%#//scriptlet('set-constant', 'ads', 'false')");
    let Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) = &mut multiple_calls else {
        panic!("scriptlet");
    };
    scriptlet
        .body
        .children
        .push(scriptlet.body.children[0].clone());
    assert!(!validate_rule(&multiple_calls, &ValidationOptions::default()).is_valid());

    let mut unquoted_adguard = parse("#%#//scriptlet('set-constant', 'ads', 'false')");
    let Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) = &mut unquoted_adguard else {
        panic!("scriptlet");
    };
    let Parameter::Value(argument) = &mut scriptlet.body.children[0].children[0] else {
        panic!("scriptlet name");
    };
    argument.quote = QuoteKind::Unquoted;
    assert!(!validate_rule(&unquoted_adguard, &ValidationOptions::default()).is_valid());
}

#[test]
fn jsonpath_mode_is_explicit_and_diagnostic_payload_is_owned() {
    let span = SourceSpan::new(40, 50).expect("span");
    let legacy = analyze_jsonpath_with_mode(
        "ads.items",
        Some(span),
        JsonPathDialect::AdGuard,
        ArgumentRole::JsonPath,
        JsonPathMode::Legacy,
    );
    assert_eq!(legacy.syntax(), Some(JsonPathSyntax::AdGuardLegacy));
    assert_eq!(legacy.state(), JsonPathAnalysisState::Supported);
    assert_eq!(
        JsonPathMode::from_token(" JSONPATH "),
        Some(JsonPathMode::JsonPath)
    );
    let jsonpath = analyze_jsonpath_with_mode(
        "$.ads+=true",
        Some(span),
        JsonPathDialect::AdGuard,
        ArgumentRole::JsonPath,
        JsonPathMode::JsonPath,
    );
    assert_eq!(jsonpath.syntax(), Some(JsonPathSyntax::AdGuardJsonPath));
    assert_eq!(jsonpath.operation(), JsonPathOperation::Append);
    assert_eq!(jsonpath.expression(), "$.ads+=true");
    assert_eq!(jsonpath.span(), Some(span));
}

#[test]
fn filter_list_concatenates_rule_diagnostics_and_tolerates_missing_locations() {
    let filter = parse_filter_list(
        "ads$unknown\n#%#//scriptlet('unknown')\n! valid\n",
        &ParserOptions {
            include_locations: false,
            include_raw: false,
            ..ParserOptions::default()
        },
    )
    .expect("filter list");
    let result = validate_filter_list(&filter, &ValidationOptions::default());
    assert_eq!(result.errors.len(), 2);
    assert!(result.errors.iter().all(|error| error.span().is_none()));

    let tolerant = parse_filter_list(
        "ads$\n",
        &ParserOptions {
            mode: ParseMode::Tolerant,
            ..ParserOptions::default()
        },
    )
    .expect("tolerant list");
    assert!(!validate_filter_list(&tolerant, &ValidationOptions::default()).is_valid());
}

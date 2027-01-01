use super::*;

#[test]
fn validates_modifier_lookup_assignment_scope_lifecycle_and_values() {
    for (input, platform, valid) in [
        (
            "ads$domain=example.org",
            SpecificPlatform::AbpExtChrome,
            true,
        ),
        (
            "ads$from=example.org",
            SpecificPlatform::AbpExtChrome,
            false,
        ),
        ("ads$from=example.org", SpecificPlatform::UboExtChrome, true),
        ("ads$____", SpecificPlatform::UboExtChrome, true),
        ("ads$____", SpecificPlatform::AbpExtChrome, false),
        ("ads$important=value", SpecificPlatform::AdgExtChrome, false),
        (
            "ads$~domain=example.org",
            SpecificPlatform::AdgExtChrome,
            false,
        ),
        ("ads$all", SpecificPlatform::AdgExtChrome, true),
        ("@@ads$all", SpecificPlatform::AdgExtChrome, false),
        ("ads$content", SpecificPlatform::AdgExtChrome, false),
        ("@@ads$content", SpecificPlatform::AdgOsWindows, true),
        (
            "ads$domain=not..domain",
            SpecificPlatform::AdgExtChrome,
            false,
        ),
        ("ads$domain=example.*", SpecificPlatform::AdgExtChrome, true),
        ("ads$domain=*", SpecificPlatform::AdgExtChrome, true),
        ("ads$app=com.example", SpecificPlatform::AdgOsWindows, true),
        ("ads$method=get|post", SpecificPlatform::AdgOsWindows, true),
        ("ads$method=GET", SpecificPlatform::AdgOsWindows, false),
        (
            "ads$method=get|~post",
            SpecificPlatform::AdgOsWindows,
            false,
        ),
        (
            "ads$denyallow=~ads.example",
            SpecificPlatform::AdgOsWindows,
            false,
        ),
        (
            "ads$denyallow=*.example",
            SpecificPlatform::AdgOsWindows,
            false,
        ),
        ("ads$replace=/abc/x/", SpecificPlatform::AdgOsWindows, true),
        ("ads$redirect", SpecificPlatform::AdgOsWindows, false),
        ("@@ads$redirect", SpecificPlatform::AdgOsWindows, true),
    ] {
        let result = validate_rule(&parse(input), &options(platform));
        assert_eq!(
            result.is_valid(),
            valid,
            "{input} on {platform:?}: {result:?}"
        );
    }

    let unknown = validate_rule(
        &parse("ads$DefinitelyUnknown"),
        &ValidationOptions::default(),
    );
    assert_eq!(
        unknown.errors[0].kind(),
        ValidationErrorKind::UnknownModifier
    );
    let reason = parse("ads$reason=reviewed-product-only");
    let Rule::Network(NetworkRule::Basic(reason_rule)) = &reason else {
        panic!("network rule");
    };
    let reason_modifier = &reason_rule.modifiers.as_ref().expect("modifiers").children[0];
    assert_eq!(reason_modifier.name.value, "reason");
    assert_eq!(
        reason_modifier.value.as_ref().expect("reason value").value,
        "reviewed-product-only"
    );
    let reason_result = validate_rule(&reason, &options(SpecificPlatform::AdgExtChrome));
    assert_eq!(
        reason_result.errors[0].kind(),
        ValidationErrorKind::UnknownModifier
    );

    let deprecated = validate_rule(&parse("ads$empty"), &ValidationOptions::default());
    assert!(deprecated.is_valid());
    assert_eq!(
        deprecated.warnings[0].kind(),
        ValidationWarningKind::Deprecated
    );

    let removed = validate_rule(
        &parse("ads$object-subrequest"),
        &options(SpecificPlatform::AdgOsWindows),
    );
    assert!(!removed.is_valid());

    let stealth = validate_rule(
        &parse("ads$stealth=made-up-option"),
        &options(SpecificPlatform::AdgOsWindows),
    );
    assert!(!stealth.is_valid());
    let invalid_csp = validate_rule(
        &parse("ads$csp=not-a-directive self"),
        &options(SpecificPlatform::AdgExtChrome),
    );
    assert!(!invalid_csp.is_valid());
    assert!(
        validate_rule(
            &parse("ads$csp=sandbox"),
            &options(SpecificPlatform::AdgExtChrome),
        )
        .is_valid()
    );
    assert!(
        validate_rule(
            &parse("ads$csp=block-all-mixed-content"),
            &options(SpecificPlatform::AdgExtChrome),
        )
        .is_valid()
    );
    assert!(
        !validate_rule(
            &parse("ads$csp=upgrade-insecure-requests nonsense"),
            &options(SpecificPlatform::AdgExtChrome),
        )
        .is_valid()
    );
    assert!(
        validate_rule(
            &parse("ads$permissions=clipboard-write=()"),
            &options(SpecificPlatform::AdgOsWindows),
        )
        .is_valid()
    );
}

#[test]
fn validates_abp_addheader_shape_and_scope() {
    for input in [
        "ads$addheader=x-test:value",
        "ads$addheader=response:set-cookie:value:with:colon",
        "ads$addheader=request:x-client:value",
        "ads$document,addheader=x-test:value",
    ] {
        assert!(
            validate_rule(&parse(input), &options(SpecificPlatform::AbpExtChrome)).is_valid(),
            "{input}"
        );
    }
    for input in [
        "@@ads$addheader=x-test:value",
        "ads$~addheader=x-test:value",
        "ads$addheader=header:value",
        "ads$addheader=x-xss-protection:false",
        "ads$addheader=x-test:",
    ] {
        assert!(
            !validate_rule(&parse(input), &options(SpecificPlatform::AbpExtChrome)).is_valid(),
            "{input}"
        );
    }
    assert!(
        !validate_rule(
            &parse("ads$addheader=x-test:value"),
            &options(SpecificPlatform::UboExtChrome),
        )
        .is_valid()
    );
}

#[test]
fn resolves_modifier_duplicates_and_conflicts_by_canonical_name() {
    let duplicate = parse("ads$domain=a.example,domain=b.example");
    let result = validate_rule(&duplicate, &ValidationOptions::default());
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.message().contains("duplicate"))
    );

    let conflict = parse("ads$to=example.org,denyallow=ads.example.org");
    let result = validate_rule(&conflict, &ValidationOptions::default());
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.message().contains("conflict"))
    );

    let negated_alias_duplicate = parse("ads$1p,~third-party");
    let result = validate_rule(
        &negated_alias_duplicate,
        &options(SpecificPlatform::UboExtChrome),
    );
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.message().contains("duplicate"))
    );
    let transitive_negated_alias_duplicate = parse("ads$1p,~3p");
    let result = validate_rule(
        &transitive_negated_alias_duplicate,
        &options(SpecificPlatform::UboExtChrome),
    );
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.message().contains("duplicate")),
        "{:?}",
        result.errors
    );

    let allowed_csp_conflict_name = parse("ads$1p,csp=value");
    let result = validate_rule(
        &allowed_csp_conflict_name,
        &options(SpecificPlatform::UboExtChrome),
    );
    assert!(
        !result
            .errors
            .iter()
            .any(|error| error.message().contains("conflict")),
        "{:?}",
        result.errors
    );

    let inverse_conflict = parse("ads$csp=value,script");
    let result = validate_rule(&inverse_conflict, &ValidationOptions::default());
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.message().contains("conflict"))
    );
}

#[test]
fn validates_current_ubo_spellings_and_reports_exact_delivery_stage() {
    use SpecificPlatform as S;

    for (name, value) in [
        ("requestheader", "x-requested-with"),
        ("responseheader", "x-test"),
        ("top", "example.org"),
        ("urlskip", "utm_"),
        ("uritransform", "/ads/ok/"),
    ] {
        let input = format!("ads${name}={value}");
        assert!(
            validate_rule(&parse(&input), &options(S::UboExtChrome)).is_valid(),
            "{input}"
        );
    }
    assert!(validate_rule(&parse("@@ads$uritransform"), &options(S::UboExtChrome)).is_valid());
    assert!(!validate_rule(&parse("ads$uritransform"), &options(S::UboExtChrome)).is_valid());

    let accepted_dnr = [
        "ads$responseheader=x-test",
        "ads$top=example.org",
        "ads$uritransform=/ads/ok/",
    ];
    for input in accepted_dnr {
        assert!(
            validate_rule(&parse(input), &options(S::UboExtChromeMv3)).is_valid(),
            "{input}"
        );
    }

    for input in [
        "ads$redirect-rule=noop.js",
        "ads$requestheader=x-requested-with",
        "ads$urlskip=utm_",
        "ads$replace=/ads/ok/",
    ] {
        let result = validate_rule(&parse(input), &options(S::UboExtChromeMv3));
        assert!(!result.is_valid(), "{input}");
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("DNR stage")),
            "{input}: {:?}",
            result.errors
        );
    }

    let old_spelling = validate_rule(
        &parse("ads$urltransform=/ads/ok/"),
        &options(S::UboExtChrome),
    );
    assert!(!old_spelling.is_valid());
    assert!(
        old_spelling
            .errors
            .iter()
            .any(|error| error.message().contains("source stage"))
    );
}

#[test]
fn consumer_modifier_validation_never_uses_another_product_union() {
    use SpecificPlatform as S;

    assert!(!validate_rule(&parse("ads$tag=reviewed"), &options(S::BraveOsLinux)).is_valid());
    assert!(
        validate_rule(
            &parse("||example.org^$popup,third-party"),
            &options(S::BraveOsIos),
        )
        .is_valid()
    );
    assert!(validate_rule(&parse("||example.org^$~popup"), &options(S::BraveOsIos),).is_valid());
    assert!(validate_rule(&parse("ads$method=get"), &options(S::BraveOsLinux)).is_valid());
    assert!(!validate_rule(&parse("ads$hls"), &options(S::BraveOsLinux),).is_valid());

    assert!(validate_rule(&parse("ads$tag=reviewed"), &options(S::FirefoxOsLinux)).is_valid());
    for unsupported in [
        "ads$method=get",
        "ads$rewrite=noop.js",
        "ads$to=example.org",
    ] {
        assert!(
            !validate_rule(&parse(unsupported), &options(S::FirefoxOsLinux)).is_valid(),
            "{unsupported}"
        );
    }

    for supported in ["ads$redirect=noop.js", "ads$removeparam=utm_source"] {
        assert!(
            validate_rule(&parse(supported), &options(S::WblockExtSafariMacos)).is_valid(),
            "{supported}"
        );
    }

    for unsupported in [
        "ads$redirect-rule=noop.js",
        "ads$requestheader=x-requested-with",
        "ads$responseheader=x-test",
    ] {
        let result = validate_rule(&parse(unsupported), &options(S::WblockExtSafariMacos));
        assert!(!result.is_valid(), "{unsupported}");
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("WebKit stage")),
            "{unsupported}: {:?}",
            result.errors
        );
    }
}

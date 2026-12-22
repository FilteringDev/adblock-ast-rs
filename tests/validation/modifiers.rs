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

use adblock_ast::compatibility_tables::{ArgumentRole, JsonPathDialect, SpecificPlatform};
use adblock_ast::errors::ValidationErrorKind;
use adblock_ast::nodes::{
    AdblockSyntax, BasicNetworkRule, CosmeticRule, CosmeticRuleSeparator, ElementHidingRule,
    ElementHidingRuleBody, EmptyRule, HostRule, HostnameList, ModifierList, NetworkRule, Parameter,
    ParameterList, QuoteKind, Rule, RuleMetadata, ScriptletArgument, SelectorList, SourceSpan,
    Value,
};
use adblock_ast::parser::{ParseMode, ParserOptions, parse_filter_list, parse_rule};
use adblock_ast::validator::jsonpath::{
    JsonPathAnalysisState, JsonPathMode, JsonPathOperation, JsonPathSyntax,
    analyze_jsonpath_with_mode,
};
use adblock_ast::validator::{
    ValidationOptions, ValidationResult, ValidationWarningKind, validate_filter_list, validate_rule,
};

fn parse(input: &str) -> Rule {
    parse_rule(input, &ParserOptions::default()).expect("valid parser input")
}

fn options(platform: SpecificPlatform) -> ValidationOptions {
    ValidationOptions::new(platform)
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn public_api_is_send_sync_and_defaults_are_safe() {
    assert_send_sync::<ValidationOptions>();
    assert_send_sync::<ValidationResult>();
    let defaults = ValidationOptions::default();
    assert_eq!(defaults.platform, SpecificPlatform::AdgExtChrome);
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
        "example.org#$#override-property-read ads true",
    ] {
        let result = validate_rule(&parse(input), &wblock);
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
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
        let result = validate_rule(&rule, &ValidationOptions::default());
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
    assert!(validate_rule(&hosts, &ValidationOptions::default()).is_valid());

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
        ("ads$replace=abc", SpecificPlatform::AdgOsWindows, true),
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

#[test]
fn scriptlet_aliases_platform_arity_and_empty_arguments_are_validated() {
    let adg = parse("#%#//scriptlet('set-constant.js', 'ads', 'false')");
    assert!(validate_rule(&adg, &ValidationOptions::default()).is_valid());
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
        &ValidationOptions::default(),
    );
    assert!(
        too_many
            .errors
            .iter()
            .any(|error| error.message().contains("at most"))
    );
    let too_many_after_mode = validate_rule(
        &parse("#%#//scriptlet('json-prune', '$.a', '', '', 'jsonpath', 'extra')"),
        &ValidationOptions::default(),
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
    assert!(validate_rule(&omitted_contract, &ValidationOptions::default()).is_valid());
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
        &ValidationOptions::default(),
    );
    assert!(optional_empty.is_valid());

    let missing = parse("##+js(set-constant.js)");
    let result = validate_rule(&missing, &options(SpecificPlatform::UboExtChrome));
    assert!(result.errors.iter().all(|error| error.span().is_some()));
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
fn validates_adguard_ubo_and_abp_jsonpath_dialects() {
    let adg_supported = parse("#%#//scriptlet('json-prune', '$.ads[0].name', '$.required')");
    assert!(validate_rule(&adg_supported, &ValidationOptions::default()).is_valid());
    let adg_guard = parse("#%#//scriptlet('json-prune', '[?(@.required)]$.ads', '')");
    assert!(validate_rule(&adg_guard, &ValidationOptions::default()).is_valid());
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
    assert!(validate_rule(&explicit_jsonpath, &ValidationOptions::default()).is_valid());
    let explicit_legacy = parse("#%#//scriptlet('json-prune', '$.ads', '', '', 'legacy')");
    let result = validate_rule(&explicit_legacy, &ValidationOptions::default());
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
    let result = validate_rule(&adg_unsupported, &ValidationOptions::default());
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
    let raw = parse("#$#json-prune ads.items[0]");
    assert!(validate_rule(&raw, &abp).is_valid());
    let advanced = parse("#$#json-prune ads[?(.active)]");
    let result = validate_rule(&advanced, &abp);
    assert!(result.is_valid());
    assert!(!result.warnings.is_empty());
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

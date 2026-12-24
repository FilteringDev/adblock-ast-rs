use std::sync::Arc;

use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::nodes::{
    ExtendedCssAction, ExtendedCssActionKind, ExtendedCssArgument, ExtendedCssArgumentValue,
    ExtendedCssDialect, ExtendedCssOperator, ExtendedCssOperatorKind, ExtendedCssSelectorComponent,
};
use adblock_ast::{
    ExtendedCssParser, ExtendedCssValidator, FeatureSupport, Platform, PlatformDefinition,
    PlatformRegistry, SyntaxFeature, ValidationErrorKind, ValidationOptions, Value,
};

fn parse(input: &str) -> adblock_ast::nodes::ExtendedCssRule {
    ExtendedCssParser
        .parse(input)
        .unwrap_or_else(|error| panic!("{input}: {error:?}"))
}

fn options(platform: SpecificPlatform) -> ValidationOptions {
    ValidationOptions::new(platform)
}

#[test]
fn validates_adguard_ubo_abp_and_wblock_product_shapes() {
    for (input, platform) in [
        (
            "example.org#$?#.ad:has-text(/Sponsored/i):upward(2) { display: none }",
            SpecificPlatform::AdgExtChrome,
        ),
        (
            "example.org#?#.ad:has-text(/Sponsored/i):upward(2):remove-attr(data-ad)",
            SpecificPlatform::UboExtChrome,
        ),
        (
            "example.org#?#div:-abp-properties(color=/red/)",
            SpecificPlatform::AbpExtChrome,
        ),
        (
            "example.org#?#.ad:watch-attr(class):shadow(.panel):xpath(//div)",
            SpecificPlatform::WblockExtSafariMacos,
        ),
    ] {
        let result = ExtendedCssValidator::validate(&parse(input), &options(platform));
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
}

#[test]
fn validates_native_has_and_not_without_procedural_operator_support() {
    for (input, platform) in [
        (
            "example.org##.ad:has(.sponsor)",
            SpecificPlatform::AdgExtChrome,
        ),
        (
            "example.org##.ad:not(.promo)",
            SpecificPlatform::UboExtChrome,
        ),
        (
            "example.org#@#.ad:has(> .sponsor)",
            SpecificPlatform::AbpExtChrome,
        ),
        (
            "example.org##.ad:not(:has(.promo))",
            SpecificPlatform::WblockExtSafariMacos,
        ),
    ] {
        let rule = parse(input);
        assert_eq!(
            rule.body.selector.children[0].components.len(),
            1,
            "{input}"
        );
        let result = ExtendedCssValidator::validate(&rule, &options(platform));
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
}

#[test]
fn rejects_unsupported_product_action_and_removed_dialect_syntax() {
    let ubo_style = parse("example.org##.ad:style(display: none)");
    let wrong_target =
        ExtendedCssValidator::validate(&ubo_style, &options(SpecificPlatform::AdgExtChrome));
    assert!(wrong_target.errors.iter().any(|error| {
        error.kind() == ValidationErrorKind::UnsupportedPlatform
            && error.message().contains("UBlockOrigin")
    }));

    let if_not = parse("example.org#?#.ad:if-not(.sponsor)");
    let adguard = ExtendedCssValidator::validate(&if_not, &options(SpecificPlatform::AdgExtChrome));
    assert!(adguard.errors.iter().any(|error| {
        error.kind() == ValidationErrorKind::UnsupportedPlatform
            && error.message().contains("not supported")
    }));

    let brave_only = parse("example.org#?#.ad:if(.sponsor)");
    let mut brave_only = brave_only;
    brave_only.dialect = ExtendedCssDialect::Brave;
    let brave =
        ExtendedCssValidator::validate(&brave_only, &options(SpecificPlatform::UboExtChrome));
    assert!(brave.errors.iter().any(|error| {
        error.kind() == ValidationErrorKind::UnsupportedPlatform
            && error.message().contains("Brave")
    }));
}

#[test]
fn validates_required_empty_shape_and_numeric_argument_contracts() {
    for input in [
        "example.org#?#.ad:has-text()",
        "example.org#?#.ad:upward",
        "example.org#?#.ad:upward(0)",
        "example.org#?#.ad:upward(256)",
        "example.org#?#.ad:others(value)",
    ] {
        let result =
            ExtendedCssValidator::validate(&parse(input), &options(SpecificPlatform::UboExtChrome));
        assert!(!result.is_valid(), "{input}");
    }

    let valid = parse("example.org#?#.ad:upward(1)");
    assert!(
        ExtendedCssValidator::validate(&valid, &options(SpecificPlatform::UboExtChrome)).is_valid()
    );

    let mut wrong_shape = parse("example.org#?#.ad:has-text(x)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut wrong_shape.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    operator.argument.as_mut().unwrap().value =
        ExtendedCssArgumentValue::Integer(Value::new(1_u32));
    assert!(
        !ExtendedCssValidator::validate(&wrong_shape, &options(SpecificPlatform::UboExtChrome),)
            .is_valid()
    );
}

#[test]
fn admits_only_proven_ubo_quoted_empty_text_patterns() {
    for input in [
        r#"example.org#?#.ad:has-text("")"#,
        "example.org#?#.ad:has-text('')",
    ] {
        let rule = parse(input);
        let ExtendedCssSelectorComponent::Operator(operator) =
            &rule.body.selector.children[0].components[1]
        else {
            panic!("operator");
        };
        let ExtendedCssArgumentValue::Pattern(pattern) =
            &operator.argument.as_ref().expect("argument").value
        else {
            panic!("pattern");
        };
        assert_ne!(pattern.quote, adblock_ast::QuoteKind::Unquoted, "{rule:?}");
        let result =
            ExtendedCssValidator::validate(&rule, &options(SpecificPlatform::UboExtChrome));
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }

    for (input, platform) in [
        (
            r#"example.org#$?#.ad:has-text("") { display: none }"#,
            SpecificPlatform::AdgExtChrome,
        ),
        (
            "example.org#?#.ad:has-text()",
            SpecificPlatform::UboExtChrome,
        ),
    ] {
        let result = ExtendedCssValidator::validate(&parse(input), &options(platform));
        assert!(!result.is_valid(), "{input} unexpectedly passed");
    }
}

#[test]
fn accepts_matches_media_anywhere_in_ubo_operator_chains() {
    for position in 0..=2 {
        let mut rule = parse("example.org#?#.ad:has-text(x) > .child");
        let components = &mut rule.body.selector.children[0].components;
        let component = components.remove(1);
        assert!(matches!(
            component,
            ExtendedCssSelectorComponent::Operator(_)
        ));
        let operator = ExtendedCssOperator::new("matches-media")
            .with_kind(ExtendedCssOperatorKind::MatchesMedia)
            .with_argument(ExtendedCssArgument::new(ExtendedCssArgumentValue::Raw(
                Value::new("screen"),
            )));
        components.insert(position, ExtendedCssSelectorComponent::Operator(operator));
        let result =
            ExtendedCssValidator::validate(&rule, &options(SpecificPlatform::UboExtChrome));
        assert!(
            result.is_valid(),
            "position {position}: {:?}",
            result.errors
        );
    }
}

#[test]
fn enforces_ubo_safe_style_declaration_restrictions() {
    let valid = parse("example.org##.ad:style(display: none !important)");
    assert!(
        ExtendedCssValidator::validate(&valid, &options(SpecificPlatform::UboExtChrome),)
            .is_valid()
    );

    let mut empty = valid;
    let ExtendedCssSelectorComponent::Action(action) =
        &mut empty.body.selector.children[0].components[1]
    else {
        panic!("action");
    };
    let ExtendedCssArgumentValue::Raw(declarations) =
        &mut action.argument.as_mut().expect("argument").value
    else {
        panic!("declarations");
    };
    declarations.value.clear();
    assert!(
        !ExtendedCssValidator::validate(&empty, &options(SpecificPlatform::UboExtChrome))
            .is_valid()
    );

    for input in [
        "example.org##.ad:style(background: image-set(x 1x))",
        "example.org##.ad:style(background: URL(x))",
        r#"example.org##.ad:style(content: '\61')"#,
        "example.org##.ad:style(color: /* comment */ red)",
        "example.org##.ad:style(top: 0 / /x)",
    ] {
        let result =
            ExtendedCssValidator::validate(&parse(input), &options(SpecificPlatform::UboExtChrome));
        assert!(!result.is_valid(), "{input} unexpectedly passed");
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::InvalidValue),
            "{input}: {:?}",
            result.errors
        );
    }
}

#[test]
fn enforces_brave_action_argument_and_style_boundaries() {
    for input in [
        "example.org##.ad:remove-attr(data-ad)",
        "example.org##.ad:remove-class(sponsor)",
        r#"example.org##.ad:remove-attr( "data-ad")"#,
        "example.org##.ad:remove-class( /sponsor/)",
        "example.org##.ad:style(top: 0 / /x)",
    ] {
        let result =
            ExtendedCssValidator::validate(&parse(input), &options(SpecificPlatform::BraveOsLinux));
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }

    for input in [
        r#"example.org##.ad:remove-attr("data-ad")"#,
        "example.org##.ad:remove-attr(/data-.*/)",
        "example.org##.ad:remove-class('sponsor')",
        "example.org##.ad:remove-class(/sponsor/)",
    ] {
        let result =
            ExtendedCssValidator::validate(&parse(input), &options(SpecificPlatform::BraveOsLinux));
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("quoted or regex")),
            "{input}: {:?}",
            result.errors
        );
    }

    for declarations in [
        "background: image-set(x 1x)",
        "background: URL(x)",
        r#"content: '\61'"#,
        "color: /* comment */ red",
    ] {
        let input = format!("example.org##.ad:style({declarations})");
        let result = ExtendedCssValidator::validate(
            &parse(&input),
            &options(SpecificPlatform::BraveOsLinux),
        );
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("unsafe")),
            "{input}: {:?}",
            result.errors
        );
    }
}

#[test]
fn separates_wblock_content_blocker_from_scripts_extension_capabilities() {
    let procedural = parse("example.org#?#.ad:has-text(foo)");
    assert!(
        !ExtendedCssValidator::validate(&procedural, &options(SpecificPlatform::WblockCbMacos),)
            .is_valid()
    );
    assert!(
        ExtendedCssValidator::validate(
            &procedural,
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .is_valid()
    );

    let content = parse("example.org#?#.host:content(.template-content)");
    assert!(
        !ExtendedCssValidator::validate(
            &content,
            &options(SpecificPlatform::WblockExtSafariMacos),
        )
        .is_valid()
    );
}

#[test]
fn separates_ublock_origin_from_lite_runtime_only_operators() {
    let content = parse("example.org#?#.host:content(.template-content)");
    assert!(
        ExtendedCssValidator::validate(&content, &options(SpecificPlatform::UboExtChrome),)
            .is_valid()
    );
    for platform in [
        SpecificPlatform::UboExtChromeMv3,
        SpecificPlatform::UboExtOperaMv3,
        SpecificPlatform::UboExtEdgeMv3,
        SpecificPlatform::UboExtFirefoxMv3,
        SpecificPlatform::UboExtSafariMv3,
    ] {
        let result = ExtendedCssValidator::validate(&content, &options(platform));
        assert!(!result.is_valid(), "{platform:?}: {result:?}");
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("content")
                    && error.message().contains("not supported")),
            "{platform:?}: {result:?}"
        );
    }
}

#[test]
fn restricts_empty_trimmed_to_the_pinned_adguard_dialect() {
    let adguard = parse("example.org#$?#.ad:empty-trimmed { display: none }");
    assert!(
        ExtendedCssValidator::validate(&adguard, &options(SpecificPlatform::AdgExtChrome),)
            .is_valid()
    );

    let ubo = parse("example.org#?#.ad:empty-trimmed");
    assert!(
        !ExtendedCssValidator::validate(&ubo, &options(SpecificPlatform::UboExtChrome)).is_valid()
    );
}

#[test]
fn validates_action_placement_unknown_names_and_kind_name_consistency() {
    let mut action_nonfinal = parse("example.org#?#.ad:remove()");
    action_nonfinal.body.selector.children[0].components.push(
        parse("example.org#?#.child").body.selector.children[0]
            .components
            .remove(0),
    );
    let result =
        ExtendedCssValidator::validate(&action_nonfinal, &options(SpecificPlatform::UboExtChrome));
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.message().contains("unique and final"))
    );

    let unknown = parse("example.org#?#.ad:future(value)");
    assert!(
        ExtendedCssValidator::validate(&unknown, &options(SpecificPlatform::UboExtChrome))
            .errors
            .iter()
            .any(|error| error.message().contains("unknown"))
    );

    let mut mismatch = parse("example.org#?#.ad:has(.sponsor)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut mismatch.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    operator.name.value = "upward".to_owned();
    assert!(
        ExtendedCssValidator::validate(&mismatch, &options(SpecificPlatform::UboExtChrome))
            .errors
            .iter()
            .any(|error| error.message().contains("incompatible"))
    );
}

#[test]
fn admits_only_each_products_matches_property_source_spelling() {
    assert!(
        ExtendedCssValidator::validate(
            &parse("example.org#?#.ad:matches-prop(owner.active=yes)"),
            &options(SpecificPlatform::UboExtChrome),
        )
        .is_valid()
    );
    let ubo_canonical = ExtendedCssValidator::validate(
        &parse("example.org#?#.ad:matches-property(owner.active=yes)"),
        &options(SpecificPlatform::UboExtChrome),
    );
    assert!(
        ubo_canonical
            .errors
            .iter()
            .any(|error| error.message().contains("spelling")
                && error.message().contains("not admitted")),
        "{ubo_canonical:?}"
    );

    assert!(
        ExtendedCssValidator::validate(
            &parse("example.org#?#.ad:matches-property(owner.active=yes)"),
            &options(SpecificPlatform::AdgExtChrome),
        )
        .is_valid()
    );
}

#[test]
fn validates_abp_properties_as_full_stylesheet_patterns() {
    for input in [
        "example.org#?#.ad:-abp-properties(color: red; display: block)",
        r"example.org#?#.ad:-abp-properties(/color:\s*red/)",
    ] {
        let result =
            ExtendedCssValidator::validate(&parse(input), &options(SpecificPlatform::AbpExtChrome));
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }

    let mut invalid = parse(r"example.org#?#.ad:-abp-properties(/valid/)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut invalid.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    let ExtendedCssArgumentValue::Pattern(pattern) = &mut operator.argument.as_mut().unwrap().value
    else {
        panic!("stylesheet pattern");
    };
    pattern.value.value = "[invalid".to_owned();
    assert!(
        !ExtendedCssValidator::validate(&invalid, &options(SpecificPlatform::AbpExtChrome))
            .is_valid()
    );
}

#[test]
fn requires_abp_remove_and_style_actions_to_use_braced_bodies() {
    for input in [
        "example.org#?#.ad:remove()",
        "example.org#?#.ad:style(color: red)",
    ] {
        let mut rule = parse(input);
        rule.dialect = ExtendedCssDialect::AdblockPlus;
        rule.metadata.syntax = adblock_ast::nodes::AdblockSyntax::AdblockPlus;
        let result =
            ExtendedCssValidator::validate(&rule, &options(SpecificPlatform::AbpExtChrome));
        assert!(!result.is_valid(), "{input}");
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("requires a braced cosmetic body")),
            "{input}: {result:?}"
        );
    }

    let spaced = ExtendedCssValidator::validate(
        &parse("example.org#?#.ad { remove: true; }"),
        &options(SpecificPlatform::AbpExtChrome),
    );
    assert!(!spaced.is_valid(), "{spaced:?}");

    for input in [
        "example.org#?#.ad { display: none }",
        "example.org#?#.ad { remove:true; }",
    ] {
        let result =
            ExtendedCssValidator::validate(&parse(input), &options(SpecificPlatform::AbpExtChrome));
        assert!(result.is_valid(), "{input}: {:?}", result.errors);
    }
}

#[test]
fn consumer_targets_reject_unscoped_or_multi_branch_procedural_filters() {
    for input in ["##.ad:has-text(sponsored)", "##.a:has-text(sponsored),.b"] {
        let result =
            ExtendedCssValidator::validate(&parse(input), &options(SpecificPlatform::BraveOsLinux));
        assert!(
            result
                .errors
                .iter()
                .any(|error| { error.message().contains("require a hostname constraint") }),
            "{input}: {result:?}"
        );
    }
    assert!(
        ExtendedCssValidator::validate(
            &parse("example.org##.a:has-text(sponsored),.b"),
            &options(SpecificPlatform::BraveOsLinux),
        )
        .errors
        .iter()
        .any(|error| error.message().contains("selector lists"))
    );
    assert!(
        ExtendedCssValidator::validate(
            &parse("~example.org##.ad:has-text(sponsored)"),
            &options(SpecificPlatform::BraveOsLinux),
        )
        .is_valid()
    );

    for input in ["##.ad:has-text(sponsored)", "##.ad:remove()"] {
        assert!(
            !ExtendedCssValidator::validate(
                &parse(input),
                &options(SpecificPlatform::WblockExtSafariMacos),
            )
            .is_valid(),
            "{input}"
        );
    }
    for input in [
        "example.org##.ad:has-text(sponsored)",
        "#@#.ad:has-text(sponsored)",
    ] {
        assert!(
            ExtendedCssValidator::validate(
                &parse(input),
                &options(SpecificPlatform::WblockExtSafariMacos),
            )
            .is_valid(),
            "{input}"
        );
    }
}

#[test]
fn enforces_abp_inline_css_property_and_value_allowlist() {
    for input in [
        "example.org#?#.ad { display: none }",
        "example.org#?#.ad { margin: 1px 2.5em -3% 1rem .5vmin }",
        "example.org#?#.ad { color: #abc }",
    ] {
        assert!(
            ExtendedCssValidator::validate(
                &parse(input),
                &options(SpecificPlatform::AbpExtChrome),
            )
            .is_valid(),
            "{input}"
        );
    }
    for input in [
        "example.org#?#.ad { color: red }",
        "example.org#?#.ad { background: url(x) }",
        "example.org#?#.ad { remove: true; }",
        "example.org#?#.ad { 1color: none }",
        "example.org#?#.ad { display: }",
    ] {
        let result =
            ExtendedCssValidator::validate(&parse(input), &options(SpecificPlatform::AbpExtChrome));
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("unsupported property")),
            "{input}: {result:?}"
        );
    }
}

#[test]
fn requires_abp_positive_domains_without_restricting_parser_admission() {
    for input in ["#?#.ad:has-text(foo)", "~example.org#?#.ad:has-text(foo)"] {
        let rule = parse(input);
        let result =
            ExtendedCssValidator::validate(&rule, &options(SpecificPlatform::AbpExtChrome));
        assert!(!result.is_valid(), "{input}: {result:?}");
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("active dotted")),
            "{input}: {result:?}"
        );
    }

    for input in [
        "example.org#?#.ad:has-text(foo)",
        "localhost#?#.ad:has-text(foo)",
        "#@?#.ad:has-text(foo)",
    ] {
        assert!(
            ExtendedCssValidator::validate(
                &parse(input),
                &options(SpecificPlatform::AbpExtChrome),
            )
            .is_valid(),
            "{input}"
        );
    }
}

#[test]
fn admits_only_abp_text_operator_spellings() {
    for input in [
        "example.org#?#.ad:has-text(foo)",
        "example.org#?#.ad:-abp-contains(foo)",
    ] {
        assert!(
            ExtendedCssValidator::validate(
                &parse(input),
                &options(SpecificPlatform::AbpExtChrome),
            )
            .is_valid(),
            "{input}"
        );
    }
    let rule = parse("example.org#?#.ad:contains(foo)");
    let result = ExtendedCssValidator::validate(&rule, &options(SpecificPlatform::AbpExtChrome));
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.message().contains("not admitted by dialect")),
        "ABP must not classify bare contains as a procedural text operator: {result:?}"
    );
}

#[test]
fn validates_nested_selectors_and_regex_through_typed_inputs() {
    let mut nested = parse("example.org#?#.ad:has(> .sponsor:has-text(/Ad/i))");
    assert!(
        ExtendedCssValidator::validate(&nested, &options(SpecificPlatform::UboExtChrome))
            .is_valid()
    );
    let ExtendedCssSelectorComponent::Operator(has) =
        &mut nested.body.selector.children[0].components[1]
    else {
        panic!("has");
    };
    let ExtendedCssArgumentValue::Selector(selector) = &mut has.argument.as_mut().unwrap().value
    else {
        panic!("nested selector");
    };
    selector.children[0]
        .components
        .push(ExtendedCssSelectorComponent::Action(
            ExtendedCssAction::new("style")
                .with_kind(ExtendedCssActionKind::Style)
                .with_argument(ExtendedCssArgument::new(ExtendedCssArgumentValue::Raw(
                    Value::new("display: none"),
                ))),
        ));
    selector.children[0].components.push(
        parse("example.org#?#.child").body.selector.children[0]
            .components
            .remove(0),
    );
    assert!(
        !ExtendedCssValidator::validate(&nested, &options(SpecificPlatform::UboExtChrome))
            .is_valid()
    );

    let mut invalid_regex = parse("example.org#?#.ad:has-text(/x/)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut invalid_regex.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    let ExtendedCssArgumentValue::Pattern(pattern) = &mut operator.argument.as_mut().unwrap().value
    else {
        panic!("pattern");
    };
    pattern.value.value = "[abc".to_owned();
    let invalid_result =
        ExtendedCssValidator::validate(&invalid_regex, &options(SpecificPlatform::UboExtChrome));
    assert!(!invalid_result.is_valid(), "{invalid_result:?}");
}

#[test]
fn rejects_actions_below_structural_operators_with_action_spans() {
    for input in [
        "example.org#?#.a:has(.b)",
        "example.org#?#.a:not(.b:has-text(x))",
        "example.org#?#.a:if(.b)",
        "example.org#?#.host:content(.b)",
    ] {
        let mut rule = parse(input);
        let ExtendedCssSelectorComponent::Operator(operator) =
            &mut rule.body.selector.children[0].components[1]
        else {
            panic!("operator");
        };
        let ExtendedCssArgumentValue::Selector(nested) =
            &mut operator.argument.as_mut().unwrap().value
        else {
            panic!("selector");
        };
        let action = parse("example.org#?#.b:remove()").body.selector.children[0]
            .components
            .pop()
            .unwrap();
        let action_span = action.as_action().unwrap().span;
        nested.children[0].components.push(action);

        let result =
            ExtendedCssValidator::validate(&rule, &options(SpecificPlatform::UboExtChrome));
        assert!(!result.is_valid(), "{input}");
        let error = result
            .errors
            .iter()
            .find(|error| error.message().contains("below a structural operator"))
            .unwrap_or_else(|| panic!("{input}: {:?}", result.errors));
        assert_eq!(error.span(), action_span);
    }
}

#[test]
fn applies_ubo_procedural_external_and_inline_flag_profiles() {
    for platform in [
        SpecificPlatform::UboExtChrome,
        SpecificPlatform::UboExtFirefox,
        SpecificPlatform::UboExtChromeMv3,
        SpecificPlatform::UboExtSafariMv3,
    ] {
        for flag in ["d", "g", "s", "y"] {
            let input = format!("example.org#?#.ad:has-text(/x/{flag})");
            let result = ExtendedCssValidator::validate(&parse(&input), &options(platform));
            assert!(
                result
                    .errors
                    .iter()
                    .any(|error| error.message().contains("flag")
                        && error.message().contains(flag)),
                "{platform:?} {input}: {:?}",
                result.errors
            );
        }

        for input in [
            "example.org#?#.ad:has-text(/x/i)",
            "example.org#?#.ad:has-text(/x/m)",
            "example.org#?#.ad:has-text(/x/u)",
            "example.org#?#.ad:has-text(/(?s:x)/)",
        ] {
            let result = ExtendedCssValidator::validate(&parse(input), &options(platform));
            assert!(
                result.is_valid(),
                "{platform:?} {input}: {:?}",
                result.errors
            );
        }

        let inline_u = "example.org#?#.ad:has-text(/(?u:x)/)";
        let result = ExtendedCssValidator::validate(&parse(inline_u), &options(platform));
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.message().contains("inline flag `u`")),
            "{platform:?}: {:?}",
            result.errors
        );
    }

    let adguard = parse("example.org#$?#.ad:has-text(/x/d) { color: red }");
    assert!(
        ExtendedCssValidator::validate(&adguard, &options(SpecificPlatform::AdgExtChrome),)
            .is_valid(),
        "AdGuard's JavaScript literal flag surface must remain unchanged"
    );
}

#[test]
fn validates_body_separator_and_custom_registry_overrides() {
    let mut separator = parse("example.org#?#.ad:has-text(x)");
    separator.exception = true;
    assert!(
        !ExtendedCssValidator::validate(&separator, &options(SpecificPlatform::UboExtChrome))
            .is_valid()
    );

    let rule = parse("example.org#?#.ad:if(.sponsor)");
    let feature = SyntaxFeature::extended_css_operator("if");
    let definition = PlatformDefinition::new("abp-if", Platform::AbpExtChrome)
        .with_support(feature.clone(), FeatureSupport::Supported);
    let registry = PlatformRegistry::builder()
        .platform(definition)
        .build()
        .unwrap();
    let custom =
        ValidationOptions::for_platform(Platform::custom("abp-if"), Arc::new(registry)).unwrap();
    let result = ExtendedCssValidator::validate(&rule, &custom);
    assert!(result.is_valid(), "{:?}", result.errors);
}

trait ActionComponent {
    fn as_action(&self) -> Option<&ExtendedCssAction>;
}

impl ActionComponent for ExtendedCssSelectorComponent {
    fn as_action(&self) -> Option<&ExtendedCssAction> {
        match self {
            Self::Action(action) => Some(action),
            _ => None,
        }
    }
}

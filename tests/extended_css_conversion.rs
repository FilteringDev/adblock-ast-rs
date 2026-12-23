use std::sync::Arc;

use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::nodes::{
    ExtendedCssAction, ExtendedCssActionKind, ExtendedCssArgument, ExtendedCssArgumentValue,
    ExtendedCssOperator, ExtendedCssOperatorKind, ExtendedCssSelectorComponent,
};
use adblock_ast::{
    ConversionErrorKind, ConversionOptions, ExtendedCssConverter, ExtendedCssGenerator,
    ExtendedCssParser, FeatureSupport, Platform, PlatformDefinition, PlatformRegistry,
    SyntaxFeature,
};

fn parse(input: &str) -> adblock_ast::nodes::ExtendedCssRule {
    ExtendedCssParser.parse(input).expect("parse")
}

fn convert(
    input: &str,
    target: SpecificPlatform,
) -> (adblock_ast::ExtendedCssConversionResult, String) {
    let rule = parse(input);
    let before = rule.clone();
    let result = ExtendedCssConverter
        .convert(&rule, &ConversionOptions::new(target))
        .unwrap_or_else(|error| panic!("{input} -> {target:?}: {error:?}"));
    assert_eq!(rule, before, "conversion mutated source");
    let generated = ExtendedCssGenerator
        .generate(&result.rule)
        .expect("converted generation");
    (result, generated)
}

#[test]
fn converts_ubo_style_and_aliases_to_adguard_braced_css() {
    let (result, generated) = convert(
        "example.org##.ad:contains(\"Sponsored\"):style(color: red)",
        SpecificPlatform::AdgExtChrome,
    );
    assert!(result.converted);
    assert_eq!(
        generated,
        "example.org#$?#.ad:has-text(\"Sponsored\") { color: red }"
    );
}

#[test]
fn converts_adguard_braced_declarations_and_aliases_to_ubo_actions() {
    let (result, generated) = convert(
        "example.org#$?#.ad:has-text(foo) { color: red }",
        SpecificPlatform::UboExtChrome,
    );
    assert!(result.converted);
    assert_eq!(
        generated,
        "example.org#?#.ad:has-text(foo):style(color: red)"
    );
}

#[test]
fn converts_abp_and_ubo_aliases_in_nested_selector_arguments() {
    let (_, ubo) = convert(
        "example.org#?#div:-abp-has(> .ad:contains(foo))",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(ubo, "example.org#?#div:has(> .ad:has-text(foo))");

    let (_, abp) = convert(
        "example.org#?#div:has(> .ad:has-text(foo))",
        SpecificPlatform::AbpExtChrome,
    );
    assert_eq!(abp, "example.org#?#div:-abp-has(> .ad:-abp-contains(foo))");
}

#[test]
fn converts_matches_property_to_each_targets_source_spelling() {
    let (_, ubo) = convert(
        "example.org#?#.ad:matches-property(owner.active=yes)",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(ubo, "example.org#?#.ad:matches-prop(owner.active=yes)");

    let (_, adguard) = convert(
        "example.org##.ad:matches-prop(owner.active=yes):style(display: none)",
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(
        adguard,
        "example.org#$?#.ad:matches-property(owner.active=yes) { display: none }"
    );
}

#[test]
fn converts_final_remove_and_style_actions_to_braced_body_semantics() {
    let (_, remove) = convert("example.org#?#.ad:remove()", SpecificPlatform::AbpExtChrome);
    assert_eq!(remove, "example.org#?#.ad { remove:true; }");

    let (_, style) = convert(
        "example.org##.ad:style(display: none)",
        SpecificPlatform::AbpExtChrome,
    );
    assert_eq!(style, "example.org#?#.ad { display: none }");
}

#[test]
fn same_target_semantics_remain_unchanged_owned_values() {
    let input = "example.org#$?#.ad:has-text(foo) { color: red }";
    let (result, generated) = convert(input, SpecificPlatform::AdgExtChrome);
    assert!(!result.converted);
    assert_eq!(generated, input);
    assert_eq!(result.rule, parse(input));
}

#[test]
fn preserves_native_has_and_not_separators_when_converting() {
    for target in [
        SpecificPlatform::AdgExtChrome,
        SpecificPlatform::UboExtChrome,
        SpecificPlatform::AbpExtChrome,
        SpecificPlatform::WblockExtSafariMacos,
    ] {
        for input in [
            "example.org##.ad:has(.sponsor)",
            "example.org#@#.ad:not(.promo)",
        ] {
            let (_, generated) = convert(input, target);
            assert_eq!(generated, input, "{input} -> {target:?}");
        }
    }

    let (_, procedural) = convert(
        "example.org##.ad:has(.sponsor):remove-attr(data-ad)",
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(
        procedural,
        "example.org##.ad:has(.sponsor):remove-attr(data-ad)"
    );
}

#[test]
fn fails_closed_for_unsupported_operators_actions_and_content_blockers() {
    for (input, target) in [
        (
            "example.org#?#.ad:if(.sponsor)",
            SpecificPlatform::AdgExtChrome,
        ),
        (
            "example.org#?#.ad:-abp-properties(color=red)",
            SpecificPlatform::UboExtChrome,
        ),
        (
            "example.org#?#.ad:matches-property(foo=bar)",
            SpecificPlatform::AbpExtChrome,
        ),
        (
            "example.org#?#.ad:has-text(foo)",
            SpecificPlatform::AdgCbSafari,
        ),
        (
            "example.org#?#.host:content(.template-content)",
            SpecificPlatform::WblockExtSafariMacos,
        ),
        (
            "example.org#?#.ad:has-text(foo)",
            SpecificPlatform::WblockCbMacos,
        ),
    ] {
        let error = ExtendedCssConverter
            .convert(&parse(input), &ConversionOptions::new(target))
            .expect_err("unsupported conversion");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedExtendedCss,
            "{input} -> {target:?}: {error:?}"
        );
    }
}

#[test]
fn preserves_origin_content_but_rejects_it_for_all_lite_targets() {
    let input = "example.org#?#.host:content(.template-content)";
    let (_, generated) = convert(input, SpecificPlatform::UboExtChrome);
    assert_eq!(generated, input);

    for target in [
        SpecificPlatform::UboExtChromeMv3,
        SpecificPlatform::UboExtOperaMv3,
        SpecificPlatform::UboExtEdgeMv3,
        SpecificPlatform::UboExtFirefoxMv3,
        SpecificPlatform::UboExtSafariMv3,
    ] {
        let error = ExtendedCssConverter
            .convert(&parse(input), &ConversionOptions::new(target))
            .expect_err("uBOL does not expose content()");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedExtendedCss,
            "{target:?}: {error:?}"
        );
    }
}

#[test]
fn preserves_native_separator_for_content_blocker_targets() {
    for target in [
        SpecificPlatform::AdgCbAndroid,
        SpecificPlatform::AdgCbIos,
        SpecificPlatform::AdgCbSafari,
        SpecificPlatform::WblockCbMacos,
        SpecificPlatform::WblockCbIos,
        SpecificPlatform::WblockCbIpados,
        SpecificPlatform::WblockCbVisionos,
    ] {
        for (input, expected) in [
            ("example.org##.ad", "example.org##.ad"),
            ("example.org#@#.ad", "example.org#@#.ad"),
            ("example.org#?#.ad", "example.org##.ad"),
            ("example.org#@?#.ad", "example.org#@#.ad"),
        ] {
            let (_, generated) = convert(input, target);
            assert_eq!(generated, expected, "{input} -> {target:?}");
        }
    }
}

#[test]
fn keeps_wblock_scripts_runtime_conversion_separate_from_content_blockers() {
    let mut trailing_media = parse("example.org#?#.ad > .child");
    trailing_media.body.selector.children[0].components.push(
        ExtendedCssSelectorComponent::Operator(
            ExtendedCssOperator::new("matches-media")
                .with_kind(ExtendedCssOperatorKind::MatchesMedia)
                .with_argument(ExtendedCssArgument::new(ExtendedCssArgumentValue::Raw(
                    adblock_ast::Value::new("screen"),
                ))),
        ),
    );
    let result = ExtendedCssConverter
        .convert(
            &trailing_media,
            &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos),
        )
        .expect("wBlock Scripts supports trailing matches-media");
    let generated = ExtendedCssGenerator
        .generate(&result.rule)
        .expect("converted generation");
    assert!(result.converted);
    assert_eq!(
        generated,
        "example.org#?#.ad > .child:matches-media(screen)"
    );

    let input = "example.org#?#.ad:watch-attr(class)";
    let (result, generated) = convert(input, SpecificPlatform::WblockExtSafariMacos);
    assert!(result.converted);
    assert_eq!(generated, input);

    for input in [
        "example.org#?#.ad:has-text(foo)",
        "example.org##.ad:style(color: red)",
    ] {
        assert_eq!(
            ExtendedCssConverter
                .convert(
                    &parse(input),
                    &ConversionOptions::new(SpecificPlatform::WblockCbMacos),
                )
                .expect_err("content blocker must not receive Scripts-extension syntax")
                .kind(),
            ConversionErrorKind::UnsupportedExtendedCss
        );
    }
}

#[test]
fn roundtrips_inline_matches_media_through_parse_generate_and_conversion() {
    let input = "example.org##.outer:has-text(x):matches-media(screen) > .child:style(color: red)";
    let canonical =
        "example.org##.outer:has-text(x):matches-media(screen)> .child:style(color: red)";
    let parsed = parse(input);
    assert_eq!(
        ExtendedCssGenerator.generate(&parsed).expect("generation"),
        canonical
    );

    let (result, generated) = convert(input, SpecificPlatform::UboExtChrome);
    assert!(!result.converted);
    assert_eq!(generated, canonical);
}

#[test]
fn rejects_unsafe_ubo_style_declarations_after_conversion() {
    for declarations in [
        "background: image-set(x 1x)",
        "background: URL(x)",
        r#"content: '\61'"#,
        "color: /* comment */ red",
        "top: 0 / /x",
    ] {
        let input = format!("example.org#$?#.ad {{ {declarations} }}");
        assert_eq!(
            ExtendedCssConverter
                .convert(
                    &parse(&input),
                    &ConversionOptions::new(SpecificPlatform::UboExtChrome),
                )
                .expect_err("unsafe uBO style declaration was converted")
                .kind(),
            ConversionErrorKind::UnsupportedExtendedCss,
            "{input}"
        );
    }
}

#[test]
fn rejects_unsafe_brave_actions_and_styles_after_conversion() {
    for input in [
        r#"example.org##.ad:remove-attr("data-ad")"#,
        "example.org##.ad:remove-class(/sponsor/)",
        "example.org#$?#.ad { background: URL(x) }",
    ] {
        let error = ExtendedCssConverter
            .convert(
                &parse(input),
                &ConversionOptions::new(SpecificPlatform::BraveOsLinux),
            )
            .expect_err("unsafe Brave conversion");
        assert_eq!(
            error.kind(),
            ConversionErrorKind::UnsupportedExtendedCss,
            "{input}: {error:?}"
        );
    }

    let (_, generated) = convert(
        "example.org#$?#.ad { top: 0 / /x }",
        SpecificPlatform::BraveOsLinux,
    );
    assert_eq!(generated, "example.org#?#.ad:style(top: 0 / /x)");
}

#[test]
fn rejects_kind_name_mismatch_and_lossy_multi_branch_style() {
    let mut mismatch = parse("example.org#?#.ad:has(.sponsor)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut mismatch.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    operator.kind = Some(ExtendedCssOperatorKind::Upward);
    assert_eq!(
        ExtendedCssConverter
            .convert(
                &mismatch,
                &ConversionOptions::new(SpecificPlatform::UboExtChrome),
            )
            .expect_err("mismatch")
            .kind(),
        ConversionErrorKind::InvalidRule
    );

    let mut mixed = parse("example.org#?#.a, .b");
    mixed.body.selector.children[0]
        .components
        .push(ExtendedCssSelectorComponent::Action(
            ExtendedCssAction::new("style")
                .with_kind(ExtendedCssActionKind::Style)
                .with_argument(ExtendedCssArgument::new(ExtendedCssArgumentValue::Raw(
                    adblock_ast::Value::new("display: none"),
                ))),
        ));
    assert_eq!(
        ExtendedCssConverter
            .convert(
                &mixed,
                &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
            )
            .expect_err("lossy mixed style")
            .kind(),
        ConversionErrorKind::UnsupportedExtendedCss
    );
}

#[test]
fn rejects_nested_actions_before_conversion() {
    let mut rule = parse("example.org#?#.a:if(.b)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut rule.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    let ExtendedCssArgumentValue::Selector(nested) = &mut operator.argument.as_mut().unwrap().value
    else {
        panic!("selector");
    };
    nested.children[0].components.push(
        parse("example.org#?#.b:remove()").body.selector.children[0]
            .components
            .pop()
            .unwrap(),
    );

    let error = ExtendedCssConverter
        .convert(
            &rule,
            &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
        )
        .expect_err("nested action");
    assert_eq!(error.kind(), ConversionErrorKind::InvalidRule);
    assert!(error.to_string().contains("below a structural operator"));
}

#[test]
fn custom_registry_overrides_are_honored_only_with_valid_target_output() {
    let feature = SyntaxFeature::extended_css_operator("if");
    let registry = Arc::new(
        PlatformRegistry::builder()
            .platform(
                PlatformDefinition::new("abp-if", Platform::AbpExtChrome)
                    .with_support(feature, FeatureSupport::Supported),
            )
            .build()
            .unwrap(),
    );
    let options = ConversionOptions::for_platform(Platform::custom("abp-if"), registry).unwrap();
    let result = ExtendedCssConverter
        .convert(&parse("example.org#?#.ad:if(.sponsor)"), &options)
        .expect("custom target override");
    assert_eq!(
        ExtendedCssGenerator.generate(&result.rule).unwrap(),
        "example.org#?#.ad:if(.sponsor)"
    );
}

#[test]
fn text_facade_runs_parse_convert_and_generate_without_reparse_inside_conversion() {
    let generated = ExtendedCssConverter
        .convert_text(
            "example.org##.ad:contains(foo):style(display: none)",
            &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
        )
        .expect("raw extended CSS conversion");
    assert_eq!(
        generated,
        "example.org#$?#.ad:has-text(foo) { display: none }"
    );
}

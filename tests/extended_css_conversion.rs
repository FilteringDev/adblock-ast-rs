use std::sync::Arc;

use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::nodes::{
    ExtendedCssAction, ExtendedCssActionKind, ExtendedCssArgument, ExtendedCssArgumentValue,
    ExtendedCssOperatorKind, ExtendedCssSelectorComponent,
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
fn converts_final_remove_and_style_actions_to_braced_body_semantics() {
    let (_, remove) = convert("example.org#?#.ad:remove()", SpecificPlatform::AbpExtChrome);
    assert_eq!(remove, "example.org#?#.ad { remove: true; }");

    let (_, style) = convert(
        "example.org##.ad:style(color: red)",
        SpecificPlatform::AbpExtChrome,
    );
    assert_eq!(style, "example.org#?#.ad { color: red }");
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

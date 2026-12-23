use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::converter::{ConversionOptions, RuleConversionResult, convert_rule};
use adblock_ast::generator::generate_rule;
use adblock_ast::nodes::AdblockProduct;
use adblock_ast::parser::{ParserOptions, parse_rule};

fn convert(input: &str, target: SpecificPlatform) -> (RuleConversionResult, Vec<String>) {
    let rule = parse_rule(input, &ParserOptions::default()).expect("valid test rule");
    let before = rule.clone();
    let mut options = ConversionOptions::new(target);
    if target.product() == AdblockProduct::AdGuard {
        options = options
            .with_filter_list_trusted(true)
            .with_trusted_resource_eligible(true);
    }
    let result = convert_rule(&rule, &options)
        .unwrap_or_else(|error| panic!("{input} -> {target:?}: {error:?}"));
    assert_eq!(rule, before, "conversion mutated its input");
    let generated = result
        .rules
        .iter()
        .map(|rule| generate_rule(rule).expect("generator-valid output"))
        .collect();
    (result, generated)
}

fn assert_abp_target_keeps(input: &str) {
    let (result, output) = convert(input, SpecificPlatform::AbpExtChrome);
    assert!(!result.converted, "{input}");
    assert_eq!(output, [input]);
}

#[test]
fn expands_abp_calls_and_escapes_single_call_arguments() {
    let (result, output) = convert(
        r#"example.org#$#log; override-property-read test\ prop false"#,
        SpecificPlatform::AdgExtChrome,
    );
    assert!(result.converted);
    assert_eq!(
        output,
        [
            "example.org#%#//scriptlet('log')",
            "example.org#%#//scriptlet('set-constant', 'test prop', 'false')"
        ]
    );

    let (_, escaped) = convert(
        r#"example.org#$#override-property-read hello\ world false"#,
        SpecificPlatform::UboExtChrome,
    );
    assert_eq!(
        escaped,
        ["example.org##+js(set-constant.js, hello world, false)"]
    );

    let (_, adg_empty) = convert(
        "example.org##+js(json-prune.js, ads, , stack)",
        SpecificPlatform::AdgExtChrome,
    );
    assert_eq!(
        adg_empty,
        ["example.org#%#//scriptlet('json-prune', 'ads', '', 'stack')"]
    );
    let adg_reparsed =
        parse_rule(&adg_empty[0], &ParserOptions::default()).expect("strict AdGuard output");
    assert!(generate_rule(&adg_reparsed).is_ok());

    let (_, abp_empty) = convert(
        "example.org##+js(aopr.js, ads,)",
        SpecificPlatform::AbpExtChrome,
    );
    assert_eq!(abp_empty, ["example.org#$#abort-on-property-read ads ''"]);
    parse_rule(&abp_empty[0], &ParserOptions::default()).expect("strict ABP output");
}

#[test]
fn monitoring_snippets_remain_owned() {
    for input in [
        "#$#log-if-selector-exists .ad",
        "#$#race start; log-if-script-loads foo.js label; race stop",
    ] {
        assert_abp_target_keeps(input);
    }
}

#[test]
fn addheader_remains_native() {
    assert_abp_target_keeps("ads$addheader=request:x-test:value");
}

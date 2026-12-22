use adblock_ast::nodes::{
    ExtendedCssAction, ExtendedCssActionKind, ExtendedCssArgument, ExtendedCssArgumentValue,
    ExtendedCssPattern, ExtendedCssPatternKind, ExtendedCssSelectorComponent,
};
use adblock_ast::{ExtendedCssGenerator, ExtendedCssParser, GenerationErrorKind, QuoteKind, Value};

fn parse(input: &str) -> adblock_ast::nodes::ExtendedCssRule {
    ExtendedCssParser.parse(input).expect("extended CSS parse")
}

#[test]
fn round_trips_ordered_selectors_actions_aliases_and_raw_unknowns() {
    for input in [
        "example.org#?#.ad:has(> .sponsor):has-text(/Sponsored/i):upward(2):remove-attr(data-ad)",
        "example.org#?#.ad:contains(\"Sponsored\")",
        "example.org#?#.ad:-abp-has(.sponsor)",
        "example.org#?#.ad:future-operator(/x,i/)",
        "example.org##.ad:style(display: none)",
        "example.org#?#.ad:xpath(/a(b)/)",
        "example.org#?#.ad:is(.sponsor):has-text('*')",
        "example.org#?#.ad:has-text('')",
        "example.org#?#.ad:has-text(/shop)",
        "example.org#?#.ad:has-text(/[/]/)",
        "example.org#$?#.ad:has-text(foo) { color: red }",
    ] {
        let rule = parse(input);
        assert_eq!(
            ExtendedCssGenerator.generate(&rule).expect(input),
            input,
            "{input}"
        );
    }
}

#[test]
fn round_trips_native_structural_css_without_an_extended_separator() {
    for input in [
        "example.org##.ad:has(.sponsor)",
        "example.org#@#.ad:not(.promo)",
        "example.org##.ad:has(> .sponsor):not(.promo)",
        r#"example.org##.ad:has([data-note=":remove()"])"#,
    ] {
        let rule = parse(input);
        assert_eq!(
            rule.body.selector.children[0].components.len(),
            1,
            "{input}"
        );
        assert_eq!(
            ExtendedCssGenerator.generate(&rule).expect(input),
            input,
            "{input}"
        );
    }
}

#[test]
fn canonicalizes_selector_lists_and_complex_native_segments() {
    let rule = parse("example.org#?#.a:upward(1),.b >span:has-text(x)");
    assert_eq!(
        ExtendedCssGenerator.generate(&rule).unwrap(),
        "example.org#?#.a:upward(1), .b > span:has-text(x)"
    );
}

#[test]
fn generates_media_and_remove_shapes_through_existing_cosmetic_rules() {
    let rule = parse("example.org##:matches-media(screen) .ad:remove()");
    assert_eq!(
        ExtendedCssGenerator.generate(&rule).unwrap(),
        "example.org##:matches-media(screen) .ad:remove()"
    );

    let adguard = parse("example.org#$?#.ad:has-text(foo) { remove: true; }");
    assert_eq!(
        ExtendedCssGenerator.generate(&adguard).unwrap(),
        "example.org#$?#.ad:has-text(foo) { remove: true; }"
    );
}

#[test]
fn semantic_names_are_authoritative_over_retained_raw_text() {
    let mut rule = parse("example.org#?#.ad:contains(foo)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut rule.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    operator.name.value = "has-text".to_owned();
    assert_eq!(
        ExtendedCssGenerator.generate(&rule).unwrap(),
        "example.org#?#.ad:has-text(foo)"
    );
}

#[test]
fn generates_typed_patterns_names_properties_and_selector_arguments() {
    let mut rule = parse("example.org#?#.ad:future(value)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut rule.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    operator.argument = Some(ExtendedCssArgument::new(
        ExtendedCssArgumentValue::NameValue {
            name: Value::new("data-id"),
            value: Some(Box::new(ExtendedCssArgument::new(
                ExtendedCssArgumentValue::Pattern(
                    ExtendedCssPattern::new(
                        "ad.+'",
                        ExtendedCssPatternKind::Regex,
                        QuoteKind::Unquoted,
                    )
                    .with_flags(Value::new("i")),
                ),
            ))),
        },
    ));
    assert_eq!(
        ExtendedCssGenerator.generate(&rule).unwrap(),
        "example.org#?#.ad:future(data-id=/ad.+'/i)"
    );
}

#[test]
fn rejects_nonfinal_multiple_and_empty_components() {
    let mut rule = parse("example.org#?#.ad:remove()");
    let branch = &mut rule.body.selector.children[0];
    branch.components.push(ExtendedCssSelectorComponent::Css(
        parse("example.org#?#.child").body.selector.children[0]
            .components
            .remove(0)
            .into_css()
            .expect("CSS component"),
    ));
    let error = ExtendedCssGenerator
        .generate(&rule)
        .expect_err("action cannot precede CSS");
    assert_eq!(error.kind(), GenerationErrorKind::InvalidConfiguration);

    let mut empty = parse("example.org#?#.ad");
    empty.body.selector.children[0].components.clear();
    assert_eq!(
        ExtendedCssGenerator
            .generate(&empty)
            .expect_err("empty branch")
            .kind(),
        GenerationErrorKind::InvalidConfiguration
    );
}

#[test]
fn rejects_actions_below_every_selector_operator() {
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
            panic!("selector argument");
        };
        let action = parse("example.org#?#.b:remove()").body.selector.children[0]
            .components
            .pop()
            .unwrap();
        nested.children[0].components.push(action);
        let error = ExtendedCssGenerator
            .generate(&rule)
            .expect_err("nested action");
        assert_eq!(error.kind(), GenerationErrorKind::InvalidConfiguration);
        assert!(
            error.to_string().contains("below a structural operator"),
            "{input}: {error}"
        );
    }
}

#[test]
fn rejects_invalid_names_unescaped_regex_and_mismatched_raw_arguments() {
    let mut invalid_name = parse("example.org#?#.ad:future(foo)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut invalid_name.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    operator.name.value.clear();
    assert_eq!(
        ExtendedCssGenerator
            .generate(&invalid_name)
            .expect_err("empty name")
            .kind(),
        GenerationErrorKind::InvalidConfiguration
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
    pattern.value.value = "a/b".to_owned();
    assert_eq!(
        ExtendedCssGenerator
            .generate(&invalid_regex)
            .expect_err("unescaped slash")
            .kind(),
        GenerationErrorKind::InvalidConfiguration
    );

    let mut raw = parse("example.org#?#.ad:future(foo)");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &mut raw.body.selector.children[0].components[1]
    else {
        panic!("operator");
    };
    operator.argument.as_mut().unwrap().value =
        ExtendedCssArgumentValue::Raw(Value::new("(broken"));
    assert_eq!(
        ExtendedCssGenerator
            .generate(&raw)
            .expect_err("unbalanced raw")
            .kind(),
        GenerationErrorKind::InvalidConfiguration
    );
}

#[test]
fn requires_shared_remove_and_nonempty_css_declarations() {
    let mut mixed = parse("example.org#$?#.a, .b { remove: true; }");
    mixed.body.selector.children[0].components.pop();
    let error = ExtendedCssGenerator
        .generate(&mixed)
        .expect_err("mixed removal");
    assert_eq!(error.kind(), GenerationErrorKind::InvalidConfiguration);

    let mut declarations = parse("example.org#$?#.ad { color: red }");
    declarations
        .body
        .declarations
        .as_mut()
        .unwrap()
        .value
        .clear();
    assert_eq!(
        ExtendedCssGenerator
            .generate(&declarations)
            .expect_err("empty declarations")
            .kind(),
        GenerationErrorKind::InvalidConfiguration
    );

    let mut duplicate_style = parse("example.org#$?#.ad { color: red }");
    duplicate_style.body.selector.children[0].components.push(
        ExtendedCssSelectorComponent::Action(
            ExtendedCssAction::new("style")
                .with_kind(ExtendedCssActionKind::Style)
                .with_argument(ExtendedCssArgument::new(ExtendedCssArgumentValue::Raw(
                    Value::new("color: blue"),
                ))),
        ),
    );
    assert_eq!(
        ExtendedCssGenerator
            .generate(&duplicate_style)
            .expect_err("duplicate style")
            .kind(),
        GenerationErrorKind::InvalidConfiguration
    );
}

trait ComponentExt {
    fn into_css(self) -> Option<adblock_ast::SelectorList>;
}

impl ComponentExt for ExtendedCssSelectorComponent {
    fn into_css(self) -> Option<adblock_ast::SelectorList> {
        match self {
            Self::Css(selector) => Some(selector),
            _ => None,
        }
    }
}

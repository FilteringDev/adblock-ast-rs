use adblock_ast::nodes::{
    ExtendedCssActionKind, ExtendedCssArgumentValue, ExtendedCssDialect, ExtendedCssOperatorKind,
    ExtendedCssPatternKind, ExtendedCssSelectorComponent, PseudoClassArgument, SimpleSelector,
};
use adblock_ast::{
    CapacityRegion, ExtendedCssParseOptions, ExtendedCssParser, ExtendedCssParserCapacity,
    ParseErrorKind, ParseMode, ParserOptions, QuoteKind,
};

fn parser() -> ExtendedCssParser {
    ExtendedCssParser
}

#[test]
fn parses_ordered_native_nested_pattern_number_and_action_components() {
    let input =
        "example.org#?#.ad:has(> .sponsor):has-text(/Sponsored/i):upward(2):remove-attr(data-ad)";
    let rule = parser().parse(input).expect("extended selector");
    let branch = &rule.body.selector.children[0];

    assert_eq!(rule.dialect, ExtendedCssDialect::UBlockOrigin);
    assert_eq!(branch.components.len(), 5);
    let ExtendedCssSelectorComponent::Operator(has) = &branch.components[1] else {
        panic!("second component must be has");
    };
    assert_eq!(has.kind, Some(ExtendedCssOperatorKind::Has));
    let Some(argument) = &has.argument else {
        panic!("has argument");
    };
    let ExtendedCssArgumentValue::Selector(nested) = &argument.value else {
        panic!("has argument must be nested selector");
    };
    assert_eq!(
        nested.children[0].components[0]
            .as_css()
            .expect("nested CSS")
            .children[0]
            .leading_combinator
            .as_ref()
            .expect("relative combinator")
            .value,
        adblock_ast::SelectorCombinator::Child
    );

    let ExtendedCssSelectorComponent::Operator(text) = &branch.components[2] else {
        panic!("third component must be has-text");
    };
    let ExtendedCssArgumentValue::Pattern(pattern) = &text.argument.as_ref().unwrap().value else {
        panic!("has-text argument");
    };
    assert_eq!(pattern.value.value, "Sponsored");
    assert_eq!(pattern.kind, ExtendedCssPatternKind::Regex);
    assert_eq!(pattern.flags.as_ref().unwrap().value, "i");

    let ExtendedCssSelectorComponent::Operator(upward) = &branch.components[3] else {
        panic!("fourth component must be upward");
    };
    assert!(matches!(
        upward.argument.as_ref().unwrap().value,
        ExtendedCssArgumentValue::Integer(ref value) if value.value == 2
    ));

    let ExtendedCssSelectorComponent::Action(action) = &branch.components[4] else {
        panic!("last component must be action");
    };
    assert_eq!(action.kind, Some(ExtendedCssActionKind::RemoveAttribute));
    let ExtendedCssArgumentValue::Pattern(pattern) = &action.argument.as_ref().unwrap().value
    else {
        panic!("action pattern");
    };
    assert_eq!(pattern.value.value, "data-ad");
    assert_eq!(pattern.quote, QuoteKind::Unquoted);
}

#[test]
fn parses_adguard_css_injection_and_ubo_style_as_distinct_shapes() {
    let adguard = parser()
        .parse("example.org#$?#.ad:has-text(foo) { color: red }")
        .expect("AdGuard extended CSS");
    assert_eq!(adguard.dialect, ExtendedCssDialect::AdGuard);
    assert_eq!(
        adguard.body.declarations.as_ref().unwrap().value,
        "color: red"
    );
    assert!(matches!(
        adguard.body.selector.children[0].components[1],
        ExtendedCssSelectorComponent::Operator(ref operator)
            if operator.kind == Some(ExtendedCssOperatorKind::Contains)
    ));

    let ubo = parser()
        .parse("example.org##.ad:style(display: none)")
        .expect("uBO style action");
    assert_eq!(ubo.dialect, ExtendedCssDialect::UBlockOrigin);
    assert!(ubo.body.declarations.is_none());
    assert!(matches!(
        ubo.body.selector.children[0].components[1],
        ExtendedCssSelectorComponent::Action(ref action)
            if action.kind == Some(ExtendedCssActionKind::Style)
    ));
}

#[test]
fn parses_aliases_css_property_and_name_value_arguments() {
    let rule = parser()
        .parse(
            "example.org#?#.ad:-abp-has(.sponsor):matches-css(display: /none/i):matches-attr(data-id=/ad.*/):nth-ancestor(3)",
        )
        .expect("aliases and arguments");
    let components = &rule.body.selector.children[0].components;
    let ExtendedCssSelectorComponent::Operator(has) = &components[1] else {
        panic!("has");
    };
    assert_eq!(has.kind, Some(ExtendedCssOperatorKind::Has));
    let ExtendedCssSelectorComponent::Operator(css) = &components[2] else {
        panic!("matches-css");
    };
    let ExtendedCssArgumentValue::CssProperty { property, pattern } =
        &css.argument.as_ref().unwrap().value
    else {
        panic!("CSS property argument");
    };
    assert_eq!(property.value, "display");
    assert_eq!(pattern.value.value, "none");
    assert_eq!(pattern.flags.as_ref().unwrap().value, "i");
    let ExtendedCssSelectorComponent::Operator(attribute) = &components[3] else {
        panic!("attribute");
    };
    let ExtendedCssArgumentValue::NameValue { name, value } =
        &attribute.argument.as_ref().unwrap().value
    else {
        panic!("name value argument");
    };
    assert_eq!(name.value, "data-id");
    assert!(matches!(
        value.as_deref().unwrap().value,
        ExtendedCssArgumentValue::Pattern(_)
    ));
    assert!(matches!(
        components[4],
        ExtendedCssSelectorComponent::Operator(ref upward)
            if upward.kind == Some(ExtendedCssOperatorKind::Upward)
    ));
}

#[test]
fn keeps_product_spelling_separate_from_matches_property_meaning() {
    for (spelling, expected) in [
        ("matches-property", "matches-property"),
        ("matches-prop", "matches-prop"),
    ] {
        let rule = parser()
            .parse(&format!("example.org#?#.ad:{spelling}(owner.active=yes)"))
            .expect("property spelling");
        let ExtendedCssSelectorComponent::Operator(operator) =
            &rule.body.selector.children[0].components[1]
        else {
            panic!("property operator");
        };
        assert_eq!(operator.name.value, expected);
        assert_eq!(
            operator.kind,
            Some(ExtendedCssOperatorKind::MatchesProperty)
        );
        assert!(matches!(
            operator.argument.as_ref().unwrap().value,
            ExtendedCssArgumentValue::NameValue { .. }
        ));
    }
}

#[test]
fn parses_abp_properties_as_full_stylesheet_patterns() {
    for (source, kind, expected) in [
        (
            "color: red; display: block",
            ExtendedCssPatternKind::Literal,
            "color: red; display: block",
        ),
        (
            "/color:\\s*red(?:;|$)/",
            ExtendedCssPatternKind::Regex,
            r"color:\s*red(?:;|$)",
        ),
        ("/color/i", ExtendedCssPatternKind::Literal, "/color/i"),
    ] {
        let input = format!("example.org#?#.ad:-abp-properties({source})");
        let rule = parser().parse(&input).expect("ABP stylesheet pattern");
        let ExtendedCssSelectorComponent::Operator(operator) =
            &rule.body.selector.children[0].components[1]
        else {
            panic!("ABP properties operator");
        };
        assert_eq!(operator.kind, Some(ExtendedCssOperatorKind::Properties));
        let ExtendedCssArgumentValue::Pattern(pattern) = &operator.argument.as_ref().unwrap().value
        else {
            panic!("full stylesheet pattern");
        };
        assert_eq!(pattern.kind, kind);
        assert_eq!(pattern.value.value, expected);
    }
}

#[test]
fn keeps_native_is_and_regex_character_classes_inside_css() {
    let rule = parser()
        .parse("example.org#?#.ad:is(.sponsor, .promo):has-text(/a[),]b/), .b:is(.c)")
        .expect("native is and class-aware regex");
    assert_eq!(rule.body.selector.children.len(), 2);

    let components = &rule.body.selector.children[0].components;
    assert_eq!(components.len(), 2);
    let css = components[0].as_css().expect("native selector component");
    let pseudo = css.children[0].compounds[0]
        .children
        .iter()
        .find_map(|selector| match selector {
            SimpleSelector::PseudoClass(pseudo) if pseudo.name.value == "is" => Some(pseudo),
            _ => None,
        })
        .expect("native is pseudo");
    assert!(matches!(
        &pseudo.argument,
        Some(PseudoClassArgument::SelectorList(_))
    ));

    let ExtendedCssSelectorComponent::Operator(text) = &components[1] else {
        panic!("has-text operator");
    };
    let ExtendedCssArgumentValue::Pattern(pattern) = &text.argument.as_ref().unwrap().value else {
        panic!("regex pattern");
    };
    assert_eq!(pattern.kind, ExtendedCssPatternKind::Regex);
    assert_eq!(pattern.value.value, "a[),]b");
}

#[test]
fn keeps_plain_has_and_not_in_the_native_selector_ast() {
    let input = "example.org##.ad:has(> .sponsor):not(.promo)";
    let rule = parser().parse(input).expect("native selector functions");
    let branch = &rule.body.selector.children[0];

    assert_eq!(rule.separator.value.as_str(), "##");
    assert_eq!(rule.dialect, ExtendedCssDialect::Common);
    assert_eq!(branch.components.len(), 1);
    let css = branch.components[0].as_css().expect("ordinary CSS segment");
    let pseudos: Vec<_> = css.children[0].compounds[0]
        .children
        .iter()
        .filter_map(|simple| match simple {
            SimpleSelector::PseudoClass(pseudo) => Some(pseudo),
            _ => None,
        })
        .collect();
    assert_eq!(
        pseudos
            .iter()
            .map(|pseudo| pseudo.name.value.as_str())
            .collect::<Vec<_>>(),
        ["has", "not"]
    );
    assert_eq!(
        pseudos[0].span.unwrap().start(),
        input.find(":has").unwrap()
    );
    assert_eq!(pseudos[0].span.unwrap().end(), input.find(":not").unwrap());
    assert!(matches!(
        &pseudos[0].argument,
        Some(PseudoClassArgument::SelectorList(_))
    ));
    assert!(matches!(
        &pseudos[1].argument,
        Some(PseudoClassArgument::SelectorList(_))
    ));

    let explicit = parser()
        .parse("example.org#?#.ad:has(.sponsor):not(.promo)")
        .expect("explicit procedural has");
    assert!(matches!(
        explicit.body.selector.children[0].components[1],
        ExtendedCssSelectorComponent::Operator(ref operator)
            if operator.kind == Some(ExtendedCssOperatorKind::Has)
    ));
    assert!(matches!(
        explicit.body.selector.children[0].components[2],
        ExtendedCssSelectorComponent::Css(_)
    ));

    for (name, kind) in [
        ("has", ExtendedCssOperatorKind::Has),
        ("not", ExtendedCssOperatorKind::Not),
    ] {
        let procedural = parser()
            .parse(&format!(
                "example.org##.ad:{name}(.sponsor:has-text(Sponsored))"
            ))
            .expect("structural operator with procedural semantics");
        assert!(matches!(
            procedural.body.selector.children[0].components[1],
            ExtendedCssSelectorComponent::Operator(ref operator)
                if operator.kind == Some(kind)
        ));
    }
}

#[test]
fn distinguishes_text_stars_and_empty_literals_from_regexes() {
    for (source, expected) in [
        ("'*'", "*"),
        ("a*b", "a*b"),
        ("/shop", "/shop"),
        ("''", ""),
        ("\"\"", ""),
    ] {
        let rule = parser()
            .parse(&format!("example.org#?#.ad:has-text({source})"))
            .expect("literal text");
        let ExtendedCssSelectorComponent::Operator(operator) =
            &rule.body.selector.children[0].components[1]
        else {
            panic!("has-text operator");
        };
        let ExtendedCssArgumentValue::Pattern(pattern) = &operator.argument.as_ref().unwrap().value
        else {
            panic!("text pattern");
        };
        assert_eq!(pattern.kind, ExtendedCssPatternKind::Literal, "{source}");
        assert_eq!(pattern.value.value, expected, "{source}");
    }

    let regex = parser()
        .parse("example.org#?#.ad:has-text(/a*/)")
        .expect("slash regex");
    let ExtendedCssSelectorComponent::Operator(operator) =
        &regex.body.selector.children[0].components[1]
    else {
        panic!("regex operator");
    };
    assert!(matches!(
        &operator.argument.as_ref().unwrap().value,
        ExtendedCssArgumentValue::Pattern(pattern)
            if pattern.kind == ExtendedCssPatternKind::Regex
                && pattern.value.value == "a*"
    ));
}

#[test]
fn preserves_unknown_functional_pseudos_and_multiple_branches() {
    let rule = parser()
        .parse("example.org#?#.a:future-operator(/x,i/), .b:nth-child(2):upward(1)")
        .expect("selector list");
    assert_eq!(rule.body.selector.children.len(), 2);
    let ExtendedCssSelectorComponent::Operator(unknown) =
        &rule.body.selector.children[0].components[1]
    else {
        panic!("unknown operator");
    };
    assert_eq!(unknown.name.value, "future-operator");
    assert_eq!(unknown.kind, None);
    assert!(matches!(
        rule.body.selector.children[1].components[0],
        ExtendedCssSelectorComponent::Css(_)
    ));
}

#[test]
fn supports_global_offsets_and_source_retention_options() {
    let input = "example.org#?#.ad:has-text(/Ad/i)";
    let with_source = parser()
        .parse_at(input, &ExtendedCssParseOptions::default(), 100)
        .expect("offset parse");
    let operator = &with_source.body.selector.children[0].components[1];
    let ExtendedCssSelectorComponent::Operator(operator) = operator else {
        panic!("operator");
    };
    assert_eq!(
        operator.span.unwrap().start(),
        100 + input.find(":has-text").unwrap()
    );
    assert_eq!(operator.raw.as_deref(), Some(":has-text(/Ad/i)"));

    let without_source = parser()
        .parse_with_options(
            input,
            &ExtendedCssParseOptions {
                parser: ParserOptions {
                    include_locations: false,
                    include_raw: false,
                    mode: ParseMode::Tolerant,
                    ..ParserOptions::default()
                },
                ..ExtendedCssParseOptions::default()
            },
        )
        .expect("source-free parse");
    assert_eq!(without_source.body.raw, None);
    assert_eq!(without_source.body.span, None);
}

#[test]
fn rejects_malformed_unbalanced_and_non_cosmetic_rules() {
    let unbalanced = parser()
        .parse("example.org#?#.ad:has-text(/Ad/i")
        .expect_err("unbalanced pseudo");
    assert_eq!(unbalanced.kind(), ParseErrorKind::UnbalancedDelimiter);
    for newline in ["\n", "\r", "\r\n"] {
        let line_break = parser()
            .parse(&format!("example.org#?#.ad{newline}"))
            .expect_err("line break");
        assert_eq!(line_break.kind(), ParseErrorKind::UnexpectedToken);
    }
    let scriptlet = parser()
        .parse("example.org#%#//scriptlet('noop')")
        .expect_err("scriptlet is separate");
    assert_eq!(scriptlet.kind(), ParseErrorKind::UnsupportedSyntax);
}

#[test]
fn rejects_actions_below_structural_operators_in_strict_and_tolerant_modes() {
    for (input, action) in [
        ("example.org##.a:has(.b:remove())", ":remove()"),
        (
            "example.org##.a:not(.b:style(color: red))",
            ":style(color: red)",
        ),
        (
            "example.org#?#.a:if(.b:remove-attr(data-ad))",
            ":remove-attr(data-ad)",
        ),
        (
            "example.org#?#.host:content(.b:remove-class(ad))",
            ":remove-class(ad)",
        ),
        ("example.org##.a:has(.b:is(.c:remove()))", ":remove()"),
    ] {
        for mode in [ParseMode::Strict, ParseMode::Tolerant] {
            let error = parser()
                .parse_with_options(
                    input,
                    &ExtendedCssParseOptions {
                        parser: ParserOptions {
                            mode,
                            ..ParserOptions::default()
                        },
                        ..ExtendedCssParseOptions::default()
                    },
                )
                .expect_err("nested action");
            assert_eq!(error.kind(), ParseErrorKind::InvalidSyntax, "{input}");
            assert!(
                error.to_string().contains("below a structural operator"),
                "{input}: {error}"
            );
            assert_eq!(
                error.span().unwrap().start(),
                input.find(action).unwrap(),
                "{input}: {error}"
            );
        }
    }
}

#[test]
fn enforces_extended_css_capacity_regions() {
    let source_error = parser()
        .parse_with_options(
            "example.org#?#.ad",
            &ExtendedCssParseOptions {
                capacity: ExtendedCssParserCapacity {
                    source_bytes: 4,
                    ..ExtendedCssParserCapacity::default()
                },
                ..ExtendedCssParseOptions::default()
            },
        )
        .expect_err("source cap");
    assert_eq!(
        source_error.capacity_overflow().unwrap().region(),
        CapacityRegion::ExtendedCssSource
    );

    let branch_error = parser()
        .parse_with_options(
            "example.org#?#.a, .b",
            &ExtendedCssParseOptions {
                capacity: ExtendedCssParserCapacity {
                    branches: 1,
                    ..ExtendedCssParserCapacity::default()
                },
                ..ExtendedCssParseOptions::default()
            },
        )
        .expect_err("branch cap");
    assert_eq!(
        branch_error.capacity_overflow().unwrap().region(),
        CapacityRegion::ExtendedCssBranches
    );

    let depth_error = parser()
        .parse_with_options(
            "example.org#?#.a:has(.b:has(.c))",
            &ExtendedCssParseOptions {
                capacity: ExtendedCssParserCapacity {
                    depth: 1,
                    ..ExtendedCssParserCapacity::default()
                },
                ..ExtendedCssParseOptions::default()
            },
        )
        .expect_err("depth cap");
    assert_eq!(
        depth_error.capacity_overflow().unwrap().region(),
        CapacityRegion::ExtendedCssDepth
    );
}

trait CssComponent {
    fn as_css(&self) -> Option<&adblock_ast::SelectorList>;
}

impl CssComponent for ExtendedCssSelectorComponent {
    fn as_css(&self) -> Option<&adblock_ast::SelectorList> {
        match self {
            Self::Css(selector) => Some(selector),
            _ => None,
        }
    }
}

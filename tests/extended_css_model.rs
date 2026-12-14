use adblock_ast::nodes::{
    AdblockSyntax, ComplexSelector, CompoundSelector, CosmeticRuleSeparator, Domain, DomainList,
    DomainListSeparator, ExtendedCssAction, ExtendedCssActionKind, ExtendedCssArgument,
    ExtendedCssArgumentValue, ExtendedCssDialect, ExtendedCssOperator, ExtendedCssOperatorKind,
    ExtendedCssPattern, ExtendedCssPatternKind, ExtendedCssRule, ExtendedCssRuleBody,
    ExtendedCssSelector, ExtendedCssSelectorComponent, ExtendedCssSelectorList, RuleMetadata,
    SelectorList, SimpleSelector, SourceSpan, Value,
};
use adblock_ast::{AstNode, NodeType, QuoteKind, find_all};

fn span(start: usize, end: usize) -> SourceSpan {
    SourceSpan::new(start, end).expect("valid test span")
}

fn css_selector(class: &str) -> SelectorList {
    SelectorList::new(vec![ComplexSelector::new(
        vec![CompoundSelector::new(vec![SimpleSelector::Class(
            Value::new(class),
        )])],
        Vec::new(),
    )])
}

fn selector_list_with_nested_operation() -> ExtendedCssSelectorList {
    let nested = ExtendedCssSelectorList::new(vec![ExtendedCssSelector::new(vec![
        ExtendedCssSelectorComponent::Css(css_selector("sponsor")),
    ])])
    .with_span(span(28, 37))
    .with_raw(".sponsor");
    let has_argument =
        ExtendedCssArgument::new(ExtendedCssArgumentValue::Selector(Box::new(nested)))
            .with_span(span(28, 37))
            .with_raw(".sponsor");
    let has = ExtendedCssOperator::new("has")
        .with_kind(ExtendedCssOperatorKind::Has)
        .with_argument(has_argument)
        .with_span(span(24, 38))
        .with_raw(":has(.sponsor)");
    let remove_attribute = ExtendedCssAction::new("remove-attr")
        .with_kind(ExtendedCssActionKind::RemoveAttribute)
        .with_argument(
            ExtendedCssArgument::new(ExtendedCssArgumentValue::Pattern(
                ExtendedCssPattern::new(
                    "data-ad",
                    ExtendedCssPatternKind::Literal,
                    QuoteKind::Unquoted,
                )
                .with_flags(Value::new("i")),
            ))
            .with_raw("data-ad"),
        )
        .with_span(span(38, 62))
        .with_raw(":remove-attr(data-ad)");

    ExtendedCssSelectorList::new(vec![
        ExtendedCssSelector::new(vec![
            ExtendedCssSelectorComponent::Css(css_selector("ad")),
            ExtendedCssSelectorComponent::Operator(has),
            ExtendedCssSelectorComponent::Action(remove_attribute),
        ])
        .with_span(span(24, 62))
        .with_raw(".ad:has(.sponsor):remove-attr(data-ad)"),
    ])
    .with_span(span(24, 62))
    .with_raw(".ad:has(.sponsor):remove-attr(data-ad)")
}

#[test]
fn extended_css_model_is_owned_send_sync_and_source_aware() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<ExtendedCssRule>();
    assert_send_sync::<ExtendedCssArgument>();

    let body = ExtendedCssRuleBody::new(selector_list_with_nested_operation())
        .with_media_query(Value::new("screen").with_span(span(64, 70)))
        .with_declarations(Value::new("display: none").with_span(span(72, 85)))
        .with_span(span(24, 87))
        .with_raw(".ad:has(.sponsor):remove-attr(data-ad){display: none}");
    let rule = ExtendedCssRule::new(
        RuleMetadata::new(AdblockSyntax::UBlockOrigin).with_span(span(0, 87)),
        DomainList::new(DomainListSeparator::Comma, vec![Domain::new("example.org")]),
        Value::new(CosmeticRuleSeparator::ExtendedCssElementHiding).with_raw("#?#"),
        false,
        ExtendedCssDialect::UBlockOrigin,
        body,
    );

    assert_eq!(rule.dialect.as_str(), "UBlockOrigin");
    assert_eq!(rule.separator.value.as_str(), "#?#");
    assert_eq!(rule.body.selector.children.len(), 1);
    assert_eq!(rule.body.media_query.as_ref().unwrap().value, "screen");
    assert_eq!(rule.span(), Some(span(0, 87)));
}

#[test]
fn extended_css_model_preserves_unknown_spelling_and_canonical_meanings() {
    let unknown = ExtendedCssOperator::new("future-operator")
        .with_argument(
            ExtendedCssArgument::new(ExtendedCssArgumentValue::Raw(Value::new("opaque")))
                .with_raw("opaque"),
        )
        .with_raw(":future-operator(opaque)");
    assert_eq!(unknown.kind, None);
    assert_eq!(unknown.name.value, "future-operator");
    assert_eq!(unknown.raw.as_deref(), Some(":future-operator(opaque)"));
    assert_eq!(
        ExtendedCssOperatorKind::Contains.canonical_name(),
        "has-text"
    );
    assert_eq!(
        ExtendedCssOperatorKind::WatchAttribute.canonical_name(),
        "watch-attr"
    );
    assert_eq!(
        ExtendedCssActionKind::RemoveAttribute.canonical_name(),
        "remove-attr"
    );
}

#[test]
fn walker_visits_structured_extended_css_children() {
    let rule = ExtendedCssRule::new(
        RuleMetadata::new(AdblockSyntax::UBlockOrigin),
        DomainList::new(DomainListSeparator::Comma, Vec::new()),
        Value::new(CosmeticRuleSeparator::ExtendedCssElementHiding),
        false,
        ExtendedCssDialect::UBlockOrigin,
        ExtendedCssRuleBody::new(selector_list_with_nested_operation()),
    );

    for node_type in [
        NodeType::ExtendedCssRule,
        NodeType::ExtendedCssRuleBody,
        NodeType::ExtendedCssSelectorList,
        NodeType::ExtendedCssSelector,
        NodeType::ExtendedCssOperator,
        NodeType::ExtendedCssAction,
        NodeType::ExtendedCssArgument,
    ] {
        assert!(
            !find_all(&rule, |node| node.node_type() == node_type).is_empty(),
            "{node_type} must be reachable"
        );
    }

    assert_eq!(
        find_all(&rule, |node| node.node_type()
            == NodeType::ExtendedCssSelectorList)
        .len(),
        2
    );
    assert_eq!(
        NodeType::ExtendedCssArgument.as_str(),
        "ExtendedCssArgument"
    );
}

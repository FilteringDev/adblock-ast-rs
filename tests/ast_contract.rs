use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use adblock_ast::errors::{
    ConversionError, ConversionErrorKind, GenerationError, GenerationErrorKind, ParseError,
    ParseErrorKind, SourceSpanError, ValidationError, ValidationErrorKind,
};
use adblock_ast::nodes::{
    AdblockProduct, AdblockSyntax, CosmeticRule, CosmeticRuleSeparator, Domain, DomainList,
    DomainListSeparator, EmptyRule, FilterList, InvalidRule, Modifier, ModifierList, NewLine,
    Parameter, ParameterList, QuoteKind, RawSource, Rule, RuleCategory, RuleMetadata,
    ScriptletArgument, ScriptletInjectionRule, ScriptletInjectionRuleBody, SourceSpan, SyntaxFlags,
    Value,
};
use adblock_ast::parser::{ParseErrorHandler, ParseMode, ParserOptions};

fn span(start: usize, end: usize) -> SourceSpan {
    SourceSpan::new(start, end).expect("test span")
}

fn scriptlet_rule() -> ScriptletInjectionRule {
    ScriptletInjectionRule {
        metadata: RuleMetadata::new(AdblockSyntax::AdGuard)
            .with_span(span(0, 35))
            .with_raw(
                RawSource::new("example.com#%#//scriptlet('name', '')").with_newline(NewLine::CrLf),
            ),
        modifiers: None,
        domains: DomainList::new(DomainListSeparator::Comma, vec![Domain::new("example.com")]),
        separator: Value::new(CosmeticRuleSeparator::AdGuardScriptletInjection).with_raw("#%#"),
        exception: false,
        body: ScriptletInjectionRuleBody::new(vec![
            ParameterList::new(vec![
                Parameter::Value(ScriptletArgument::new("name", QuoteKind::Unquoted)),
                Parameter::Value(ScriptletArgument::new("", QuoteKind::Single).with_raw("''")),
                Parameter::empty(Some(span(33, 33)), true),
            ]),
            ParameterList::new(vec![Parameter::Value(ScriptletArgument::new(
                "second",
                QuoteKind::Unquoted,
            ))]),
        ]),
    }
}

#[test]
fn source_span_uses_valid_half_open_utf8_byte_offsets() {
    let text = "éx";
    let source_span = span(0, text.len());

    assert_eq!(source_span.start(), 0);
    assert_eq!(source_span.end(), 3);
    assert_eq!(source_span.len(), 3);
    assert!(!source_span.is_empty());
    assert!(span(0, 0).is_empty());

    let error = SourceSpan::new(4, 3).expect_err("reversed span");
    assert_eq!(error, SourceSpanError::new(4, 3));
    assert_eq!(error.start(), 4);
    assert_eq!(error.end(), 3);
    assert!(error.source().is_none());
}

#[test]
fn scriptlet_ast_is_owned_and_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<ScriptletInjectionRule>();
    assert_send_sync::<FilterList>();

    let mut rule = scriptlet_rule();
    let copied = rule.metadata.span.expect("metadata span");
    assert_eq!(rule.body.calls().len(), 2);
    assert_eq!(
        rule.body.first_name().map(|name| name.value.as_str()),
        Some("name")
    );
    rule.body.children[0]
        .children
        .push(Parameter::empty(None, false));
    assert_eq!(copied, span(0, 35));
}

#[test]
fn quoted_empty_and_absent_parameter_slots_remain_distinct() {
    let quoted = Parameter::Value(
        ScriptletArgument::new("", QuoteKind::Double)
            .with_raw("\"\"")
            .with_span(span(1, 3)),
    );
    let middle = Parameter::empty(Some(span(4, 4)), false);
    let trailing = Parameter::empty(Some(span(6, 6)), true);
    let list = ParameterList::new(vec![quoted, middle, trailing]).with_raw("(\"\",,)");

    assert_eq!(list.children.len(), 3);
    match &list.children[0] {
        Parameter::Value(argument) => {
            assert_eq!(argument.value, "");
            assert_eq!(argument.raw.as_deref(), Some("\"\""));
            assert_eq!(argument.quote, QuoteKind::Double);
        }
        Parameter::Empty { .. } => panic!("quoted empty is present"),
    }
    assert_eq!(
        list.children[1],
        Parameter::Empty {
            span: Some(span(4, 4)),
            trailing_separator: false,
        }
    );
    assert_eq!(
        list.children[2],
        Parameter::Empty {
            span: Some(span(6, 6)),
            trailing_separator: true,
        }
    );
}

#[test]
fn complete_rule_and_filter_list_expose_metadata() {
    let metadata = RuleMetadata::new(AdblockSyntax::AdGuard)
        .with_span(span(0, 8))
        .with_newline(NewLine::Lf)
        .with_raw(RawSource::new("example!").with_newline(NewLine::Lf));
    let empty = Rule::Empty(EmptyRule::new(metadata.clone()));
    let cosmetic = Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet_rule()));
    let list = FilterList::new(vec![empty, cosmetic]);

    assert_eq!(list.children[0].syntax(), AdblockSyntax::AdGuard);
    assert_eq!(list.children[0].category(), RuleCategory::Empty);
    assert_eq!(list.children[0].span(), Some(span(0, 8)));
    assert_eq!(list.children[0].newline(), Some(NewLine::Lf));
    assert_eq!(list.children[0].raw_rule(), metadata.raw.as_ref());
    assert_eq!(
        list.children[0].raw_rule().and_then(|raw| raw.newline),
        Some(NewLine::Lf)
    );
    assert_eq!(list.children[1].category(), RuleCategory::Cosmetic);
    assert!(list.children[1].as_cosmetic().is_some());
}

#[test]
fn invalid_rule_owns_error_and_original_text() {
    let error = ParseError::at(
        ParseErrorKind::UnbalancedDelimiter,
        "missing closing delimiter",
        span(5, 6),
    );
    let invalid = InvalidRule::new(
        RuleMetadata::new(AdblockSyntax::UBlockOrigin),
        "bad(",
        error.clone(),
    );

    assert_eq!(invalid.text, "bad(");
    assert_eq!(invalid.error, error);
    assert_eq!(invalid.error.span(), Some(span(5, 6)));
    assert_eq!(invalid.error.kind(), ParseErrorKind::UnbalancedDelimiter);
    assert_eq!(Rule::Invalid(invalid).category(), RuleCategory::Invalid);
}

#[test]
fn parser_options_defaults_and_callback_are_contract_only() {
    let defaults = ParserOptions::default();
    assert_eq!(defaults.mode, ParseMode::Strict);
    assert!(defaults.include_locations);
    assert!(defaults.include_raw);
    assert!(defaults.parse_abp_specific_rules);
    assert!(defaults.parse_ubo_specific_rules);
    assert!(!defaults.ignore_comments);
    assert!(!defaults.ignore_cosmetic);
    assert!(!defaults.ignore_network);
    assert!(!defaults.parse_host_rules);
    assert!(!defaults.parse_html_filtering_bodies);
    assert!(defaults.on_parse_error.is_none());

    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let handler: Arc<ParseErrorHandler> = Arc::new(move |_: &ParseError| {
        observed.fetch_add(1, Ordering::Relaxed);
    });
    let options = defaults.with_parse_error_handler(handler);
    let error = ParseError::at(ParseErrorKind::InvalidSyntax, "bad", span(0, 3));

    options.on_parse_error.as_deref().expect("handler")(&error);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(format!("{options:?}").contains("on_parse_error: true"));
}

#[test]
fn semantic_strings_and_duplicate_separators_are_preserved() {
    assert_eq!(AdblockSyntax::Common.as_str(), "Common");
    assert_eq!(AdblockSyntax::AdGuard.as_str(), "AdGuard");
    assert_eq!(AdblockSyntax::UBlockOrigin.as_str(), "UblockOrigin");
    assert_eq!(AdblockSyntax::AdblockPlus.as_str(), "AdblockPlus");
    assert_eq!(AdblockSyntax::Common.product(), None);
    assert_eq!(
        AdblockSyntax::AdGuard.product(),
        Some(AdblockProduct::AdGuard)
    );

    assert_eq!(AdblockProduct::AdGuard.as_str(), "AdGuard");
    assert_eq!(AdblockProduct::UBlockOrigin.as_str(), "UblockOrigin");
    assert_eq!(AdblockProduct::AdblockPlus.as_str(), "AdblockPlus");
    assert_eq!(AdblockProduct::WBlock.as_str(), "wBlock");
    assert!(SyntaxFlags::ALL.contains(SyntaxFlags::WBLOCK));
    assert!(SyntaxFlags::from(AdblockSyntax::Common).contains_product(AdblockProduct::WBlock));
    for syntax in [
        AdblockSyntax::AdGuard,
        AdblockSyntax::UBlockOrigin,
        AdblockSyntax::AdblockPlus,
    ] {
        let flags = SyntaxFlags::from(syntax);
        assert!(flags.contains_product(AdblockProduct::WBlock));
        assert_eq!(flags.exact_syntax(), Some(syntax));
    }
    assert_eq!(
        (SyntaxFlags::ADGUARD | SyntaxFlags::UBLOCK_ORIGIN | SyntaxFlags::ADBLOCK_PLUS)
            .exact_syntax(),
        Some(AdblockSyntax::Common)
    );
    assert!(SyntaxFlags::WBLOCK.exact_syntax().is_none());
    assert_eq!(RuleCategory::Empty.as_str(), "Empty");
    assert_eq!(RuleCategory::Invalid.as_str(), "Invalid");
    assert_eq!(RuleCategory::Cosmetic.as_str(), "Cosmetic");
    assert_eq!(RuleCategory::Network.as_str(), "Network");
    assert_eq!(RuleCategory::Comment.as_str(), "Comment");
    assert_eq!(QuoteKind::Unquoted.as_str(), "none");
    assert_eq!(QuoteKind::Single.as_str(), "single");
    assert_eq!(QuoteKind::Double.as_str(), "double");
    assert_eq!(QuoteKind::Backtick.as_str(), "backtick");
    assert_eq!(CosmeticRuleSeparator::ElementHiding.as_str(), "##");
    assert_eq!(
        CosmeticRuleSeparator::ExtendedCssElementHiding.as_str(),
        "#?#"
    );
    assert_eq!(
        CosmeticRuleSeparator::AdGuardCssInjection.as_str(),
        CosmeticRuleSeparator::AdblockPlusSnippet.as_str()
    );
    assert_ne!(
        CosmeticRuleSeparator::AdGuardCssInjection,
        CosmeticRuleSeparator::AdblockPlusSnippet
    );
    assert_eq!(
        CosmeticRuleSeparator::AdGuardExtendedCssInjection.as_str(),
        "#$?#"
    );
    assert_eq!(
        CosmeticRuleSeparator::AdGuardExtendedCssInjectionException.as_str(),
        "#@$?#"
    );
}

#[test]
fn parse_error_can_represent_errors_without_narrow_spans() {
    let error = ParseError::new(ParseErrorKind::InvalidConfiguration, "incompatible options");

    assert_eq!(error.span(), None);
    assert_eq!(error.kind(), ParseErrorKind::InvalidConfiguration);
    assert_eq!(error.to_string(), "incompatible options");
}

#[test]
fn generation_errors_are_typed_with_optional_source_spans() {
    let error = GenerationError::at(
        GenerationErrorKind::InvalidScriptlet,
        "multiple AdGuard calls",
        span(0, 12),
    );

    assert_eq!(error.kind(), GenerationErrorKind::InvalidScriptlet);
    assert_eq!(error.span(), Some(span(0, 12)));
    assert!(error.source().is_none());
    assert!(error.to_string().contains("bytes 0..12"));

    let spanless = GenerationError::new(
        GenerationErrorKind::UnsupportedRule,
        "unsupported rule variant",
    );
    assert_eq!(spanless.span(), None);
}

#[test]
fn conversion_errors_are_typed_with_optional_source_spans() {
    let whole_rule = ConversionError::new(
        ConversionErrorKind::UnsupportedSyntax,
        "unsupported destination syntax",
    );
    assert_eq!(whole_rule.kind(), ConversionErrorKind::UnsupportedSyntax);
    assert_eq!(whole_rule.message(), "unsupported destination syntax");
    assert_eq!(whole_rule.span(), None);
    assert_eq!(whole_rule.to_string(), "unsupported destination syntax");
    assert!(whole_rule.source().is_none());

    let narrow = ConversionError::at(
        ConversionErrorKind::UnsupportedScriptlet,
        "cannot convert scriptlet",
        span(4, 11),
    );
    assert_eq!(narrow.span(), Some(span(4, 11)));
    assert_eq!(narrow.to_string(), "cannot convert scriptlet (bytes 4..11)");
    assert!(narrow.source().is_none());
}

#[test]
fn validation_errors_are_typed_with_optional_source_spans() {
    let whole_rule = ValidationError::new(
        ValidationErrorKind::InvalidConfiguration,
        "platform is not configured",
    );
    assert_eq!(whole_rule.kind(), ValidationErrorKind::InvalidConfiguration);
    assert_eq!(whole_rule.span(), None);
    assert!(whole_rule.source().is_none());

    let narrow = ValidationError::new(ValidationErrorKind::UnknownModifier, "unknown modifier")
        .with_span(span(2, 8));
    assert_eq!(narrow.kind(), ValidationErrorKind::UnknownModifier);
    assert_eq!(narrow.message(), "unknown modifier");
    assert_eq!(narrow.span(), Some(span(2, 8)));
    assert_eq!(narrow.to_string(), "unknown modifier (bytes 2..8)");
    assert!(narrow.source().is_none());
}

#[test]
fn composite_nodes_preserve_optional_locations_and_raw_text() {
    let modifier = Modifier::new("domain")
        .with_exception(true)
        .with_span(span(1, 8))
        .with_raw("~domain");
    let modifiers = ModifierList::new(vec![modifier])
        .with_span(span(0, 9))
        .with_raw("[~domain]");
    assert_eq!(modifiers.span, Some(span(0, 9)));
    assert_eq!(modifiers.raw.as_deref(), Some("[~domain]"));
    assert!(modifiers.children[0].exception);
    assert_eq!(modifiers.children[0].span, Some(span(1, 8)));
    assert_eq!(modifiers.children[0].raw.as_deref(), Some("~domain"));

    let domains = DomainList::new(DomainListSeparator::Pipe, Vec::new())
        .with_span(span(0, 0))
        .with_raw("");
    assert_eq!(domains.span, Some(span(0, 0)));
    assert_eq!(domains.raw.as_deref(), Some(""));

    let body = ScriptletInjectionRuleBody::new(Vec::new())
        .with_span(span(10, 14))
        .with_raw("()()");
    assert_eq!(body.span, Some(span(10, 14)));
    assert_eq!(body.raw.as_deref(), Some("()()"));

    let list = FilterList::new(Vec::new())
        .with_span(span(0, 12))
        .with_raw("hello\nworld");
    assert_eq!(list.span, Some(span(0, 12)));
    assert_eq!(list.raw.as_deref(), Some("hello\nworld"));
}

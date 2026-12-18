use adblock_ast::errors::{GenerationError, GenerationErrorKind, ParseError, ParseErrorKind};
use adblock_ast::generator::{generate_filter_list, generate_rule, generate_scriptlet_rule};
use adblock_ast::nodes::{
    AdblockSyntax, CosmeticRule, CosmeticRuleSeparator, Domain, DomainList, DomainListSeparator,
    EmptyRule, FilterList, InvalidRule, Modifier, ModifierList, NewLine, Parameter, ParameterList,
    QuoteKind, RawSource, Rule, RuleMetadata, ScriptletArgument, ScriptletInjectionRule,
    ScriptletInjectionRuleBody, SourceSpan, Value,
};
use adblock_ast::parser::{ParserOptions, parse_rule};

fn span(start: usize, end: usize) -> SourceSpan {
    SourceSpan::new(start, end).expect("test source span")
}

fn value(text: &str, quote: QuoteKind) -> Parameter {
    Parameter::Value(ScriptletArgument::new(text, quote))
}

fn call(parameters: Vec<Parameter>) -> ParameterList {
    ParameterList::new(parameters)
}

fn scriptlet_rule(
    syntax: AdblockSyntax,
    separator: CosmeticRuleSeparator,
    exception: bool,
    calls: Vec<ParameterList>,
) -> ScriptletInjectionRule {
    ScriptletInjectionRule {
        metadata: RuleMetadata::new(syntax),
        modifiers: None,
        domains: DomainList::new(DomainListSeparator::Comma, Vec::new()),
        separator: Value::new(separator),
        exception,
        body: ScriptletInjectionRuleBody::new(calls),
    }
}

fn with_adguard_domains(rule: &mut ScriptletInjectionRule) {
    rule.modifiers = Some(ModifierList::new(vec![
        Modifier::new("trusted").with_exception(true),
        Modifier::new("path").with_value("value"),
    ]));
    rule.domains = DomainList::new(
        DomainListSeparator::Comma,
        vec![
            Domain::new("example.com"),
            Domain::new("excluded.test").with_exception(true),
        ],
    );
}

fn assert_error(
    result: Result<String, GenerationError>,
    kind: GenerationErrorKind,
    expected_span: SourceSpan,
) {
    let error = result.expect_err("generation should fail");
    assert_eq!(error.kind(), kind);
    assert_eq!(error.span(), Some(expected_span));
}

#[test]
fn generates_adguard_pattern_body_and_quote_escaping() {
    let mut rule = scriptlet_rule(
        AdblockSyntax::AdGuard,
        CosmeticRuleSeparator::AdGuardScriptletInjection,
        false,
        vec![call(vec![
            value("set-cookie", QuoteKind::Single),
            value("a'b", QuoteKind::Single),
            value("a\"b", QuoteKind::Double),
            value("", QuoteKind::Double),
        ])],
    );
    with_adguard_domains(&mut rule);
    rule.metadata.raw = Some(RawSource::new("stale rule"));
    rule.separator.raw = Some("#$#".to_owned());
    rule.body.raw = Some("//scriptlet(stale)".to_owned());

    assert_eq!(
        generate_scriptlet_rule(&rule).expect("generate AdGuard rule"),
        "[$~trusted,path=value]example.com,~excluded.test#%#//scriptlet('set-cookie', 'a\\'b', \"a\\\"b\", \"\")"
    );
}

#[test]
fn generates_ublock_modern_body_and_quote_styles() {
    let mut rule = scriptlet_rule(
        AdblockSyntax::UBlockOrigin,
        CosmeticRuleSeparator::ElementHiding,
        false,
        vec![call(vec![
            value("set-cookie", QuoteKind::Unquoted),
            value("a,b", QuoteKind::Unquoted),
            value("a,b", QuoteKind::Single),
            value("already\\,escaped", QuoteKind::Unquoted),
            value("a\"b", QuoteKind::Double),
            value("a`b", QuoteKind::Backtick),
        ])],
    );
    rule.body.raw = Some("//scriptlet(stale-legacy)".to_owned());

    assert_eq!(
        generate_scriptlet_rule(&rule).expect("generate uBlock rule"),
        "##+js(set-cookie, a\\,b, 'a,b', already\\,escaped, \"a\\\"b\", `a\\`b`)"
    );
}

#[test]
fn preserves_semantic_backslashes_for_all_argument_styles() {
    let slashes = r"\\";

    let adguard_single = scriptlet_rule(
        AdblockSyntax::AdGuard,
        CosmeticRuleSeparator::AdGuardScriptletInjection,
        false,
        vec![call(vec![
            value("single", QuoteKind::Single),
            value(slashes, QuoteKind::Single),
            value(r"\\'", QuoteKind::Single),
        ])],
    );
    assert_eq!(
        generate_scriptlet_rule(&adguard_single).expect("AdGuard single-quoted argument"),
        r"#%#//scriptlet('single', '\\', '\\\'')"
    );

    let adguard_double = scriptlet_rule(
        AdblockSyntax::AdGuard,
        CosmeticRuleSeparator::AdGuardScriptletInjection,
        false,
        vec![call(vec![
            value("double", QuoteKind::Double),
            value(slashes, QuoteKind::Double),
            value(r#"\\""#, QuoteKind::Double),
        ])],
    );
    assert_eq!(
        generate_scriptlet_rule(&adguard_double).expect("AdGuard double-quoted argument"),
        r#"#%#//scriptlet("double", "\\", "\\\"")"#
    );

    let ublock_backtick = scriptlet_rule(
        AdblockSyntax::UBlockOrigin,
        CosmeticRuleSeparator::ElementHiding,
        false,
        vec![call(vec![
            value("backtick", QuoteKind::Unquoted),
            value(slashes, QuoteKind::Backtick),
            value(r"\\`", QuoteKind::Backtick),
        ])],
    );
    assert_eq!(
        generate_scriptlet_rule(&ublock_backtick).expect("uBlock backtick argument"),
        r"##+js(backtick, `\\`, `\\\``)"
    );

    let ublock_unquoted = scriptlet_rule(
        AdblockSyntax::UBlockOrigin,
        CosmeticRuleSeparator::ElementHiding,
        false,
        vec![call(vec![
            value("unquoted", QuoteKind::Unquoted),
            value(slashes, QuoteKind::Unquoted),
        ])],
    );
    assert_eq!(
        generate_scriptlet_rule(&ublock_unquoted).expect("uBlock unquoted argument"),
        r"##+js(unquoted, \\)"
    );

    let abp = scriptlet_rule(
        AdblockSyntax::AdblockPlus,
        CosmeticRuleSeparator::AdblockPlusSnippet,
        false,
        vec![call(vec![
            value("abp", QuoteKind::Unquoted),
            value(slashes, QuoteKind::Unquoted),
        ])],
    );
    assert_eq!(
        generate_scriptlet_rule(&abp).expect("ABP unquoted argument"),
        r"#$#abp \\\\"
    );
}

#[test]
fn adguard_escapes_every_matching_quote_in_decoded_arguments() {
    let rule = scriptlet_rule(
        AdblockSyntax::AdGuard,
        CosmeticRuleSeparator::AdGuardScriptletInjection,
        false,
        vec![call(vec![
            value("name", QuoteKind::Single),
            value(r"\'", QuoteKind::Single),
            value("double", QuoteKind::Double),
            value(r#"\""#, QuoteKind::Double),
        ])],
    );

    assert_eq!(
        generate_scriptlet_rule(&rule).expect("generate AdGuard quote escapes"),
        r#"#%#//scriptlet('name', '\\'', "double", "\\"")"#,
    );
}

#[test]
fn ublock_escapes_every_matching_quote_in_decoded_arguments() {
    let rule = scriptlet_rule(
        AdblockSyntax::UBlockOrigin,
        CosmeticRuleSeparator::ElementHiding,
        false,
        vec![call(vec![
            value("name", QuoteKind::Unquoted),
            value(r"\'", QuoteKind::Single),
            value(r#"\""#, QuoteKind::Double),
            value(r"\`", QuoteKind::Backtick),
        ])],
    );

    assert_eq!(
        generate_scriptlet_rule(&rule).expect("generate uBlock quote escapes"),
        r#"##+js(name, '\\'', "\\"", `\\``)"#,
    );
}

#[test]
fn abp_escapes_every_matching_quote_in_decoded_arguments() {
    let rule = scriptlet_rule(
        AdblockSyntax::AdblockPlus,
        CosmeticRuleSeparator::AdblockPlusSnippet,
        false,
        vec![call(vec![
            value("name", QuoteKind::Unquoted),
            value("a'b", QuoteKind::Single),
            value(r"a\b", QuoteKind::Unquoted),
            value("a;b", QuoteKind::Unquoted),
            value("a b", QuoteKind::Unquoted),
        ])],
    );

    assert_eq!(
        generate_scriptlet_rule(&rule).expect("generate ABP quote escapes"),
        r"#$#name 'a\'b' a\\b a\;b a\ b",
    );

    for quote in [QuoteKind::Double, QuoteKind::Backtick] {
        let canonicalized = scriptlet_rule(
            AdblockSyntax::AdblockPlus,
            CosmeticRuleSeparator::AdblockPlusSnippet,
            false,
            vec![call(vec![value("name", quote)])],
        );
        assert_eq!(
            generate_scriptlet_rule(&canonicalized).expect("canonical ABP quote"),
            "#$#'name'"
        );
    }
}

#[test]
fn quote_escaping_round_trips_through_decoding_when_lexically_balanced() {
    for input in [
        r"#%#//scriptlet('name', '\\\'')",
        r#"##+js(name, "\\\"")"#,
        r"#$#name 'a\'b'",
    ] {
        let parsed = parse_rule(input, &ParserOptions::default()).expect("parse generated example");
        assert_eq!(
            generate_rule(&parsed).expect("regenerate parsed example"),
            input
        );
    }
}

#[test]
fn generates_multiple_abp_calls_and_escaped_spaces() {
    let mut rule = scriptlet_rule(
        AdblockSyntax::AdblockPlus,
        CosmeticRuleSeparator::AdblockPlusSnippet,
        false,
        vec![
            call(vec![
                value("remove-attr", QuoteKind::Unquoted),
                value("a b", QuoteKind::Unquoted),
                value("a'b", QuoteKind::Single),
            ]),
            call(vec![
                value("json-prune", QuoteKind::Unquoted),
                value("a`b", QuoteKind::Unquoted),
            ]),
        ],
    );
    rule.domains = DomainList::new(
        DomainListSeparator::Pipe,
        vec![
            Domain::new("example.com").with_exception(true),
            Domain::new("allow.test"),
        ],
    );

    assert_eq!(
        generate_scriptlet_rule(&rule).expect("generate ABP rule"),
        r"~example.com|allow.test#$#remove-attr a\ b 'a\'b'; json-prune a`b"
    );
}

#[test]
fn generates_adguard_empty_and_trailing_parameter_slots() {
    let rule = scriptlet_rule(
        AdblockSyntax::AdGuard,
        CosmeticRuleSeparator::AdGuardScriptletInjection,
        false,
        vec![call(vec![
            value("name", QuoteKind::Single),
            Parameter::empty(None, false),
            value("", QuoteKind::Double),
            Parameter::empty(None, true),
        ])],
    );

    assert_eq!(
        generate_scriptlet_rule(&rule).expect("generate empty slots"),
        "#%#//scriptlet('name', , \"\", )"
    );
}

#[test]
fn generates_ublock_empty_and_trailing_parameter_slots() {
    let rule = scriptlet_rule(
        AdblockSyntax::UBlockOrigin,
        CosmeticRuleSeparator::ElementHiding,
        false,
        vec![call(vec![
            value("name", QuoteKind::Unquoted),
            Parameter::empty(None, false),
            value("", QuoteKind::Single),
            Parameter::empty(None, true),
        ])],
    );

    assert_eq!(
        generate_scriptlet_rule(&rule).expect("generate empty slots"),
        "##+js(name, , '', )"
    );
}

#[test]
fn generates_abp_empty_and_trailing_parameter_slots() {
    let rule = scriptlet_rule(
        AdblockSyntax::AdblockPlus,
        CosmeticRuleSeparator::AdblockPlusSnippet,
        false,
        vec![call(vec![
            value("name", QuoteKind::Unquoted),
            Parameter::empty(None, false),
            value("arg", QuoteKind::Unquoted),
            Parameter::empty(None, true),
        ])],
    );

    assert_eq!(
        generate_scriptlet_rule(&rule).expect("generate empty slots"),
        "#$#name  arg "
    );
}

#[test]
fn generates_zero_calls_for_adguard_and_ublock() {
    let adguard = scriptlet_rule(
        AdblockSyntax::AdGuard,
        CosmeticRuleSeparator::AdGuardScriptletInjectionException,
        true,
        Vec::new(),
    );
    let ublock = scriptlet_rule(
        AdblockSyntax::UBlockOrigin,
        CosmeticRuleSeparator::ElementHiding,
        false,
        Vec::new(),
    );

    assert_eq!(
        generate_scriptlet_rule(&adguard).expect("empty AdGuard body"),
        "#@%#//scriptlet()"
    );
    assert_eq!(
        generate_scriptlet_rule(&ublock).expect("empty uBlock body"),
        "##+js()"
    );
}

#[test]
fn rejects_multiple_calls_with_body_span() {
    let body_span = span(30, 50);
    let mut adguard = scriptlet_rule(
        AdblockSyntax::AdGuard,
        CosmeticRuleSeparator::AdGuardScriptletInjection,
        false,
        vec![call(Vec::new()), call(Vec::new())],
    );
    adguard.body.span = Some(body_span);
    assert_error(
        generate_scriptlet_rule(&adguard),
        GenerationErrorKind::InvalidScriptlet,
        body_span,
    );

    let mut ublock = scriptlet_rule(
        AdblockSyntax::UBlockOrigin,
        CosmeticRuleSeparator::ElementHiding,
        false,
        vec![call(Vec::new()), call(Vec::new())],
    );
    ublock.body.span = Some(body_span);
    assert_error(
        generate_scriptlet_rule(&ublock),
        GenerationErrorKind::InvalidScriptlet,
        body_span,
    );
}

#[test]
fn rejects_invalid_adguard_argument_quotes_with_argument_span() {
    for quote in [QuoteKind::Unquoted, QuoteKind::Backtick] {
        let argument_span = span(12, 16);
        let argument = ScriptletArgument::new("name", quote).with_span(argument_span);
        let rule = scriptlet_rule(
            AdblockSyntax::AdGuard,
            CosmeticRuleSeparator::AdGuardScriptletInjection,
            false,
            vec![call(vec![Parameter::Value(argument)])],
        );

        assert_error(
            generate_scriptlet_rule(&rule),
            GenerationErrorKind::InvalidParameter,
            argument_span,
        );
    }
}

#[test]
fn rejects_first_empty_adguard_and_ublock_parameters_with_slot_span() {
    let slot_span = span(8, 8);
    for (syntax, separator) in [
        (
            AdblockSyntax::AdGuard,
            CosmeticRuleSeparator::AdGuardScriptletInjection,
        ),
        (
            AdblockSyntax::UBlockOrigin,
            CosmeticRuleSeparator::ElementHiding,
        ),
    ] {
        let rule = scriptlet_rule(
            syntax,
            separator,
            false,
            vec![call(vec![Parameter::empty(Some(slot_span), false)])],
        );
        assert_error(
            generate_scriptlet_rule(&rule),
            GenerationErrorKind::InvalidParameter,
            slot_span,
        );
    }
}

#[test]
fn rejects_abp_empty_body_with_body_span() {
    let body_span = span(20, 20);
    let mut rule = scriptlet_rule(
        AdblockSyntax::AdblockPlus,
        CosmeticRuleSeparator::AdblockPlusSnippet,
        false,
        Vec::new(),
    );
    rule.body.span = Some(body_span);

    assert_error(
        generate_scriptlet_rule(&rule),
        GenerationErrorKind::InvalidScriptlet,
        body_span,
    );
}

#[test]
fn rejects_abp_calls_without_a_nonempty_name() {
    let parameter_span = span(5, 5);
    let rule = scriptlet_rule(
        AdblockSyntax::AdblockPlus,
        CosmeticRuleSeparator::AdblockPlusSnippet,
        false,
        vec![call(vec![Parameter::Value(
            ScriptletArgument::new("", QuoteKind::Single).with_span(parameter_span),
        )])],
    );

    assert_error(
        generate_scriptlet_rule(&rule),
        GenerationErrorKind::InvalidParameter,
        parameter_span,
    );
}

#[test]
fn rejects_separator_syntax_and_exception_mismatches() {
    let separator_span = span(10, 13);
    let mut syntax_mismatch = scriptlet_rule(
        AdblockSyntax::AdGuard,
        CosmeticRuleSeparator::AdblockPlusSnippet,
        false,
        Vec::new(),
    );
    syntax_mismatch.separator.span = Some(separator_span);
    assert_error(
        generate_scriptlet_rule(&syntax_mismatch),
        GenerationErrorKind::InvalidConfiguration,
        separator_span,
    );

    let mut exception_mismatch = scriptlet_rule(
        AdblockSyntax::UBlockOrigin,
        CosmeticRuleSeparator::ElementHiding,
        true,
        Vec::new(),
    );
    exception_mismatch.separator.span = Some(separator_span);
    assert_error(
        generate_scriptlet_rule(&exception_mismatch),
        GenerationErrorKind::InvalidConfiguration,
        separator_span,
    );
}

#[test]
fn rejects_non_adguard_modifiers_and_unsupported_common_syntax() {
    let modifiers_span = span(0, 10);
    let mut modifiers_rule = scriptlet_rule(
        AdblockSyntax::UBlockOrigin,
        CosmeticRuleSeparator::ElementHiding,
        false,
        Vec::new(),
    );
    modifiers_rule.modifiers =
        Some(ModifierList::new(vec![Modifier::new("important")]).with_span(modifiers_span));
    assert_error(
        generate_scriptlet_rule(&modifiers_rule),
        GenerationErrorKind::InvalidConfiguration,
        modifiers_span,
    );

    let rule_span = span(0, 5);
    let mut common = scriptlet_rule(
        AdblockSyntax::Common,
        CosmeticRuleSeparator::ElementHiding,
        false,
        Vec::new(),
    );
    common.metadata.span = Some(rule_span);
    assert_error(
        generate_scriptlet_rule(&common),
        GenerationErrorKind::UnsupportedRule,
        rule_span,
    );
}

#[test]
fn rule_generator_handles_empty_invalid_and_scriptlet_rules() {
    let empty = Rule::Empty(EmptyRule::new(RuleMetadata::new(AdblockSyntax::Common)));
    assert_eq!(generate_rule(&empty).expect("empty rule"), "");

    let invalid = Rule::Invalid(InvalidRule::new(
        RuleMetadata::new(AdblockSyntax::UBlockOrigin).with_raw(RawSource::new("stale")),
        "original invalid text",
        ParseError::at(ParseErrorKind::InvalidSyntax, "invalid", span(2, 4)),
    ));
    assert_eq!(
        generate_rule(&invalid).expect("invalid rule"),
        "original invalid text"
    );

    let scriptlet = Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet_rule(
        AdblockSyntax::AdblockPlus,
        CosmeticRuleSeparator::AdblockPlusSnippet,
        false,
        vec![call(vec![value("name", QuoteKind::Unquoted)])],
    )));
    assert_eq!(
        generate_rule(&scriptlet).expect("scriptlet rule"),
        "#$#name"
    );
}

#[test]
fn filter_list_uses_retained_newlines_and_defaults_between_rules() {
    let rules = vec![
        Rule::Invalid(InvalidRule::new(
            RuleMetadata::new(AdblockSyntax::Common).with_newline(NewLine::CrLf),
            "one",
            ParseError::new(ParseErrorKind::InvalidSyntax, "invalid"),
        )),
        Rule::Empty(EmptyRule::new(
            RuleMetadata::new(AdblockSyntax::Common).with_newline(NewLine::Lf),
        )),
        Rule::Invalid(InvalidRule::new(
            RuleMetadata::new(AdblockSyntax::Common).with_newline(NewLine::Cr),
            "three",
            ParseError::new(ParseErrorKind::InvalidSyntax, "invalid"),
        )),
        Rule::Invalid(InvalidRule::new(
            RuleMetadata::new(AdblockSyntax::Common),
            "four",
            ParseError::new(ParseErrorKind::InvalidSyntax, "invalid"),
        )),
    ];

    assert_eq!(
        generate_filter_list(&FilterList::new(rules)).expect("filter list"),
        "one\r\n\nthree\rfour"
    );
}

#[test]
fn filter_list_inserts_lf_and_preserves_an_explicit_final_newline() {
    let error = || ParseError::new(ParseErrorKind::InvalidSyntax, "invalid");
    let default_separator = FilterList::new(vec![
        Rule::Invalid(InvalidRule::new(
            RuleMetadata::new(AdblockSyntax::Common),
            "first",
            error(),
        )),
        Rule::Invalid(InvalidRule::new(
            RuleMetadata::new(AdblockSyntax::Common),
            "second",
            error(),
        )),
    ]);
    assert_eq!(
        generate_filter_list(&default_separator).expect("default newline"),
        "first\nsecond"
    );

    let explicit_final = FilterList::new(vec![Rule::Invalid(InvalidRule::new(
        RuleMetadata::new(AdblockSyntax::Common).with_newline(NewLine::CrLf),
        "last",
        error(),
    ))]);
    assert_eq!(
        generate_filter_list(&explicit_final).expect("explicit final newline"),
        "last\r\n"
    );
}

#[test]
fn filter_list_does_not_skip_rule_errors() {
    let body_span = span(11, 15);
    let mut bad = scriptlet_rule(
        AdblockSyntax::AdGuard,
        CosmeticRuleSeparator::AdGuardScriptletInjection,
        false,
        vec![call(Vec::new()), call(Vec::new())],
    );
    bad.body.span = Some(body_span);
    let list = FilterList::new(vec![
        Rule::Empty(EmptyRule::new(
            RuleMetadata::new(AdblockSyntax::Common).with_newline(NewLine::Lf),
        )),
        Rule::Cosmetic(CosmeticRule::Scriptlet(bad)),
    ]);

    assert_error(
        generate_filter_list(&list),
        GenerationErrorKind::InvalidScriptlet,
        body_span,
    );
}

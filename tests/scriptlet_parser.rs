use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use adblock_ast::errors::ParseErrorKind;
use adblock_ast::nodes::{
    AdblockSyntax, CosmeticRuleSeparator, NewLine, Parameter, QuoteKind, Rule, RuleCategory,
};
use adblock_ast::parser::{
    ParseErrorHandler, ParseMode, ParserOptions, parse_filter_list, parse_filter_list_at,
    parse_rule, parse_rule_at, parse_scriptlet_rule,
};

fn scriptlet(input: &str) -> adblock_ast::nodes::ScriptletInjectionRule {
    parse_scriptlet_rule(input, &ParserOptions::default()).expect("valid scriptlet")
}

fn value(parameter: &Parameter) -> &adblock_ast::nodes::ScriptletArgument {
    match parameter {
        Parameter::Value(argument) => argument,
        Parameter::Empty { .. } => panic!("expected a present parameter"),
    }
}

#[test]
fn parses_adguard_rule_with_domains_modifiers_and_decoded_arguments() {
    let input =
        " [$domain=test,~trusted]first.example,~excluded.example#%#//scriptlet('set', 'a\\'b', '')";
    let rule = scriptlet(input);

    assert_eq!(rule.metadata.syntax, AdblockSyntax::AdGuard);
    assert!(!rule.exception);
    assert_eq!(
        rule.separator.value,
        CosmeticRuleSeparator::ScriptletInjection
    );
    assert_eq!(rule.domains.children.len(), 2);
    assert_eq!(rule.domains.children[0].value.value, "first.example");
    assert!(rule.domains.children[1].exception);
    assert_eq!(rule.domains.children[1].value.value, "excluded.example");

    let modifiers = rule.modifiers.expect("modifiers");
    assert_eq!(modifiers.children.len(), 2);
    assert_eq!(modifiers.children[0].name.value, "domain");
    assert_eq!(
        modifiers.children[0].value.as_ref().expect("value").value,
        "test"
    );
    assert!(modifiers.children[1].exception);
    assert_eq!(modifiers.children[1].name.value, "trusted");

    let call = &rule.body.children[0];
    assert_eq!(value(&call.children[0]).value, "set");
    assert_eq!(value(&call.children[1]).value, "a'b");
    assert_eq!(value(&call.children[2]).value, "");
    assert_eq!(value(&call.children[2]).quote, QuoteKind::Single);
    assert!(value(&call.children[2]).span.is_some());
    assert_eq!(rule.body.calls().len(), 1);
    assert_eq!(rule.metadata.raw.expect("raw rule").text, input);
}

#[test]
fn adguard_supports_exception_empty_call_and_no_semantic_name_validation() {
    let empty = scriptlet("#@%#//scriptlet()");
    assert!(empty.exception);
    assert_eq!(
        empty.separator.value,
        CosmeticRuleSeparator::ScriptletInjectionException
    );
    assert!(empty.domains.children.is_empty());
    assert!(empty.body.children.is_empty());

    let quoted_empty = scriptlet("#%#//scriptlet('')");
    assert_eq!(quoted_empty.body.first_name().expect("name").value, "");
}

#[test]
fn parses_ubo_modern_and_legacy_syntax_with_empty_slots() {
    let modern = scriptlet("ubo.example##+js(name,one\\,two,,`last`,)");
    assert_eq!(modern.metadata.syntax, AdblockSyntax::UBlockOrigin);
    assert_eq!(modern.separator.value, CosmeticRuleSeparator::ElementHiding);
    let children = &modern.body.children[0].children;
    assert_eq!(children.len(), 5);
    assert_eq!(value(&children[0]).value, "name");
    assert_eq!(value(&children[1]).value, "one,two");
    assert_eq!(value(&children[3]).quote, QuoteKind::Backtick);
    assert!(matches!(
        children[2],
        Parameter::Empty {
            trailing_separator: false,
            ..
        }
    ));
    assert!(matches!(
        children[4],
        Parameter::Empty {
            trailing_separator: true,
            ..
        }
    ));

    let legacy = scriptlet("#@#script:inject('name', \"\",)");
    assert!(legacy.exception);
    assert_eq!(
        legacy.separator.value,
        CosmeticRuleSeparator::ElementHidingException
    );
    let legacy_children = &legacy.body.children[0].children;
    assert_eq!(value(&legacy_children[1]).value, "");
    assert_eq!(value(&legacy_children[1]).quote, QuoteKind::Double);
    assert!(matches!(
        legacy_children[2],
        Parameter::Empty {
            trailing_separator: true,
            ..
        }
    ));

    assert!(scriptlet("##+js()").body.children.is_empty());
}

#[test]
fn decodes_ubo_and_abp_escapes_after_applying_backslash_parity() {
    let ubo = scriptlet(r"##+js(name,a\,b,a\\,b,a\\\,b)");
    let children = &ubo.body.children[0].children;
    assert_eq!(value(&children[1]).value, "a,b");
    assert_eq!(value(&children[2]).value, r"a\\");
    assert_eq!(value(&children[3]).value, "b");
    assert_eq!(value(&children[4]).value, r"a\\,b");

    let trailing = scriptlet(r"##+js(name,'a\\,b','a\\\,b')");
    let trailing = &trailing.body.children[0].children;
    assert_eq!(value(&trailing[1]).value, r"a\\,b");
    assert_eq!(value(&trailing[2]).value, r"a\\,b");

    let abp = scriptlet(r"#$#name a\ b a\\ b 'c\\ d'");
    let abp = &abp.body.children[0].children;
    assert_eq!(value(&abp[1]).value, "a b");
    assert_eq!(value(&abp[2]).value, r"a\");
    assert_eq!(value(&abp[3]).value, "b");
    assert_eq!(value(&abp[4]).value, r"c\ d");
}

#[test]
fn parses_multiple_abp_calls_and_decoded_spaces() {
    let rule = scriptlet("abp.example#@$#first 'two words' escaped\\ value; second 'x;y';");
    assert_eq!(rule.metadata.syntax, AdblockSyntax::AdblockPlus);
    assert!(rule.exception);
    assert_eq!(
        rule.separator.value,
        CosmeticRuleSeparator::AdblockPlusSnippetException
    );
    assert_eq!(rule.body.children.len(), 2);
    assert_eq!(rule.body.children[0].children.len(), 3);
    assert_eq!(value(&rule.body.children[0].children[1]).value, "two words");
    assert_eq!(
        value(&rule.body.children[0].children[1]).quote,
        QuoteKind::Single
    );
    assert_eq!(
        value(&rule.body.children[0].children[2]).value,
        "escaped value"
    );
    assert_eq!(value(&rule.body.children[1].children[1]).value, "x;y");

    let regex = scriptlet(r"#$#one /a\;b/;two");
    assert_eq!(regex.body.children.len(), 2);
    assert_eq!(value(&regex.body.children[0].children[1]).value, "/a;b/");
}

#[test]
fn applies_only_documented_abp_quote_escape_and_semicolon_tokens() {
    let quotes = scriptlet(r##"#$#name "two words" `three words`"##);
    let arguments = &quotes.body.children[0].children;
    assert_eq!(arguments.len(), 5);
    assert_eq!(value(&arguments[1]).value, r#""two"#);
    assert_eq!(value(&arguments[2]).value, r#"words""#);
    assert_eq!(value(&arguments[3]).value, "`three");
    assert_eq!(value(&arguments[4]).value, "words`");
    assert!(
        arguments[1..]
            .iter()
            .all(|argument| value(argument).quote == QuoteKind::Unquoted)
    );

    let escaped = scriptlet(r"#$#name 'a\'b' \t\n\r \u0062\uD83D\uDE42");
    let arguments = &escaped.body.children[0].children;
    assert_eq!(value(&arguments[1]).value, "a'b");
    assert_eq!(value(&arguments[2]).value, "\t\n\r");
    assert_eq!(value(&arguments[3]).value, "b🙂");

    let semicolons = scriptlet(r"#$#one /a;b/; two 'x;y'; ; three");
    assert_eq!(semicolons.body.children.len(), 4);
    assert_eq!(semicolons.body.children[0].children.len(), 2);
    assert_eq!(value(&semicolons.body.children[0].children[1]).value, "/a");
    assert_eq!(value(&semicolons.body.children[1].children[0]).value, "b/");
    assert_eq!(semicolons.body.children[2].children.len(), 2);
    assert_eq!(value(&semicolons.body.children[2].children[1]).value, "x;y");
    assert_eq!(
        value(&semicolons.body.children[3].children[0]).value,
        "three"
    );
}

#[test]
fn preserves_raw_lexemes_quotes_and_parameter_spans() {
    let rule = scriptlet("#%#//scriptlet(\"name\", \"raw\")");
    let argument = value(&rule.body.children[0].children[1]);
    assert_eq!(argument.raw.as_deref(), Some("\"raw\""));
    assert_eq!(argument.quote, QuoteKind::Double);
    assert_eq!(
        argument.span.expect("argument span"),
        adblock_ast::nodes::SourceSpan::new(23, 28).expect("span")
    );
    assert_eq!(
        rule.body.children[0].raw.as_deref(),
        Some("\"name\", \"raw\"")
    );
    assert_eq!(
        rule.body.children[0].span,
        Some(adblock_ast::nodes::SourceSpan::new(15, 28).expect("span"))
    );
    assert_eq!(rule.domains.raw.as_deref(), Some(""));
    assert_eq!(rule.separator.raw.as_deref(), Some("#%#"));
}

#[test]
fn preserves_nested_double_quotes_in_adguard_value_lexemes() {
    for input in [
        r#"#%#//scriptlet('set-cookie', 'key', '"no"')"#,
        r#"#%#//scriptlet("set-cookie", "key", "\"no\"")"#,
    ] {
        let rule = scriptlet(input);
        let argument = value(&rule.body.children[0].children[2]);
        assert_eq!(argument.value, r#""no""#, "{input}");
        assert_eq!(
            argument.raw.as_deref(),
            if input.contains("'key'") {
                Some(r#"'"no"'"#)
            } else {
                Some(r#""\"no\"""#)
            },
            "{input}"
        );
    }
}

#[test]
fn trims_body_whitespace_but_preserves_full_rule_metadata_and_raw() {
    for (input, syntax, body_raw, body_start, argument) in [
        (
            "#%# //scriptlet('name') ",
            AdblockSyntax::AdGuard,
            "//scriptlet('name')",
            4,
            "name",
        ),
        (
            "## \t+js(name)\t",
            AdblockSyntax::UBlockOrigin,
            "+js(name)",
            4,
            "name",
        ),
        ("#$# \tname ", AdblockSyntax::AdblockPlus, "name", 5, "name"),
    ] {
        let rule = scriptlet(input);
        assert_eq!(rule.metadata.syntax, syntax, "{input}");
        assert_eq!(rule.metadata.raw.as_ref().expect("rule raw").text, input);
        assert_eq!(rule.metadata.span.expect("rule span").end(), input.len());
        assert_eq!(rule.body.raw.as_deref(), Some(body_raw), "{input}");
        assert_eq!(rule.body.first_name().expect("name").value, argument);
        assert_eq!(
            rule.body.span.expect("body span").len(),
            body_raw.len(),
            "{input}"
        );
        assert_eq!(rule.body.span.expect("body span").start(), body_start);

        let (offset_input, offset_body_start, offset_body_raw) = match syntax {
            AdblockSyntax::AdGuard => ("#%#//scriptlet('name')", 3, "//scriptlet('name')"),
            AdblockSyntax::UBlockOrigin => ("##+js(name)", 2, "+js(name)"),
            AdblockSyntax::AdblockPlus => ("#$#name", 3, "name"),
            _ => unreachable!(),
        };
        let offset_rule =
            parse_rule_at(offset_input, &ParserOptions::default(), 40).expect("offset rule");
        let offset_body = offset_rule
            .as_cosmetic()
            .expect("cosmetic")
            .as_scriptlet()
            .expect("scriptlet")
            .body
            .span
            .expect("offset body");
        assert_eq!(offset_body.start(), 40 + offset_body_start, "{input}");
        assert_eq!(
            offset_body.end(),
            40 + offset_body_start + offset_body_raw.len()
        );
    }
}

#[test]
fn uses_final_parenthesis_and_allows_parentheses_inside_arguments() {
    let adguard = scriptlet("#%# //scriptlet('name', '/prefix(capture)/', '$.items[0](value)') ");
    assert_eq!(
        value(&adguard.body.children[0].children[1]).value,
        "/prefix(capture)/"
    );
    assert_eq!(
        value(&adguard.body.children[0].children[2]).value,
        "$.items[0](value)"
    );

    let ublock = scriptlet("## +js(name,/prefix(capture)/,$.items[0](value)) ");
    assert_eq!(
        value(&ublock.body.children[0].children[1]).value,
        "/prefix(capture)/"
    );
    assert_eq!(
        value(&ublock.body.children[0].children[2]).value,
        "$.items[0](value)"
    );

    let unmatched_open = scriptlet("##+js(name, some(value)");
    assert_eq!(
        value(&unmatched_open.body.children[0].children[1]).value,
        "some(value"
    );

    let unmatched_close = scriptlet("##+js(name, a)b)");
    assert_eq!(
        value(&unmatched_close.body.children[0].children[1]).value,
        "a)b"
    );
}

#[test]
fn rejects_non_final_or_escaped_closing_parenthesis() {
    for input in [
        "#%#//scriptlet('name') suffix",
        "##+js(name) suffix",
        r"#%#//scriptlet('name'\)",
        r"##+js(name\)",
    ] {
        parse_scriptlet_rule(input, &ParserOptions::default()).expect_err(input);
    }
}

#[test]
fn preserves_backslash_pairs_inside_quoted_arguments() {
    let cases = [
        (
            r#"#%#//scriptlet('name', 'a\\b')"#,
            AdblockSyntax::AdGuard,
            r"a\\b",
        ),
        (
            r#"##+js(name, 'a\\b')"#,
            AdblockSyntax::UBlockOrigin,
            r"a\\b",
        ),
        (r#"#$#name 'a\\b'"#, AdblockSyntax::AdblockPlus, r"a\b"),
    ];
    for (input, syntax, expected) in cases {
        let rule = scriptlet(input);
        assert_eq!(rule.metadata.syntax, syntax, "{input}");
        assert_eq!(
            value(&rule.body.children[0].children[1]).value,
            expected,
            "{input}"
        );
    }
}

#[test]
fn supports_regex_domains_containing_cosmetic_separators() {
    let rule = scriptlet(r"/host[#$]name,com/,plain##+js(name)");
    assert_eq!(rule.domains.children.len(), 2);
    assert_eq!(rule.domains.children[0].value.value, r"/host[#$]name,com/");
}

#[test]
fn rejects_malformed_adguard_parameters_with_typed_errors() {
    let cases = [
        "#%#//scriptlet(name)",
        "#%#//scriptlet('name', \"arg\")",
        "#%#//scriptlet('name',)",
        "#%#//scriptlet('name'",
        "#%#//scriptlet('name') suffix",
        "#%#//scriptlet('one' 'two')",
    ];
    for input in cases {
        let error = parse_scriptlet_rule(input, &ParserOptions::default()).expect_err(input);
        assert!(
            matches!(
                error.kind(),
                ParseErrorKind::InvalidSyntax
                    | ParseErrorKind::ExpectedToken
                    | ParseErrorKind::UnbalancedDelimiter
                    | ParseErrorKind::UnexpectedToken
            ),
            "{input}: {error}"
        );
    }
}

#[test]
fn rejects_malformed_ubo_and_abp_bodies() {
    for input in ["##+js(,name)", "##+js(name", "#$#", "#$#first 'open"] {
        let error = parse_scriptlet_rule(input, &ParserOptions::default()).expect_err(input);
        assert!(error.span().is_some(), "{input}");
    }
    for (input, expected) in [
        ("#$#first;;second", 2),
        ("#$#;first", 1),
        ("#$#;;;first;;;second;;;", 2),
    ] {
        assert_eq!(scriptlet(input).body.children.len(), expected, "{input}");
    }
}

#[test]
fn rejects_empty_and_malformed_cosmetic_pattern_parts() {
    for input in [
        ",example#%#//scriptlet('x')",
        "example,#%#//scriptlet('x')",
        "a,,b#%#//scriptlet('x')",
        "~ example#%#//scriptlet('x')",
        "~~example#%#//scriptlet('x')",
        "[$]a#%#//scriptlet('x')",
        "[$foo=]a#%#//scriptlet('x')",
        "[$~]a#%#//scriptlet('x')",
        "[$foo,,bar]a#%#//scriptlet('x')",
    ] {
        parse_scriptlet_rule(input, &ParserOptions::default()).expect_err(input);
    }
}

#[test]
fn rejects_disabled_syntaxes_and_css_injection() {
    let options = ParserOptions {
        parse_ubo_specific_rules: false,
        ..ParserOptions::default()
    };
    assert_eq!(
        parse_scriptlet_rule("##+js(name)", &options)
            .expect_err("disabled uBO")
            .kind(),
        ParseErrorKind::UnsupportedSyntax
    );

    let options = ParserOptions {
        parse_abp_specific_rules: false,
        ..ParserOptions::default()
    };
    assert_eq!(
        parse_scriptlet_rule("#$#name", &options)
            .expect_err("disabled ABP")
            .kind(),
        ParseErrorKind::UnsupportedSyntax
    );

    assert_eq!(
        parse_scriptlet_rule("#$#{ color: red }", &ParserOptions::default())
            .expect_err("CSS")
            .kind(),
        ParseErrorKind::UnsupportedSyntax
    );
}

#[test]
fn rejects_ubo_rules_combined_with_adguard_modifier_lists() {
    let error = parse_scriptlet_rule("[$domain]##+js(name)", &ParserOptions::default())
        .expect_err("mixed syntax");
    assert_eq!(error.kind(), ParseErrorKind::InvalidSyntax);

    let error = parse_scriptlet_rule("[$domain]#$#name", &ParserOptions::default())
        .expect_err("mixed ABP syntax");
    assert_eq!(error.kind(), ParseErrorKind::InvalidSyntax);
}

#[test]
fn strict_rule_rejects_unsupported_syntax() {
    for input in ["x##", "a,,b##.element", "ads$"] {
        let error = parse_rule(input, &ParserOptions::default()).expect_err(input);
        assert!(
            matches!(
                error.kind(),
                ParseErrorKind::UnsupportedSyntax | ParseErrorKind::ExpectedToken
            ),
            "{input}: {error:?}"
        );
    }
}

#[test]
fn comments_with_embedded_separators_stay_comments() {
    let mut options = ParserOptions {
        mode: ParseMode::Tolerant,
        ..ParserOptions::default()
    };
    for input in [
        "## p",
        "#@$# note",
        " ! comment ##+js(name)",
        "################",
    ] {
        let rule = parse_rule(input, &options).expect("tolerant comment");
        assert_eq!(rule.category(), RuleCategory::Comment, "{input}");
        assert_eq!(rule.syntax(), AdblockSyntax::Common, "{input}");
    }

    options.mode = ParseMode::Strict;
    let hash_comment = parse_rule("## p", &options).expect("strict comment");
    assert_eq!(hash_comment.category(), RuleCategory::Comment);

    assert!(
        parse_rule(
            "# comment #%#//scriptlet('name')",
            &ParserOptions::default()
        )
        .is_err()
    );
}

#[test]
fn malformed_call_quotes_report_the_quote_as_a_narrow_error_span() {
    for (input, expected_start) in [("#%#//scriptlet('open", 15), ("##+js('open", 6)] {
        let error = parse_scriptlet_rule(input, &ParserOptions::default()).expect_err(input);
        assert_eq!(error.kind(), ParseErrorKind::UnbalancedDelimiter);
        assert_eq!(error.span().expect("span").start(), expected_start);
    }
}

#[test]
fn tolerant_rule_retains_invalid_input_and_invokes_callback() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let handler: Arc<ParseErrorHandler> = Arc::new(move |_| {
        observed.fetch_add(1, Ordering::Relaxed);
    });
    let options = ParserOptions {
        mode: ParseMode::Tolerant,
        on_parse_error: Some(handler),
        ..ParserOptions::default()
    };

    let invalid = parse_rule("ads$", &options).expect("tolerant rule");
    assert_eq!(invalid.category(), RuleCategory::Invalid);
    let invalid = invalid.as_invalid().expect("invalid node");
    assert_eq!(invalid.text, "ads$");
    assert_eq!(invalid.error.kind(), ParseErrorKind::ExpectedToken);
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    parse_scriptlet_rule("not implemented", &options).expect_err("strict scriptlet entry");
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn whitespace_rules_are_empty_without_callback_errors() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let options = ParserOptions {
        mode: ParseMode::Tolerant,
        on_parse_error: Some(Arc::new(move |_| {
            observed.fetch_add(1, Ordering::Relaxed);
        })),
        ..ParserOptions::default()
    };
    assert_eq!(
        parse_rule(" \t ", &options).expect("empty").category(),
        RuleCategory::Empty
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[test]
fn base_offsets_are_applied_to_rule_and_nested_spans() {
    let rule = parse_scriptlet_rule("a##+js(name)", &ParserOptions::default()).expect("rule");
    assert_eq!(rule.metadata.span.expect("rule").start(), 0);

    let rule = parse_rule_at("#%#//scriptlet('name')", &ParserOptions::default(), 10)
        .expect("offset rule");
    let scriptlet = rule
        .as_cosmetic()
        .expect("cosmetic")
        .as_scriptlet()
        .expect("scriptlet");
    assert_eq!(scriptlet.metadata.span.expect("rule").start(), 10);
    assert_eq!(scriptlet.separator.span.expect("separator").start(), 10);
    assert_eq!(
        value(&scriptlet.body.children[0].children[0])
            .span
            .expect("argument")
            .start(),
        25
    );

    let error = parse_rule_at("x#%#//scriptlet(name)", &ParserOptions::default(), 100)
        .expect_err("offset error");
    assert_eq!(error.span().expect("error").start(), 116);
}

#[test]
fn raw_and_location_options_remove_all_optional_parser_data() {
    let options = ParserOptions {
        include_raw: false,
        include_locations: false,
        ..ParserOptions::default()
    };
    let rule = scriptlet_with_options("[$mod=1]a#%#//scriptlet('name')", &options);

    assert!(rule.metadata.raw.is_none());
    assert!(rule.metadata.span.is_none());
    assert!(rule.separator.raw.is_none());
    assert!(rule.separator.span.is_none());
    assert!(rule.domains.raw.is_none());
    assert!(rule.domains.children[0].value.raw.is_none());
    assert!(rule.modifiers.as_ref().expect("mods").raw.is_none());
    assert!(rule.body.raw.is_none());
    assert!(rule.body.children[0].raw.is_none());
    assert!(value(&rule.body.children[0].children[0]).raw.is_none());
}

fn scriptlet_with_options(
    input: &str,
    options: &ParserOptions,
) -> adblock_ast::nodes::ScriptletInjectionRule {
    parse_scriptlet_rule(input, options).expect("valid")
}

#[test]
fn filter_list_preserves_line_endings_raw_text_and_trailing_empty_rule() {
    let input = "#%#//scriptlet('a')\r\n##+js(b)\n#$#c\r";
    let list = parse_filter_list(input, &ParserOptions::default()).expect("filter list");
    assert_eq!(list.children.len(), 4);
    assert_eq!(list.children[0].newline(), Some(NewLine::CrLf));
    assert_eq!(list.children[1].newline(), Some(NewLine::Lf));
    assert_eq!(list.children[2].newline(), Some(NewLine::Cr));
    assert_eq!(list.children[3].newline(), None);
    assert_eq!(list.children[3].category(), RuleCategory::Empty);
    assert_eq!(list.raw.as_deref(), Some(input));
    assert_eq!(list.span.expect("list span").end(), input.len());
    assert_eq!(
        list.children[0].raw_rule().expect("raw rule").newline,
        Some(NewLine::CrLf)
    );
}

#[test]
fn filter_list_newline_metadata_survives_without_raw_text() {
    let options = ParserOptions {
        include_raw: false,
        ..ParserOptions::default()
    };
    let list = parse_filter_list("a#$#call\n", &options).expect("list");
    assert_eq!(list.children[0].newline(), Some(NewLine::Lf));
    assert!(list.raw.is_none());
    assert!(list.children[0].raw_rule().is_none());
}

#[test]
fn filter_list_tolerant_mode_continues_and_base_offset_is_applied() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let options = ParserOptions {
        mode: ParseMode::Tolerant,
        on_parse_error: Some(Arc::new(move |_| {
            observed.fetch_add(1, Ordering::Relaxed);
        })),
        ..ParserOptions::default()
    };
    let list = parse_filter_list_at("ads$\r\n#$#ok\n", &options, 50).expect("list");
    assert_eq!(list.children.len(), 3);
    assert_eq!(list.children[0].category(), RuleCategory::Invalid);
    assert_eq!(list.children[1].category(), RuleCategory::Cosmetic);
    assert_eq!(list.children[2].category(), RuleCategory::Empty);
    assert_eq!(list.children[1].span().expect("span").start(), 56);
    assert_eq!(list.span.expect("span").start(), 50);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn empty_filter_list_still_has_one_empty_rule() {
    let list = parse_filter_list("", &ParserOptions::default()).expect("empty list");
    assert_eq!(list.children.len(), 1);
    assert_eq!(list.children[0].category(), RuleCategory::Empty);
    assert_eq!(list.children[0].span().expect("span").start(), 0);
    assert_eq!(list.children[0].span().expect("span").end(), 0);
}

#[test]
fn offset_overflow_and_dangling_escapes_report_errors_without_panicking() {
    assert_eq!(
        parse_rule_at("x", &ParserOptions::default(), usize::MAX)
            .expect_err("overflow")
            .kind(),
        ParseErrorKind::InvalidConfiguration
    );
    assert!(parse_rule("#$#call \\", &ParserOptions::default()).is_err());
    assert!(parse_rule("#%#//scriptlet('x\\", &ParserOptions::default()).is_err());
    assert!(parse_rule("#$#call 'x\\", &ParserOptions::default()).is_err());
    assert!(parse_rule("##+js(name,\\", &ParserOptions::default()).is_err());
}

#[test]
fn public_rule_variants_are_available_for_type_inspection() {
    let rule = parse_rule("##+js(name)", &ParserOptions::default()).expect("rule");
    assert!(matches!(rule, Rule::Cosmetic(_)));
}

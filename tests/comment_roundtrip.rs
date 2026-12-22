use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use adblock_ast::errors::{GenerationErrorKind, ParseErrorKind};
use adblock_ast::generator::{generate_comment_rule, generate_filter_list, generate_rule};
use adblock_ast::nodes::{
    AdblockSyntax, CommentMarker, CommentRule, ConfigCommentParams, ConfigValue, ConfigValueKind,
    NewLine, Parameter, ParameterList, PreProcessorCommentParams, RuleCategory, ScriptletArgument,
    Value,
};
use adblock_ast::parser::{
    ParseErrorHandler, ParseMode, ParserOptions, parse_comment_rule, parse_filter_list, parse_rule,
    parse_rule_at,
};

fn parsed_comment(input: &str) -> CommentRule {
    parse_comment_rule(input, &ParserOptions::default()).expect(input)
}

fn round_trip(input: &str, expected: &str) -> CommentRule {
    let parsed = parsed_comment(input);
    assert_eq!(
        generate_comment_rule(&parsed).expect(input),
        expected,
        "{input}"
    );
    let reparsed = parsed_comment(expected);
    let mut semantic = parsed.clone();
    clear_lexical_state(&mut semantic);
    let mut reparsed_semantic = reparsed;
    clear_lexical_state(&mut reparsed_semantic);
    assert_eq!(reparsed_semantic, semantic, "{input}");
    parsed
}

fn clear_lexical_state(rule: &mut CommentRule) {
    let metadata = match rule {
        CommentRule::Simple(rule) => &mut rule.metadata,
        CommentRule::Metadata(rule) => &mut rule.metadata,
        CommentRule::PreProcessor(rule) => &mut rule.metadata,
        CommentRule::Config(rule) => &mut rule.metadata,
        CommentRule::Hint(rule) => &mut rule.metadata,
        CommentRule::Agent(rule) => &mut rule.metadata,
        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    };
    metadata.raw = None;
    metadata.span = None;
    clear_comment_children(rule);
}

fn clear_comment_children(rule: &mut CommentRule) {
    match rule {
        CommentRule::Simple(rule) => {
            clear_value(&mut rule.marker);
            clear_value(&mut rule.text);
        }
        CommentRule::Metadata(rule) => {
            clear_value(&mut rule.marker);
            clear_value(&mut rule.header);
            clear_value(&mut rule.value);
        }
        CommentRule::PreProcessor(rule) => {
            clear_value(&mut rule.name);
            if let Some(params) = &mut rule.params {
                match params {
                    PreProcessorCommentParams::Value(value) => clear_value(value),
                    PreProcessorCommentParams::ParameterList(list) => clear_list(list),
                    PreProcessorCommentParams::Boolean(value) => clear_value(value),
                    #[allow(unreachable_patterns)]
                    _ => {}
                }
            }
        }
        CommentRule::Config(rule) => {
            clear_value(&mut rule.marker);
            clear_value(&mut rule.command);
            if let Some(params) = &mut rule.params {
                match params {
                    ConfigCommentParams::Config(value) => clear_config_value(value),
                    ConfigCommentParams::ParameterList(list) => clear_list(list),
                    #[allow(unreachable_patterns)]
                    _ => {}
                }
            }
            if let Some(comment) = &mut rule.comment {
                clear_value(comment);
            }
        }
        CommentRule::Hint(rule) => {
            for hint in &mut rule.hints {
                clear_value(&mut hint.name);
                if let Some(params) = &mut hint.params {
                    clear_list(params);
                }
            }
        }
        CommentRule::Agent(rule) => {
            for agent in &mut rule.agents {
                clear_value(&mut agent.adblock);
                if let Some(version) = &mut agent.version {
                    clear_value(version);
                }
            }
        }
        #[allow(unreachable_patterns)]
        _ => {}
    }
}

fn clear_config_value(value: &mut ConfigValue) {
    value.raw = None;
    value.span = None;
    match &mut value.kind {
        ConfigValueKind::Object(nodes) => {
            for node in nodes {
                clear_value(&mut node.key);
                node.raw = None;
                node.span = None;
                clear_config_value(&mut node.value);
            }
        }
        ConfigValueKind::Array(values) => {
            for value in values {
                clear_config_value(value);
            }
        }
        ConfigValueKind::String(_)
        | ConfigValueKind::Number(_)
        | ConfigValueKind::Boolean(_)
        | ConfigValueKind::Null => {}
        #[allow(unreachable_patterns)]
        _ => {}
    }
}

fn clear_value<T>(value: &mut Value<T>) {
    value.raw = None;
    value.span = None;
}

fn clear_list(list: &mut ParameterList) {
    list.raw = None;
    list.span = None;
    for parameter in &mut list.children {
        match parameter {
            Parameter::Empty { span, .. } => *span = None,
            Parameter::Value(argument) => {
                argument.raw = None;
                argument.span = None;
            }
        }
    }
}

#[test]
fn round_trips_simple_comments_and_distinguishes_cosmetic_separators() {
    let regular = round_trip("  ! text  kept  ", "! text  kept  ");
    let simple = regular.as_simple().expect("simple");
    assert_eq!(simple.marker.value, CommentMarker::Regular);
    assert_eq!(simple.text.value, " text  kept  ");
    assert_eq!(simple.text.span.expect("text span").start(), 3);
    assert_eq!(simple.text.span.expect("text span").end(), 16);
    assert_eq!(simple.metadata.span.expect("rule span").start(), 0);
    assert_eq!(simple.metadata.span.expect("rule span").end(), 16);
    assert_eq!(
        simple.metadata.raw.as_ref().expect("raw").text,
        "  ! text  kept  "
    );

    round_trip("! comment #%# also text", "! comment #%# also text");
    for input in ["##", "## p", "#@$# note", "################ long"] {
        assert!(
            parse_comment_rule(input, &ParserOptions::default())
                .expect(input)
                .as_simple()
                .is_some(),
            "{input}"
        );
    }
    assert_eq!(
        parse_comment_rule("##+js(name)", &ParserOptions::default())
            .expect_err("scriptlet prefix")
            .kind(),
        ParseErrorKind::UnsupportedSyntax
    );
    assert_eq!(
        parse_comment_rule("# prefix #@$#payload", &ParserOptions::default())
            .expect_err("embedded cosmetic separator")
            .kind(),
        ParseErrorKind::UnsupportedSyntax
    );
    assert_eq!(
        parse_rule("example##+js(name)", &ParserOptions::default())
            .expect("scriptlet")
            .category(),
        RuleCategory::Cosmetic
    );
    let integrated = parse_rule("! integrated", &ParserOptions::default()).expect("rule comment");
    assert_eq!(
        generate_rule(&integrated).expect("integrated generator"),
        "! integrated"
    );
}

#[test]
fn round_trips_metadata_and_canonicalizes_header_spelling() {
    for (input, expected) in [
        ("! title: hello", "! title: hello"),
        ("# LastModified: today", "# LastModified: today"),
        ("! VERSION: 1.2", "! VERSION: 1.2"),
        ("! Time Updated : now", "! Time Updated: now"),
    ] {
        let rule = round_trip(input, expected);
        assert!(rule.as_metadata().is_some(), "{input}");
    }
    for input in ["! Title", "! Title:", "! Title:   "] {
        let simple = round_trip(input, input);
        assert!(simple.as_simple().is_some(), "{input}");
    }
    assert_eq!(
        parse_comment_rule("! Unknown: value", &ParserOptions::default())
            .expect("unknown header is simple")
            .as_simple()
            .expect("simple")
            .text
            .value,
        " Unknown: value"
    );
}

#[test]
fn round_trips_preprocessor_values_lists_and_no_parameter_directives() {
    for (input, expected, syntax) in [
        ("!#endif", "!#endif", AdblockSyntax::Common),
        (
            "!#if (alpha && beta)",
            "!#if (alpha && beta)",
            AdblockSyntax::Common,
        ),
        (
            "!#include https://example/list.txt",
            "!#include https://example/list.txt",
            AdblockSyntax::Common,
        ),
        (
            "!#safari_cb_affinity(one, 'two,three', )",
            "!#safari_cb_affinity(one,'two,three',)",
            AdblockSyntax::AdGuard,
        ),
        (
            "!#safari_cb_affinity",
            "!#safari_cb_affinity",
            AdblockSyntax::AdGuard,
        ),
        (
            "!#safari_advanced",
            "!#safari_advanced",
            AdblockSyntax::AdGuard,
        ),
        (
            "!#safari_advanced( true )",
            "!#safari_advanced(true)",
            AdblockSyntax::AdGuard,
        ),
        (
            "!#safari_advanced(false)",
            "!#safari_advanced(false)",
            AdblockSyntax::AdGuard,
        ),
        (
            "!#Safari_cb_affinity(one)",
            "!#Safari_cb_affinity (one)",
            AdblockSyntax::Common,
        ),
    ] {
        let rule = round_trip(input, expected);
        assert_eq!(rule.metadata().syntax, syntax, "{input}");
    }

    let rule = parsed_comment("!#safari_cb_affinity(one, two)");
    assert!(matches!(
        rule.as_preprocessor().expect("preprocessor").params,
        Some(PreProcessorCommentParams::ParameterList(_))
    ));
    let list = match &rule
        .as_preprocessor()
        .expect("preprocessor")
        .params
        .as_ref()
        .expect("params")
    {
        PreProcessorCommentParams::ParameterList(list) => list,
        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    };
    assert_eq!(list.span.expect("safari list span").start(), 21);
    assert_eq!(list.span.expect("safari list span").end(), 29);
    assert_eq!(list.raw.as_deref(), Some("one, two"));
    let rule = parsed_comment("!#if (alpha)");
    assert!(matches!(
        rule.as_preprocessor().expect("preprocessor").params,
        Some(PreProcessorCommentParams::Value(_))
    ));

    let advanced = parsed_comment("!#safari_advanced( false )");
    let params = advanced
        .as_preprocessor()
        .expect("advanced")
        .params
        .as_ref()
        .expect("advanced params");
    let PreProcessorCommentParams::Boolean(value) = params else {
        panic!("advanced parameter is not typed");
    };
    assert!(!value.value);
    assert_eq!(value.raw.as_deref(), Some("false"));
    assert_eq!(value.span.expect("boolean span").start(), 19);
    assert_eq!(value.span.expect("boolean span").end(), 24);
}

#[test]
fn preprocessor_rejects_required_missing_and_unbalanced_parameters() {
    for input in [
        "!#if",
        "!#include",
        "!#if (open",
        "!#if 'open",
        "!#safari_cb_affinity (one)",
        "!#safari_cb_affinity one",
    ] {
        let error = parse_comment_rule(input, &ParserOptions::default()).expect_err(input);
        assert!(
            matches!(
                error.kind(),
                ParseErrorKind::ExpectedToken
                    | ParseErrorKind::UnbalancedDelimiter
                    | ParseErrorKind::InvalidSyntax
            ),
            "{input}: {error}"
        );
    }
}

#[test]
fn safari_advanced_rejects_non_boolean_or_malformed_parameters_explicitly() {
    for (input, expected_kind) in [
        (
            "!#safari_advanced(future)",
            ParseErrorKind::UnsupportedSyntax,
        ),
        ("!#safari_advanced(TRUE)", ParseErrorKind::UnsupportedSyntax),
        ("!#safari_advanced()", ParseErrorKind::ExpectedToken),
        (
            "!#safari_advanced(true,false)",
            ParseErrorKind::InvalidSyntax,
        ),
        ("!#safari_advanced('true')", ParseErrorKind::InvalidSyntax),
        ("!#safari_advanced (true)", ParseErrorKind::InvalidSyntax),
        ("!#safari_advanced true", ParseErrorKind::InvalidSyntax),
        (
            "!#safari_advanced(true) trailing",
            ParseErrorKind::InvalidSyntax,
        ),
        (
            "!#safari_advanced(true",
            ParseErrorKind::UnbalancedDelimiter,
        ),
    ] {
        let error = parse_comment_rule(input, &ParserOptions::default()).expect_err(input);
        assert_eq!(error.kind(), expected_kind, "{input}: {error}");
        assert!(error.span().is_some(), "{input}");
    }

    let tolerant = ParserOptions {
        mode: ParseMode::Tolerant,
        ..ParserOptions::default()
    };
    let rule = parse_rule("!#safari_advanced(future)", &tolerant).expect("tolerant advanced");
    let invalid = rule.as_invalid().expect("invalid advanced");
    assert_eq!(invalid.error.kind(), ParseErrorKind::UnsupportedSyntax);
    assert_eq!(invalid.error.span().expect("error span").start(), 18);
    assert_eq!(invalid.error.span().expect("error span").end(), 24);
    assert_eq!(
        generate_rule(&rule).expect("preserved invalid"),
        invalid.text
    );
}

#[test]
fn safari_generator_requires_the_directive_specific_parameter_shape() {
    let mut advanced = parsed_comment("!#safari_advanced(true)");
    let params = &mut advanced.as_preprocessor_mut_for_test().params;
    *params = Some(PreProcessorCommentParams::Value(Value::new("true")));
    let error = generate_comment_rule(&advanced).expect_err("generic advanced value");
    assert_eq!(error.kind(), GenerationErrorKind::InvalidConfiguration);
    assert!(error.span().is_some());

    let mut advanced = parsed_comment("!#safari_advanced(true)");
    advanced.as_preprocessor_mut_for_test().params = Some(
        PreProcessorCommentParams::ParameterList(ParameterList::new(vec![Parameter::Value(
            ScriptletArgument::new("true", adblock_ast::nodes::QuoteKind::Unquoted),
        )])),
    );
    let error = generate_comment_rule(&advanced).expect_err("list advanced value");
    assert_eq!(error.kind(), GenerationErrorKind::InvalidConfiguration);

    let mut affinity = parsed_comment("!#safari_cb_affinity");
    affinity.as_preprocessor_mut_for_test().params =
        Some(PreProcessorCommentParams::Boolean(Value::new(true)));
    let error = generate_comment_rule(&affinity).expect_err("boolean affinity value");
    assert_eq!(error.kind(), GenerationErrorKind::InvalidConfiguration);
}

#[test]
fn safari_directive_filter_lists_round_trip_envelopes_and_line_endings() {
    let input = concat!(
        "!#safari_cb_affinity(general,privacy)\r\n",
        "||affinity.example^\n",
        "!#safari_cb_affinity\r",
        "!#safari_advanced(false)\r\n",
        "||advanced.example^\n",
        "!#safari_advanced\r"
    );
    let list = parse_filter_list(input, &ParserOptions::default()).expect("Safari list");
    assert_eq!(
        generate_filter_list(&list).expect("generate Safari list"),
        input
    );
    assert_eq!(list.children.len(), 7);
    assert!(list.children[..6].iter().all(|rule| {
        rule.as_comment().is_some() || matches!(rule.category(), RuleCategory::Network)
    }));
    assert_eq!(list.children[6].category(), RuleCategory::Empty);
    assert_eq!(list.children[0].newline(), Some(NewLine::CrLf));
    assert_eq!(list.children[1].newline(), Some(NewLine::Lf));
    assert_eq!(list.children[2].newline(), Some(NewLine::Cr));
    assert_eq!(list.children[3].newline(), Some(NewLine::CrLf));
    assert_eq!(list.children[4].newline(), Some(NewLine::Lf));
    assert_eq!(list.children[5].newline(), Some(NewLine::Cr));

    let mut offset = 0;
    for (rule, expected) in list.children.iter().zip([
        "!#safari_cb_affinity(general,privacy)",
        "||affinity.example^",
        "!#safari_cb_affinity",
        "!#safari_advanced(false)",
        "||advanced.example^",
        "!#safari_advanced",
    ]) {
        let span = rule.span().expect("rule span");
        assert_eq!(span.start(), offset);
        assert_eq!(span.end(), offset + expected.len(), "{expected}");
        offset += expected.len()
            + match rule.newline() {
                Some(NewLine::CrLf) => 2,
                Some(NewLine::Lf | NewLine::Cr) => 1,
                None => 0,
            };
    }
}

#[test]
fn filter_list_strict_and_tolerant_modes_preserve_safari_error_classification() {
    let input = concat!(
        "!#safari_advanced(true)\n",
        "||inside.example^\n",
        "!#safari_advanced(future)\n"
    );
    let strict = parse_filter_list(input, &ParserOptions::default());
    assert_eq!(
        strict.expect_err("strict Safari list").kind(),
        ParseErrorKind::UnsupportedSyntax
    );

    let tolerant = ParserOptions {
        mode: ParseMode::Tolerant,
        ..ParserOptions::default()
    };
    let list = parse_filter_list(input, &tolerant).expect("tolerant Safari list");
    assert_eq!(list.children.len(), 4);
    assert_eq!(list.children[0].category(), RuleCategory::Comment);
    assert_eq!(list.children[1].category(), RuleCategory::Network);
    assert_eq!(
        list.children[2]
            .as_invalid()
            .expect("invalid close")
            .error
            .kind(),
        ParseErrorKind::UnsupportedSyntax
    );
    assert_eq!(list.children[3].category(), RuleCategory::Empty);
    assert_eq!(
        generate_filter_list(&list).expect("tolerant round trip"),
        input
    );
}

#[test]
fn round_trips_aglint_raw_parameters_and_trailing_comments() {
    for (input, expected) in [
        (
            r#"! aglint rules: {filters: true}"#,
            r#"! aglint "rules":{"filters":true}"#,
        ),
        (
            "! aglint rules: {'filters': true,}, values: [1, -2.5, +.5,],",
            r#"! aglint "rules":{"filters":true},"values":[1,-2.5,0.5]"#,
        ),
        (
            "! AGLint-disable rule-a, \"rule,b\" -- migrated",
            "! AGLint-disable rule-a, \"rule,b\" -- migrated",
        ),
        (
            "# aglint-enable first, second",
            "# aglint-enable first, second",
        ),
    ] {
        round_trip(input, expected);
    }
    let config_rule = parsed_comment("! aglint unparsed: [1, true,] --keep");
    let config = config_rule.as_config().expect("config");
    assert!(matches!(
        config.params,
        Some(ConfigCommentParams::Config(ref value))
            if matches!(value.kind, ConfigValueKind::Object(_))
    ));
    assert_eq!(config.comment.as_ref().expect("comment").value, "--keep");
    assert_eq!(
        generate_comment_rule(&config_rule).expect("config"),
        r#"! aglint "unparsed":[1,true] --keep"#
    );
    assert_eq!(
        parsed_comment("! aglint-disable foo --bar")
            .as_config()
            .expect("config")
            .comment
            .as_ref()
            .expect("comment")
            .value,
        "--bar"
    );
    assert_eq!(
        generate_comment_rule(&parsed_comment("! aglint-disable foo--bar")).expect("comment"),
        "! aglint-disable foo --bar"
    );
    let comment_span = parsed_comment("! aglint-disable foo--bar")
        .as_config()
        .expect("config")
        .comment
        .as_ref()
        .expect("comment")
        .span
        .expect("comment span");
    assert_eq!(comment_span.start(), 20);
    assert_eq!(comment_span.end(), 25);

    for input in [
        "! aglint",
        "! aglint arbitrary",
        "! aglint foo()",
        "! aglint {foo: true}",
        "! aglint foo: unknown",
        "! aglint foo true",
        "! aglint foo: [1 2]",
        "! aglint foo: {/* unsupported */ true}",
    ] {
        let error = parse_comment_rule(input, &ParserOptions::default()).expect_err(input);
        assert!(
            matches!(
                error.kind(),
                ParseErrorKind::ExpectedToken | ParseErrorKind::InvalidSyntax
            ),
            "{input}: {error}"
        );
    }
}

#[test]
fn round_trips_hints_with_quote_aware_parameter_lists() {
    let rule = round_trip(
        "!+ NOT_OPTIMIZED('a,b', `x`) PLATFORM(windows, mac) LAST",
        "!+ NOT_OPTIMIZED('a,b', `x`) PLATFORM(windows, mac) LAST",
    );
    let hints = rule.as_hint().expect("hints");
    assert_eq!(hints.metadata.syntax, AdblockSyntax::AdGuard);
    assert_eq!(hints.hints.len(), 3);
    assert_eq!(
        hints.hints[1]
            .params
            .as_ref()
            .expect("params")
            .children
            .len(),
        2
    );
    let list = hints.hints[0].params.as_ref().expect("first params");
    assert_eq!(list.raw.as_deref(), Some("'a,b', `x`"));
    assert_eq!(list.span.expect("hint list span").start(), 17);
    assert_eq!(list.span.expect("hint list span").end(), 27);
    let empty = parsed_comment("!+ EMPTY()");
    assert_eq!(
        generate_comment_rule(&empty).expect("empty list"),
        "!+ EMPTY"
    );

    for input in [
        "!+",
        "!+ hint((nested))",
        "!+ hint(unclosed",
        "!+ hint('open)",
        "!+ hint)",
        "!+ invalid-name",
        "!+ naïve",
    ] {
        parse_comment_rule(input, &ParserOptions::default()).expect_err(input);
    }
}

#[test]
fn round_trips_agent_lists_and_maps_known_products() {
    let rule = round_trip(
        "[AdGuard 4.0; uBlock Origin 1.55; Adblock Plus 3.2; Other]",
        "[AdGuard 4.0; uBlock Origin 1.55; Adblock Plus 3.2; Other]",
    );
    let agents = rule.as_agent().expect("agents");
    assert_eq!(agents.agents.len(), 4);
    assert_eq!(agents.agents[0].product, AdblockSyntax::AdGuard);
    assert_eq!(agents.agents[1].product, AdblockSyntax::UBlockOrigin);
    assert_eq!(agents.agents[2].product, AdblockSyntax::AdblockPlus);
    assert_eq!(agents.agents[3].product, AdblockSyntax::Common);

    let aliases = round_trip(
        "[adg 2.0; ubo 1.0.1.10; abp; adblock; adblockplus; adblock plus; ublock origin; ublock]",
        "[adg 2.0; ubo 1.0.1.10; abp; adblock; adblockplus; adblock plus; ublock origin; ublock]",
    );
    let aliases = aliases.as_agent().expect("aliases");
    assert_eq!(aliases.agents[0].product, AdblockSyntax::AdGuard);
    assert_eq!(aliases.agents[1].product, AdblockSyntax::UBlockOrigin);
    assert_eq!(aliases.agents[2].product, AdblockSyntax::AdblockPlus);
    assert_eq!(aliases.agents[3].product, AdblockSyntax::AdblockPlus);
    assert_eq!(aliases.agents[4].product, AdblockSyntax::AdblockPlus);
    assert_eq!(aliases.agents[5].product, AdblockSyntax::AdblockPlus);
    assert_eq!(aliases.agents[6].product, AdblockSyntax::UBlockOrigin);
    assert_eq!(aliases.agents[7].product, AdblockSyntax::UBlockOrigin);

    for input in [
        "[]",
        "[; AdGuard]",
        "[AdGuard;]",
        "[AdGuard;;uBlock]",
        "[AdGuard 2.0 3.0]",
        "[AdGuard 2.0 beta]",
        "[AdGuard 2]",
    ] {
        parse_comment_rule(input, &ParserOptions::default()).expect_err(input);
    }

    round_trip(
        "[AdGuard 2.0.1.10; adblock plus 1.0.0.0; ublock origin 3.2]",
        "[AdGuard 2.0.1.10; adblock plus 1.0.0.0; ublock origin 3.2]",
    );
}

#[test]
fn ignore_comments_builds_empty_rules_with_complete_metadata() {
    let options = ParserOptions {
        ignore_comments: true,
        ..ParserOptions::default()
    };
    let rule = parse_rule("  ! text  ", &options).expect("ignored comment");
    assert_eq!(rule.category(), RuleCategory::Empty);
    assert_eq!(rule.span().expect("span").end(), 10);
    assert_eq!(rule.raw_rule().expect("raw").text, "  ! text  ");
    for input in ["!#if", "! aglint", "!+ HINT(unclosed"] {
        let ignored = parse_rule(input, &options).expect("ignored malformed comment");
        assert_eq!(ignored.category(), RuleCategory::Empty);
        assert_eq!(ignored.syntax(), AdblockSyntax::Common);
        assert_eq!(ignored.raw_rule().expect("raw").text, input);
    }

    let list = parse_filter_list("! one\r\n! two\n! three\r", &options).expect("list");
    assert!(
        list.children
            .iter()
            .all(|rule| rule.category() == RuleCategory::Empty)
    );
    assert_eq!(list.children[0].newline(), Some(NewLine::CrLf));
    assert_eq!(list.children[1].newline(), Some(NewLine::Lf));
    assert_eq!(list.children[2].newline(), Some(NewLine::Cr));
    assert_eq!(list.children[3].category(), RuleCategory::Empty);
    assert_eq!(
        generate_filter_list(&list).expect("generate ignored"),
        "\r\n\n\r"
    );
}

#[test]
fn comment_filter_list_preserves_all_line_endings() {
    let input = "! Title: list\r\n!+ HINT(one)\n[AdGuard 4.0]\r";
    let list = parse_filter_list(input, &ParserOptions::default()).expect("comment list");
    assert!(
        list.children[..3]
            .iter()
            .all(|rule| rule.category() == RuleCategory::Comment)
    );
    assert_eq!(list.children[0].newline(), Some(NewLine::CrLf));
    assert_eq!(list.children[1].newline(), Some(NewLine::Lf));
    assert_eq!(list.children[2].newline(), Some(NewLine::Cr));
    assert_eq!(
        generate_filter_list(&list).expect("generate comments"),
        input
    );
}

#[test]
fn strict_direct_comment_parser_and_tolerant_rule_recovery_share_errors() {
    let options = ParserOptions {
        mode: ParseMode::Tolerant,
        ..ParserOptions::default()
    };
    let direct = parse_comment_rule("!#if", &options).expect_err("direct parser is strict");
    let rule = parse_rule("!#if", &options).expect("tolerant recovery");
    assert_eq!(rule.category(), RuleCategory::Invalid);
    assert_eq!(
        rule.as_invalid().expect("invalid").error,
        direct,
        "the direct and recovery diagnostics should agree"
    );

    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let callback: Arc<ParseErrorHandler> = Arc::new(move |_| {
        observed.fetch_add(1, Ordering::Relaxed);
    });
    let options = ParserOptions {
        mode: ParseMode::Tolerant,
        on_parse_error: Some(callback),
        ..ParserOptions::default()
    };
    parse_rule("!#include", &options).expect("tolerant");
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn preserves_offsets_raw_data_and_unicode_byte_spans() {
    let input = "!+ alpha(one) beta";
    let rule = parse_rule_at(input, &ParserOptions::default(), 20).expect("offset comment");
    let comment = rule.as_comment().expect("comment");
    assert_eq!(comment.metadata().span.expect("metadata").start(), 20);
    assert_eq!(comment.metadata().raw.as_ref().expect("raw").text, input);
    let hints = comment.as_hint().expect("hints");
    assert_eq!(hints.hints[0].name.span.expect("first").start(), 23);
    assert_eq!(hints.hints[1].name.span.expect("second").start(), 34);

    let without_lexical_data = ParserOptions {
        include_locations: false,
        include_raw: false,
        ..ParserOptions::default()
    };
    let parsed = parse_comment_rule(input, &without_lexical_data).expect("comment");
    assert!(parsed.metadata().span.is_none());
    assert!(parsed.metadata().raw.is_none());
    assert!(
        parsed
            .as_hint()
            .expect("hints")
            .hints
            .iter()
            .all(|hint| hint.name.span.is_none() && hint.name.raw.is_none())
    );
}

#[test]
fn comment_generator_rejects_invalid_ast_parts_with_spans() {
    let mut comments = Vec::new();
    for (input, edit) in [
        ("! text", 0),
        ("! Title: value", 1),
        ("!#if value", 2),
        ("! aglint rule: true", 3),
        ("!+ HINT(one)", 4),
        ("[AdGuard 1.0]", 5),
    ] {
        let mut comment = parsed_comment(input);
        match (edit, &mut comment) {
            (0, CommentRule::Simple(rule)) => rule.metadata.syntax = AdblockSyntax::AdGuard,
            (1, CommentRule::Metadata(rule)) => rule.value.value.clear(),
            (2, CommentRule::PreProcessor(rule)) => rule.params = None,
            (3, CommentRule::Config(rule)) => rule.params = None,
            (4, CommentRule::Hint(rule)) => rule.hints.clear(),
            (5, CommentRule::Agent(rule)) => rule.agents.clear(),
            _ => unreachable!(),
        }
        comments.push(comment);
    }

    let error = generate_comment_rule(&comments[0]).expect_err("invalid syntax");
    assert_eq!(error.kind(), GenerationErrorKind::InvalidConfiguration);
    assert!(error.span().is_some());
    for (comment, expected_error) in
        comments
            .iter()
            .skip(1)
            .zip(["metadata", "preprocessor", "config", "hint", "agent"])
    {
        let error = generate_comment_rule(comment).expect_err(expected_error);
        assert_eq!(error.kind(), GenerationErrorKind::InvalidConfiguration);
        assert!(error.span().is_some(), "{expected_error}");
    }

    let mut invalid_version = parsed_comment("[adg 2.0]");
    let CommentRule::Agent(agent_rule) = &mut invalid_version else {
        unreachable!();
    };
    let agent = &mut agent_rule.agents[0];
    agent.version.as_mut().expect("version").value = "2".to_owned();
    assert_eq!(
        generate_comment_rule(&invalid_version)
            .expect_err("invalid version")
            .kind(),
        GenerationErrorKind::InvalidConfiguration
    );

    let mut embedded_version = parsed_comment("[adg]");
    let CommentRule::Agent(agent_rule) = &mut embedded_version else {
        unreachable!();
    };
    let agent = &mut agent_rule.agents[0];
    agent.adblock.value = "adg 2.0".to_owned();
    agent.product = AdblockSyntax::Common;
    assert_eq!(
        generate_comment_rule(&embedded_version)
            .expect_err("embedded version")
            .kind(),
        GenerationErrorKind::InvalidConfiguration
    );
}

#[test]
fn parameter_generation_uses_semantic_values_not_stale_raw_lexemes() {
    let mut comment = parsed_comment("!+ HINT('stale')");
    let hint = comment.as_hint_mut_for_test();
    let params = hint.hints[0].params.as_mut().expect("params");
    params.children = vec![Parameter::Value(
        ScriptletArgument::new("fresh'value", adblock_ast::nodes::QuoteKind::Single)
            .with_raw("'stale'"),
    )];
    assert_eq!(
        generate_comment_rule(&comment).expect("generate"),
        "!+ HINT('fresh\\'value')"
    );
}

trait HintCommentMut {
    fn as_hint_mut_for_test(&mut self) -> &mut adblock_ast::nodes::HintCommentRule;
}

impl HintCommentMut for CommentRule {
    fn as_hint_mut_for_test(&mut self) -> &mut adblock_ast::nodes::HintCommentRule {
        match self {
            CommentRule::Hint(rule) => rule,
            #[allow(unreachable_patterns)]
            _ => panic!("not a hint"),
        }
    }
}

trait PreProcessorCommentMut {
    fn as_preprocessor_mut_for_test(&mut self) -> &mut adblock_ast::nodes::PreProcessorCommentRule;
}

impl PreProcessorCommentMut for CommentRule {
    fn as_preprocessor_mut_for_test(&mut self) -> &mut adblock_ast::nodes::PreProcessorCommentRule {
        match self {
            CommentRule::PreProcessor(rule) => rule,
            #[allow(unreachable_patterns)]
            _ => panic!("not a preprocessor"),
        }
    }
}

use adblock_ast::generator::{generate_filter_list, generate_rule};
use adblock_ast::nodes::{AdblockSyntax, NewLine, RuleCategory};
use adblock_ast::parser::{ParseMode, ParserOptions, parse_filter_list, parse_rule};

fn canonical_round_trip(input: &str, expected: &str) {
    let options = ParserOptions::default();
    let parsed = parse_rule(input, &options).expect("parse supported scriptlet");
    let generated = generate_rule(&parsed).expect("generate supported scriptlet");
    assert_eq!(generated, expected);

    let reparsed = parse_rule(expected, &options).expect("reparse canonical text");
    assert_eq!(reparsed.syntax(), parsed.syntax());
    assert_eq!(reparsed.category(), parsed.category());
}

#[test]
fn round_trips_adguard_scriptlet_rules_semantically() {
    canonical_round_trip(
        " [$domain=test,~trusted]first.example,~excluded.example #%# //scriptlet('set', 'a\\'b', '') ",
        "[$domain=test,~trusted]first.example,~excluded.example#%#//scriptlet('set', 'a\\'b', '')",
    );
    canonical_round_trip(
        "domain.example#@%#//scriptlet()",
        "domain.example#@%#//scriptlet()",
    );
}

#[test]
fn canonicalizes_legacy_ubo_scriptlet_syntax() {
    canonical_round_trip(
        r#"example.org#@#script:inject('name', one\,two, , "")"#,
        r#"example.org#@#+js('name', one\,two, , "")"#,
    );
}

#[test]
fn canonicalizes_abp_multiple_calls_and_trailing_semicolon() {
    canonical_round_trip(
        r#"example.org#$#first escaped\ value; second 'x;y';"#,
        r#"example.org#$#first escaped\ value; second 'x;y'"#,
    );
}

#[test]
fn round_trips_supported_filter_lists_with_mixed_newlines() {
    let input = "#%#//scriptlet('a')\r\n##+js(b)\nexample.org#$#first arg; second arg\r";
    let list = parse_filter_list(input, &ParserOptions::default()).expect("filter list");

    assert_eq!(generate_filter_list(&list).expect("generate list"), input);
    assert_eq!(list.children.len(), 4);
    assert_eq!(list.children[0].newline(), Some(NewLine::CrLf));
    assert_eq!(list.children[1].newline(), Some(NewLine::Lf));
    assert_eq!(list.children[2].newline(), Some(NewLine::Cr));
    assert!(list.children[3].category() == RuleCategory::Empty);
}

#[test]
fn tolerant_round_trip_preserves_invalid_rules_and_line_endings() {
    let options = ParserOptions {
        mode: ParseMode::Tolerant,
        ..ParserOptions::default()
    };
    let input = "ads$\r\n##+js(ok)\n";
    let list = parse_filter_list(input, &options).expect("tolerant filter list");

    assert_eq!(list.children[0].category(), RuleCategory::Invalid);
    assert_eq!(list.children[1].syntax(), AdblockSyntax::UBlockOrigin);
    assert_eq!(
        generate_filter_list(&list).expect("generate tolerant list"),
        input
    );
}

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use adblock_ast::errors::ParseErrorKind;
use adblock_ast::generator::{generate_filter_list, generate_network_rule, generate_rule};
use adblock_ast::nodes::{
    AdblockSyntax, BasicNetworkRule, HostRule, HostnameList, Modifier, ModifierList, NetworkRule,
    Rule, RuleCategory, RuleMetadata, SourceSpan, Value,
};
use adblock_ast::parser::{
    ParseErrorHandler, ParseMode, ParserOptions, parse_filter_list, parse_host_rule,
    parse_network_rule, parse_rule, parse_rule_at,
};

fn options() -> ParserOptions {
    ParserOptions::default()
}

fn span(start: usize, end: usize) -> SourceSpan {
    SourceSpan::new(start, end).expect("valid source span")
}

fn parsed_network(input: &str) -> NetworkRule {
    match parse_rule(input, &options()).expect("parse network rule") {
        Rule::Network(rule) => rule,
        other => panic!("expected network rule, got {other:?}"),
    }
}

#[test]
fn parses_and_generates_basic_network_rules() {
    let cases = [
        ("||example.com^", "||example.com^"),
        ("@@||example.com^", "@@||example.com^"),
        (" \tads/banner\t ", "ads/banner"),
        ("example.org/path$script", "example.org/path$script"),
        ("$important", "$important"),
        (
            "@@||example.com^$~third-party,domain=example.com",
            "@@||example.com^$~third-party,domain=example.com",
        ),
        (
            "||example.com$domain=/one,two$/,~third-party",
            "||example.com$domain=/one,two$/,~third-party",
        ),
        (
            "||example.com$replace=/cost\\$value,other/,script",
            "||example.com$replace=/cost\\$value,other/,script",
        ),
        (
            "||example.com$replace=/a$b,c/,script",
            "||example.com$replace=/a$b,c/,script",
        ),
        (
            r"ads$replace=json:$.items./needle/i",
            r"ads$replace=json:$.items./needle/i",
        ),
        ("/a$b/$script", "/a$b/$script"),
        ("ads$part$script", "ads$part$script"),
    ];

    for (input, expected) in cases {
        let rule = parse_network_rule(input, &options()).expect("parse direct network rule");
        let generated = generate_network_rule(&NetworkRule::Basic(rule.clone()))
            .expect("generate network rule");
        assert_eq!(generated, expected, "input: {input}");
        let reparsed = parse_network_rule(expected, &options()).expect("reparse canonical rule");
        assert_eq!(rule.pattern.value, reparsed.pattern.value);
    }
}

#[test]
fn splits_modifier_commas_only_outside_quoted_or_immediate_regex_values() {
    for (input, expected_modifiers) in [
        ("ads$redirect=foo/bar,script", 2),
        ("ads$redirect=/foo,bar/,script", 2),
        ("ads$redirect=\"foo,bar\",script", 2),
        ("ads$redirect=/foo[/,]bar/,script", 2),
    ] {
        let rule = parse_network_rule(input, &options()).expect(input);
        let modifiers = rule.modifiers.as_ref().expect("modifiers");
        assert_eq!(modifiers.children.len(), expected_modifiers, "{input}");
        assert_eq!(
            generate_network_rule(&NetworkRule::Basic(rule)).unwrap(),
            input
        );
    }

    let rule = parse_network_rule("ads$redirect=foo/bar,script", &options()).unwrap();
    let modifiers = rule.modifiers.unwrap();
    assert_eq!(modifiers.children[0].name.value, "redirect");
    assert_eq!(
        modifiers.children[0].value.as_ref().unwrap().value,
        "foo/bar"
    );
    assert_eq!(modifiers.children[1].name.value, "script");
}

#[test]
fn preserves_basic_network_locations_and_raw_values() {
    let input = "\t@@ads$~important, domain = /a,b/ \t";
    let rule = parse_rule_at(input, &options(), 20).expect("parse network at offset");
    let Rule::Network(NetworkRule::Basic(network)) = &rule else {
        panic!("expected basic network rule");
    };

    assert_eq!(rule.category(), RuleCategory::Network);
    assert_eq!(rule.span(), Some(span(20, 20 + input.len())));
    assert_eq!(rule.raw_rule().unwrap().text, input);
    assert_eq!(network.pattern.value, "ads");
    assert_eq!(network.pattern.raw.as_deref(), Some("ads"));
    assert_eq!(network.pattern.span, Some(span(23, 26)));
    let modifiers = network.modifiers.as_ref().expect("modifiers");
    assert_eq!(modifiers.raw.as_deref(), Some("~important, domain = /a,b/"));
    assert_eq!(modifiers.span, Some(span(27, 53)));
    assert_eq!(modifiers.children[0].name.value, "important");
    assert!(modifiers.children[0].exception);
    assert_eq!(modifiers.children[1].name.value, "domain");
    assert_eq!(modifiers.children[1].value.as_ref().unwrap().value, "/a,b/");
    assert_eq!(
        modifiers.children[1].value.as_ref().unwrap().span,
        Some(span(48, 53))
    );
}

#[test]
fn trims_network_pattern_tail_and_modifier_token_locations() {
    let input = "  @@  ads/banner \t$ \timportant ,  domain = example.org \t ";
    let rule = parse_network_rule(input, &options()).expect("parse network");

    assert_eq!(rule.pattern.value, "  ads/banner");
    assert_eq!(rule.pattern.raw.as_deref(), Some("  ads/banner"));
    assert_eq!(rule.pattern.span, Some(span(4, 16)));

    let modifiers = rule.modifiers.expect("modifiers");
    assert_eq!(modifiers.children[0].raw.as_deref(), Some("important"));
    assert_eq!(modifiers.children[0].span, Some(span(21, 30)));
    assert_eq!(
        modifiers.children[1].raw.as_deref(),
        Some("domain = example.org")
    );
    assert_eq!(modifiers.children[1].span, Some(span(34, 54)));
    assert_eq!(modifiers.children[0].name.span, Some(span(21, 30)));
    assert_eq!(modifiers.children[1].name.span, Some(span(34, 40)));
    assert_eq!(
        modifiers.children[1].value.as_ref().unwrap().span,
        Some(span(43, 54))
    );
}

#[test]
fn respects_network_raw_and_location_toggles() {
    let options = ParserOptions {
        include_locations: false,
        include_raw: false,
        ..ParserOptions::default()
    };
    let rule = parse_network_rule("||example.test$domain=example.test", &options).unwrap();
    assert!(rule.metadata.span.is_none());
    assert!(rule.metadata.raw.is_none());
    assert!(rule.pattern.span.is_none());
    assert!(rule.pattern.raw.is_none());
    let modifiers = rule.modifiers.unwrap();
    assert!(modifiers.span.is_none());
    assert!(modifiers.raw.is_none());
    assert!(modifiers.children[0].name.span.is_none());
    assert!(modifiers.children[0].value.as_ref().unwrap().raw.is_none());
}

#[test]
fn rejects_malformed_basic_network_rules() {
    for input in [
        "",
        " \t ",
        "@@",
        "$",
        "ads$",
        "ads$,",
        "ads$,script",
        "ads$name=",
        "ads$~=",
    ] {
        let error = parse_network_rule(input, &options()).expect_err(input);
        assert!(
            matches!(
                error.kind(),
                ParseErrorKind::ExpectedToken | ParseErrorKind::InvalidSyntax
            ),
            "{input}: {error:?}"
        );
    }
    assert!(parse_network_rule("ads$script\n", &options()).is_err());
}

#[test]
fn parses_domain_only_host_rules_as_null_ip() {
    let rule = parse_host_rule(" \texample.org\t", &options()).expect("domain-only host");
    assert_eq!(rule.ip.value, "0.0.0.0");
    assert!(rule.ip.span.is_none());
    assert!(rule.ip.raw.is_none());
    assert_eq!(rule.hostnames.children.len(), 1);
    assert_eq!(rule.hostnames.children[0].value, "example.org");
    assert_eq!(
        generate_network_rule(&NetworkRule::Host(rule)).unwrap(),
        "0.0.0.0 example.org"
    );
}

#[test]
fn parses_ip_host_rules_and_comments() {
    let cases = [
        (
            "127.0.0.1 localhost example.org # local aliases",
            "127.0.0.1 localhost example.org # local aliases",
        ),
        (
            "\t2001:db8::1 example.org 192.0.2.1\t#IPv6",
            "2001:db8::1 example.org 192.0.2.1 # IPv6",
        ),
        (
            "0.0.0.0 xn--bcher-kva.example ads.example # blocked",
            "0.0.0.0 xn--bcher-kva.example ads.example # blocked",
        ),
    ];

    for (input, expected) in cases {
        let rule = parse_host_rule(input, &options()).expect(input);
        assert_eq!(
            generate_network_rule(&NetworkRule::Host(rule.clone())).unwrap(),
            expected
        );
        assert_eq!(
            parse_host_rule(expected, &options())
                .unwrap()
                .hostnames
                .children
                .len(),
            rule.hostnames.children.len()
        );
    }
}

#[test]
fn preserves_host_locations_raw_and_base_offsets() {
    let input = " \t127.0.0.1\tone.example two.example  # note";
    let parsed = parse_rule_at(
        input,
        &ParserOptions {
            parse_host_rules: true,
            ..options()
        },
        100,
    )
    .expect("parse host at offset");
    let Rule::Network(NetworkRule::Host(rule)) = parsed else {
        panic!("expected host rule");
    };
    assert_eq!(rule.metadata.span, Some(span(100, 100 + input.len())));
    assert_eq!(rule.ip.span, Some(span(102, 111)));
    assert_eq!(rule.hostnames.span, Some(span(112, 135)));
    assert_eq!(
        rule.hostnames.raw.as_deref(),
        Some("one.example two.example")
    );
    assert_eq!(rule.hostnames.children[0].span, Some(span(112, 123)));
    assert_eq!(rule.comment.as_ref().unwrap().value, "note");
    assert_eq!(rule.comment.as_ref().unwrap().span, Some(span(139, 143)));
    assert_eq!(rule.comment.as_ref().unwrap().raw.as_deref(), Some("note"));
}

#[test]
fn rejects_invalid_host_addresses_and_domains() {
    for input in [
        "",
        "localhost",
        "127.0.0.1",
        "bad..example",
        "-bad.example",
        "bad-.example",
        "empty.example.",
        "singlelabel",
        "999.1.1.1 example.org",
        "127.0.0.1 example..org",
    ] {
        assert!(parse_host_rule(input, &options()).is_err(), "{input}");
    }

    assert!(parse_host_rule("127.0.0.1 localhost 127.0.0.2 ::1", &options()).is_ok());
    assert!(parse_host_rule("fe80::1 ip6-allnodes localhost not-a-domain", &options()).is_ok());
    assert!(parse_host_rule("täst.example", &options()).is_ok());
    assert!(parse_host_rule("foo_bar.example", &options()).is_ok());
}

#[test]
fn explicit_ip_host_aliases_parse_and_generate() {
    for (input, expected) in [
        ("127.0.0.1 ip6-allnodes", "127.0.0.1 ip6-allnodes"),
        ("127.0.0.1 localhost", "127.0.0.1 localhost"),
        ("127.0.0.1 not-a-domain", "127.0.0.1 not-a-domain"),
        ("127.0.0.1 foo_bar", "127.0.0.1 foo_bar"),
        ("127.0.0.1 foo_bar.example", "127.0.0.1 foo_bar.example"),
        ("127.0.0.1 täst.example", "127.0.0.1 täst.example"),
    ] {
        let rule = parse_host_rule(input, &options()).expect(input);
        assert_eq!(
            generate_network_rule(&NetworkRule::Host(rule)).unwrap(),
            expected
        );
    }
    assert!(parse_host_rule("ip6-allnodes", &options()).is_err());
    assert_eq!(
        generate_network_rule(&NetworkRule::Host(
            parse_host_rule("täst.example", &options()).unwrap()
        ))
        .unwrap(),
        "0.0.0.0 täst.example"
    );
}

#[test]
fn host_option_selects_hosts_then_falls_back_to_network() {
    let mut host_options = options();
    host_options.parse_host_rules = true;

    assert!(matches!(
        parse_rule("example.org", &host_options).unwrap(),
        Rule::Network(NetworkRule::Host(_))
    ));
    assert!(matches!(
        parse_rule("example.org", &options()).unwrap(),
        Rule::Network(NetworkRule::Basic(_))
    ));
    assert!(matches!(
        parse_rule("999.1.1.1 example.org", &host_options).unwrap(),
        Rule::Network(NetworkRule::Basic(_))
    ));
}

#[test]
fn comments_scriptlets_and_cosmetic_errors_do_not_become_network_rules() {
    assert!(matches!(
        parse_rule("! title", &options()).unwrap(),
        Rule::Comment(_)
    ));
    assert!(matches!(
        parse_rule("example.org#%#//scriptlet('name')", &options()).unwrap(),
        Rule::Cosmetic(_)
    ));
    assert!(matches!(
        parse_rule("example.org##.ad", &options()).unwrap(),
        Rule::Cosmetic(_)
    ));
    assert!(parse_rule("example.org#$#{ color: red; }", &options()).is_err());
}

#[test]
fn strict_tolerant_and_callback_behavior_is_preserved() {
    assert!(parse_rule("ads$", &options()).is_err());

    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    let handler: Arc<ParseErrorHandler> = Arc::new(move |_: &_| {
        observed.fetch_add(1, Ordering::Relaxed);
    });
    let tolerant = ParserOptions {
        mode: ParseMode::Tolerant,
        on_parse_error: Some(handler),
        ..ParserOptions::default()
    };
    let rule = parse_rule("ads$", &tolerant).expect("tolerant parse");
    assert_eq!(rule.category(), RuleCategory::Invalid);
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(generate_rule(&rule).unwrap(), "ads$");
}

#[test]
fn filter_lists_preserve_network_line_endings() {
    let input = "||ads.example^\r\nexample.org\n@@||allow.example^$important\r";
    let list = parse_filter_list(input, &options()).expect("parse filter list");
    assert_eq!(list.children[0].category(), RuleCategory::Network);
    assert_eq!(list.children[2].category(), RuleCategory::Network);
    assert_eq!(list.children[3].category(), RuleCategory::Empty);
    assert_eq!(generate_filter_list(&list).unwrap(), input);
}

#[test]
fn generation_rejects_invalid_manual_network_ast_values() {
    let metadata = RuleMetadata::new(AdblockSyntax::Common);
    let empty = BasicNetworkRule::new(metadata.clone(), false, "", None);
    assert!(generate_network_rule(&NetworkRule::Basic(empty)).is_err());

    let empty_modifiers = BasicNetworkRule::new(
        metadata.clone(),
        false,
        "ads",
        Some(ModifierList::new(vec![])),
    );
    assert!(generate_network_rule(&NetworkRule::Basic(empty_modifiers)).is_err());

    let bad_modifier = BasicNetworkRule::new(
        metadata.clone(),
        false,
        "ads",
        Some(ModifierList::new(vec![Modifier::new("")])),
    );
    assert!(generate_network_rule(&NetworkRule::Basic(bad_modifier)).is_err());

    let no_hostnames = HostRule::new(
        metadata.clone(),
        "127.0.0.1",
        HostnameList::new(vec![]),
        None,
    );
    assert!(generate_network_rule(&NetworkRule::Host(no_hostnames)).is_err());

    let bad_ip = HostRule::new(
        metadata.clone(),
        "not-an-ip",
        HostnameList::new(vec![Value::new("example.org")]),
        None,
    );
    assert!(generate_network_rule(&NetworkRule::Host(bad_ip)).is_err());

    for pattern in ["ads$script", "ads$value=one$two"] {
        let rule = BasicNetworkRule::new(metadata.clone(), false, pattern, None);
        assert!(generate_network_rule(&NetworkRule::Basic(rule)).is_err());
    }
    for pattern in ["/ads$video/", "'ads$video'"] {
        let rule = BasicNetworkRule::new(metadata.clone(), false, pattern, None);
        assert!(generate_network_rule(&NetworkRule::Basic(rule)).is_ok());
    }
    for name in ["one,two", "one=two", "~one", "one~two"] {
        let rule = BasicNetworkRule::new(
            metadata.clone(),
            false,
            "ads",
            Some(ModifierList::new(vec![Modifier::new(name)])),
        );
        assert!(
            generate_network_rule(&NetworkRule::Basic(rule)).is_err(),
            "{name}"
        );
    }
    for value in ["one,two", "one/two,three"] {
        let rule = BasicNetworkRule::new(
            metadata.clone(),
            false,
            "ads",
            Some(ModifierList::new(vec![
                Modifier::new("redirect").with_value(value),
            ])),
        );
        assert!(
            generate_network_rule(&NetworkRule::Basic(rule)).is_err(),
            "{value}"
        );
    }
    for value in [r#""one,two""#, "/one,two/", r#"one\,two"#] {
        let rule = BasicNetworkRule::new(
            metadata.clone(),
            false,
            "ads",
            Some(ModifierList::new(vec![
                Modifier::new("redirect").with_value(value),
            ])),
        );
        assert!(
            generate_network_rule(&NetworkRule::Basic(rule)).is_ok(),
            "{value}"
        );
    }
}

#[test]
fn validates_host_values_without_dns_dependencies() {
    let host = parsed_network("0.0.0.0 example.org");
    let NetworkRule::Host(rule) = host_options_host(host) else {
        panic!("expected host");
    };
    assert!(rule.ip.value.parse::<IpAddr>().is_ok());
}

fn host_options_host(rule: NetworkRule) -> NetworkRule {
    let mut options = options();
    options.parse_host_rules = true;
    match rule {
        NetworkRule::Basic(basic) => NetworkRule::Host(
            parse_host_rule(
                &generate_network_rule(&NetworkRule::Basic(basic)).unwrap(),
                &options,
            )
            .unwrap(),
        ),
        NetworkRule::Host(rule) => NetworkRule::Host(rule),
        _ => panic!("unexpected network variant"),
    }
}

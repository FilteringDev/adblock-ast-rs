use adblock_ast::compatibility_tables::{
    Platform, PlatformRegistry, SpecificPlatform, redirects, scriptlets,
};
use adblock_ast::converter::{ConversionOptions, convert_rule};
use adblock_ast::errors::{ConversionErrorKind, ValidationErrorKind};
use adblock_ast::generator::{generate_filter_list, generate_rule};
use adblock_ast::parser::{ParserOptions, parse_filter_list, parse_rule};
use adblock_ast::runtime_handoff::plan_wblock_raw_javascript;
use adblock_ast::validator::{ValidationOptions, validate_rule};

#[path = "support/safari_committed_head_runtime.rs"]
mod safari_committed_head_runtime;

const FIXTURE: &str = include_str!("../tools/fixtures/committed-head-conformance.jsonl");

const CHECK_CONTRACTS: &str = r###"
{"id":"adg-html-adg-length","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{"parse_html_filtering_bodies":true},"current":{"accepted":true,"generated":"example.com$$script[tag-content=\"text\"][min-length=\"100000\"][max-length=\"360000\"]"}}
{"id":"adg-html-adg-length","index":1,"lane":"conversion","api_or_adapter":"convert_rule","options":{"target":"adg_ext_chrome"},"current":{"generated":"example.com$$script:contains(text):contains(/^(?=.{100000,360000}$).*/s)"}}
{"id":"adg-html-ubo-min","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{"parse_html_filtering_bodies":true},"current":{"accepted":true}}
{"id":"adg-html-ubo-min","index":1,"lane":"conversion","api_or_adapter":"convert_rule","options":{"target":"ubo_ext_chrome"},"current":{"generated":"example.com##^div:min-text-length(5)"}}
{"id":"adg-html-ubo-max-drop","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{"parse_html_filtering_bodies":true},"current":{"accepted":true}}
{"id":"adg-html-ubo-max-drop","index":1,"lane":"conversion","api_or_adapter":"convert_rule","options":{"target":"ubo_ext_chrome"},"current":{"accepted":false,"error":"UnsupportedSyntax"}}
{"id":"adg-html-lossy-tag","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{"parse_html_filtering_bodies":false},"current":{"accepted":true,"generated":"example.com$$div[tag-content=\"<b>ads</b>\"]"}}
{"id":"adg-html-lossy-tag","index":1,"lane":"conversion","api_or_adapter":"convert_rule","options":{"target":"adg_ext_chrome","parse_html_filtering_bodies":false},"current":{"accepted":true,"converted":false,"generated":"example.com$$div[tag-content=\"<b>ads</b>\"]"}}
{"id":"adguard-safari-empty-exception","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{},"current":{"accepted":true,"generated":"example.org#@%#//scriptlet('')"}}
{"id":"adguard-safari-empty-exception","index":1,"lane":"static_validation","api_or_adapter":"validate_rule","options":{"target":"adg_ext_chrome","trusted":true},"current":{"valid":false}}
{"id":"adguard-safari-affinity","index":0,"lane":"parser_ast","api_or_adapter":"parse_filter_list+generate_filter_list","options":{},"current":{"children":9}}
{"id":"adguard-safari-affinity","index":1,"lane":"host","api_or_adapter":"plan_safari_filter_list","options":{"preprocessed":true},"current":{"outer_scope":["general"],"inner_scope":["general","privacy"],"extra_close_noop":true,"batch_state_leak":false}}
{"id":"adguard-safari-affinity","index":2,"lane":"browser","api_or_adapter":"none","options":{}}
{"id":"adguard-safari-advanced","index":0,"lane":"parser_ast","api_or_adapter":"parse_filter_list+generate_filter_list","options":{},"current":{"children":5}}
{"id":"adguard-safari-advanced","index":1,"lane":"host","api_or_adapter":"plan_safari_filter_list","options":{"advanced":true,"preprocessed":true},"current":{"retained":["||advanced.example^"]}}
{"id":"adguard-safari-advanced","index":2,"lane":"host","api_or_adapter":"plan_safari_filter_list","options":{"advanced":false,"preprocessed":true},"current":{"retained":["||classic.example^"]}}
{"id":"adguard-safari-advanced","index":3,"lane":"browser","api_or_adapter":"none","options":{}}
{"id":"ubo-exact-catalog","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{},"current":{"accepted":true}}
{"id":"ubo-exact-catalog","index":1,"lane":"static_validation","api_or_adapter":"redirects+scriptlets+validate_rule","options":{"target":"ubo_ext_chrome"},"current":{"redirect":"noop.js","scriptlet":"set-constant.js","valid":true,"redirect_alias":"google-ima3-dai","redirect_canonical":"google-ima-dai.js","redirect_requires_trust":true,"scriptlet_alias":"urlskip.js","scriptlet_canonical":"href-sanitizer.js","trusted_prevent_xhr":false,"redirect_alias_exact":true,"redirect_extensionless":false,"redirect_abp_priority":20,"exception_trust_bypass":true,"badfilter_trust_bypass":true}}
{"id":"ubo-exact-catalog","index":2,"lane":"static_validation","api_or_adapter":"catalog-counts","options":{},"current":{"redirects":51,"scriptlets":100}}
{"id":"ubo-exact-catalog","index":3,"lane":"engine","api_or_adapter":"ubo","options":{}}
{"id":"ubol-exact-catalog","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{},"current":{"accepted":true}}
{"id":"ubol-exact-catalog","index":1,"lane":"static_validation","api_or_adapter":"redirects+scriptlets+validate_rule","options":{"target":"ubo_ext_chrome_mv3"},"current":{"scriptlet":"set-constant.js","valid":true,"redirect_alias":"google-ima3-dai","redirect_canonical":"google-ima-dai.js","redirect_requires_trust":true,"scriptlet_alias":"urlskip.js","scriptlet_canonical":"href-sanitizer.js","trusted_prevent_xhr":false,"redirect_alias_exact":true,"redirect_extensionless":false,"redirect_abp_priority":20,"exception_trust_bypass":true,"badfilter_trust_bypass":true}}
{"id":"ubol-exact-catalog","index":2,"lane":"static_validation","api_or_adapter":"catalog-counts","options":{},"current":{"redirects":51,"scriptlets":100}}
{"id":"ubol-exact-catalog","index":3,"lane":"engine","api_or_adapter":"ubol","options":{}}
{"id":"ubol-gitlink","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule","options":{},"current":{"accepted":true,"kind":"comment"}}
{"id":"ubol-gitlink","index":1,"lane":"engine","api_or_adapter":"gitlink-ledger","options":{},"current":{"child_checkout":"25949b66a46f"}}
{"id":"ubol-gitlink","index":2,"lane":"engine","api_or_adapter":"ubol","options":{}}
{"id":"brave-pair-0-14","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule","options":{},"current":{"accepted":true,"kind":"comment"}}
{"id":"brave-pair-0-14","index":1,"lane":"engine","api_or_adapter":"version-pair-ledger","options":{},"current":{"core_version":"0.14.0","engine_version":"0.14.0"}}
{"id":"brave-pair-0-14","index":2,"lane":"engine","api_or_adapter":"brave","options":{},"current":{"adapter_available":true}}
{"id":"brave-popup-ios","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{},"current":{"accepted":true,"generated":"||admngronline.com^$popup,third-party"}}
{"id":"brave-popup-ios","index":1,"lane":"static_validation","api_or_adapter":"validate_rule","options":{"target":"brave_os_ios"},"current":{"valid":true}}
{"id":"brave-popup-ios","index":2,"lane":"engine","api_or_adapter":"brave-adblock-rust-0.14","options":{},"current":{"accepted":true,"rules":[{"action":"block","url_filter":"^[^:]+:(//)?([^/]+\\.)?admngronline\\.com","load_type":["third-party"],"resource_type":["popup"]}]}}
{"id":"brave-popup-ios","index":3,"lane":"browser","api_or_adapter":"none","options":{}}
{"id":"brave-tag-removed","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{},"current":{"accepted":true,"generated":"ads$tag=reviewed"}}
{"id":"brave-tag-removed","index":1,"lane":"static_validation","api_or_adapter":"validate_rule","options":{"target":"brave_os_linux"},"current":{"valid":false,"error":"UnsupportedPlatform"}}
{"id":"brave-tag-removed","index":2,"lane":"engine","api_or_adapter":"brave","options":{},"current":{"accepted":false,"reason":"syntax-error"}}
{"id":"brave-68-resources","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{},"current":{"accepted":true}}
{"id":"brave-68-resources","index":1,"lane":"static_validation","api_or_adapter":"redirects+scriptlets","options":{"target":"brave_os_linux"},"current":{"redirects":68,"scriptlets":68,"added":["complianz-reject-unblock.js","cookiebot-reject-unblock.js","sirdata-reject-unblock.js","sirdata-reject.js","trustcommander-reject.js"],"removed":[]}}
{"id":"brave-68-resources","index":2,"lane":"conversion","api_or_adapter":"convert_rule","options":{"target":"brave_os_linux"},"current":{"accepted":true}}
{"id":"brave-68-resources","index":3,"lane":"engine","api_or_adapter":"brave","options":{},"current":{"paired_resource_lookup":true}}
{"id":"wblock-script-text-rmnt","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{"parse_ubo_specific_rules":true,"parse_html_filtering_bodies":true},"current":{"accepted":true,"generated":"example.org##^script:has-text(ads)"}}
{"id":"wblock-script-text-rmnt","index":1,"lane":"static_validation","api_or_adapter":"parse_rule+validate_rule","options":{"target":"wblock_ext_safari_macos","direct_scriptlet":"example.org##+js(remove-node-text, script, ads)"},"current":{"direct_scriptlet_valid":true}}
{"id":"wblock-script-text-rmnt","index":2,"lane":"conversion","api_or_adapter":"convert_rule","options":{"target":"wblock_ext_safari_macos"},"current":{"generated":"example.org##+js(remove-node-text, script, ads)"}}
{"id":"wblock-trusted-raw-js","index":0,"lane":"static_validation","api_or_adapter":"validate_rule","options":{"target":"wblock_ext_safari_macos","trusted":false},"current":{"valid":false,"errors":["TrustRequired"]}}
{"id":"wblock-trusted-raw-js","index":1,"lane":"static_validation","api_or_adapter":"validate_rule","options":{"target":"wblock_ext_safari_macos","trusted":true},"current":{"valid":true}}
{"id":"wblock-trusted-raw-js","index":2,"lane":"host","api_or_adapter":"plan_wblock_raw_javascript","options":{"target":"wblock_ext_safari_macos","trusted":true},"current":{"accepted":true,"lane":"host_runtime_handoff","body":"globalThis.ads = false","domains":["example.org"],"exception":false}}
{"id":"wblock-trusted-raw-js","index":3,"lane":"engine","api_or_adapter":"wblock","options":{}}
{"id":"wblock-uri-stage","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule+generate_rule","options":{},"current":{"accepted":true}}
{"id":"wblock-uri-stage","index":1,"lane":"static_validation","api_or_adapter":"validate_rule","options":{"target":"wblock_ext_safari_macos","trusted":true},"current":{"valid":true}}
{"id":"wblock-uri-stage","index":2,"lane":"conversion","api_or_adapter":"convert_rule","options":{"target":"wblock_ext_safari_macos","trusted":true},"current":{"accepted":true}}
{"id":"wblock-uri-stage","index":3,"lane":"engine","api_or_adapter":"wblock","options":{}}
{"id":"wblock-staging-drift","index":0,"lane":"parser_ast","api_or_adapter":"parse_rule","options":{},"current":{"accepted":true,"kind":"comment"}}
{"id":"wblock-staging-drift","index":1,"lane":"static_validation","api_or_adapter":"provenance-ledger","options":{},"current":{"parse_network_blob":"7c7da6ba3242e43404e72ddda177490552906231","cosmetic_blob":"3b91b3cdcdd362a5b61330d725652e1f45cf87da","compile_cosmetic_blob":"d72231d85f5d7f9ec763b5f09f2d42097f9625c3","compile_network_blob":"132ce68c11934bd3be0ac11447ace1289bbe65d3","compile_mod_blob":"d83c4f89139761bfd2387a8d9508e34237505477","redirect_catalog_blob":"e1782228982ebdadf9e18247a96f78ee0992422d"}}
{"id":"wblock-staging-drift","index":2,"lane":"browser","api_or_adapter":"none","options":{}}
"###;

const FIXTURE_CONTRACTS: &[(&str, &str)] = &[
    (
        "adg-html-adg-length",
        "example.com$$script[tag-content=\"text\"][min-length=\"100000\"][max-length=\"360000\"]",
    ),
    ("adg-html-ubo-min", "example.com$$div[min-length=\" 0005\"]"),
    (
        "adg-html-ubo-max-drop",
        "example.com$$div > [max-length=\"100\"]",
    ),
    (
        "adg-html-lossy-tag",
        "example.com$$div[tag-content=\"<b>ads</b>\"]",
    ),
    (
        "adguard-safari-empty-exception",
        "example.org#@%#//scriptlet('')",
    ),
    (
        "adguard-safari-affinity",
        "!#safari_cb_affinity(general)\nexample.org##.outer\n!#safari_cb_affinity(general,privacy)\nexample.org##.inner\n!#safari_cb_affinity\n!#safari_cb_affinity\n!#safari_cb_affinity\n!#safari_cb_affinity(other)\nother.org##.ad",
    ),
    (
        "adguard-safari-advanced",
        "!#safari_advanced\n||advanced.example^\n!#safari_advanced(false)\n||classic.example^\n!#safari_advanced",
    ),
    (
        "ubo-exact-catalog",
        "example.org##+js(set-constant.js, ads, true)",
    ),
    (
        "ubol-exact-catalog",
        "example.org##+js(set-constant.js, ads, true)",
    ),
    ("ubol-gitlink", "! uBOL child provenance ledger"),
    ("brave-pair-0-14", "! Brave 0.14 pair provenance ledger"),
    ("brave-popup-ios", "||admngronline.com^$popup,third-party"),
    ("brave-tag-removed", "ads$tag=reviewed"),
    (
        "brave-68-resources",
        "example.org##+js(complianz-reject-unblock.js)",
    ),
    (
        "wblock-script-text-rmnt",
        "example.org##^script:has-text(ads)",
    ),
    (
        "wblock-trusted-raw-js",
        "example.org#%#globalThis.ads = false",
    ),
    (
        "wblock-uri-stage",
        "/^https:\\/\\/example\\.org\\/(.*)/$uritransform=//https:\\/\\/target\\.example\\/$1/",
    ),
    (
        "wblock-staging-drift",
        "! wBlock committed-HEAD staging ledger",
    ),
];

fn json_string(input: &str) -> String {
    let mut output = String::with_capacity(input.len() + 2);
    output.push('"');
    for character in input.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character < '\u{20}' => {
                output.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => output.push(character),
        }
    }
    output.push('"');
    output
}

#[derive(Clone, Copy)]
struct FixtureCheck<'a> {
    fixture_id: &'a str,
    index: usize,
    lane: &'a str,
    api: &'a str,
    serialized: &'a str,
    options: &'a str,
    current: Option<&'a str>,
}

impl FixtureCheck<'_> {
    fn label(self) -> String {
        format!(
            "fixture {} check {} ({})",
            self.fixture_id, self.index, self.lane
        )
    }

    fn assert_current(self, expected: &str) {
        assert_eq!(
            self.current,
            Some(expected),
            "{} current-result metadata",
            self.label()
        );
    }

    fn assert_options(self, expected: &str) {
        assert_eq!(self.options, expected, "{} options metadata", self.label());
    }

    fn assert_api(self, expected: &str) {
        assert_eq!(self.api, expected, "{} API metadata", self.label());
    }
}

fn fixture_input(id: &str) -> &'static str {
    let input = FIXTURE_CONTRACTS
        .iter()
        .find_map(|(candidate, input)| (*candidate == id).then_some(*input))
        .unwrap_or_else(|| panic!("missing fixture contract for {id}"));
    let id_marker = format!("\"id\":\"{id}\"");
    let row = FIXTURE
        .lines()
        .find(|line| line.contains(&id_marker))
        .unwrap_or_else(|| panic!("missing fixture row for {id}"));
    let input_marker = format!("\"input\":{}", json_string(input));
    assert!(
        row.contains(&input_marker),
        "fixture {id} input differs from its Rust contract"
    );
    input
}

fn fixture_check(id: &'static str, index: usize, lane: &'static str) -> FixtureCheck<'static> {
    let prefix = format!(
        "{{\"id\":\"{}\",\"index\":{index},\"lane\":\"{lane}\",",
        json_string(id).trim_matches('"')
    );
    let serialized = CHECK_CONTRACTS
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("missing fixture check contract {id}#{index} ({lane})"));
    let body = serialized
        .strip_suffix('}')
        .unwrap_or_else(|| panic!("invalid fixture check contract {}", serialized));
    let (metadata, current) = match body.split_once(",\"current\":") {
        Some((metadata, current)) => (metadata, Some(current)),
        None => (body, None),
    };
    let options = metadata
        .split_once(",\"options\":")
        .map(|(_, options)| options)
        .unwrap_or_else(|| panic!("invalid fixture check options {id}#{index}"));
    let fixture_metadata = metadata
        .split_once(&format!(",\"lane\":\"{lane}\","))
        .unwrap_or_else(|| panic!("invalid fixture check metadata {id}#{index}"))
        .1;
    let api = fixture_metadata
        .strip_prefix("\"api_or_adapter\":\"")
        .and_then(|rest| rest.split_once('"'))
        .map(|(api, _)| api)
        .unwrap_or_else(|| panic!("invalid fixture check API {id}#{index}"));
    let fixture_marker = format!("{{\"lane\":\"{lane}\",{}", fixture_metadata);
    let row = FIXTURE
        .lines()
        .find(|line| line.contains(&format!("\"id\":\"{id}\"")))
        .unwrap_or_else(|| panic!("missing fixture row for {id}"));
    assert!(
        row.contains(&fixture_marker),
        "fixture {id} check {index} ({lane}) metadata drifted"
    );
    if let Some(current) = current {
        assert!(
            row.contains(&format!(
                "{fixture_marker},\"expected\":{{\"current\":{current}"
            )),
            "fixture {id} check {index} ({lane}) current result drifted"
        );
    }
    FixtureCheck {
        fixture_id: id,
        index,
        lane,
        api,
        serialized,
        options,
        current,
    }
}

fn parse(check: FixtureCheck<'_>) -> adblock_ast::nodes::Rule {
    let input = fixture_input(check.fixture_id);
    parse_rule(input, &ParserOptions::default())
        .unwrap_or_else(|error| panic!("{} parser failed for {input:?}: {error:?}", check.label()))
}

fn structured_options() -> ParserOptions {
    ParserOptions {
        parse_html_filtering_bodies: true,
        ..ParserOptions::default()
    }
}

fn parse_structured(input: &str) -> adblock_ast::nodes::Rule {
    parse_rule(input, &structured_options()).expect(input)
}

fn generated(rule: &adblock_ast::nodes::Rule) -> String {
    generate_rule(rule).expect("generated rule")
}

#[test]
fn every_fixture_id_has_a_rust_contract_case() {
    assert_eq!(
        FIXTURE.matches("\"schema\":1").count(),
        FIXTURE_CONTRACTS.len()
    );
    assert_eq!(FIXTURE.matches("\"id\":").count(), FIXTURE_CONTRACTS.len());
    for (id, input) in FIXTURE_CONTRACTS {
        let marker = format!("\"id\":\"{id}\"");
        assert_eq!(
            FIXTURE.matches(&marker).count(),
            1,
            "fixture {id} must occur exactly once"
        );
        assert_eq!(fixture_input(id), *input);
    }
    for line in CHECK_CONTRACTS
        .lines()
        .filter(|line| !line.trim().is_empty())
    {
        let id = line
            .strip_prefix("{\"id\":\"")
            .and_then(|line| line.split_once('"'))
            .map(|(id, _)| id)
            .unwrap_or_else(|| panic!("invalid check contract {line}"));
        let index = line
            .split_once(",\"index\":")
            .and_then(|(_, rest)| rest.split_once(','))
            .and_then(|(index, _)| index.parse::<usize>().ok())
            .unwrap_or_else(|| panic!("invalid check index {line}"));
        let lane = line
            .split_once("\"lane\":\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(lane, _)| lane)
            .unwrap_or_else(|| panic!("invalid check lane {line}"));
        assert_eq!(fixture_check(id, index, lane).serialized, line);
    }
}

#[test]
fn adguard_html_special_attributes_match_committed_head_conversion() {
    for (id, target, output) in [
        (
            "adg-html-adg-length",
            SpecificPlatform::AdgExtChrome,
            "example.com$$script:contains(text):contains(/^(?=.{100000,360000}$).*/s)",
        ),
        (
            "adg-html-ubo-min",
            SpecificPlatform::UboExtChrome,
            "example.com##^div:min-text-length(5)",
        ),
    ] {
        let parser = fixture_check(id, 0, "parser_ast");
        parser.assert_api("parse_rule+generate_rule");
        parser.assert_options(r#"{"parse_html_filtering_bodies":true}"#);
        let input = fixture_input(id);
        let rule = parse_structured(input);
        assert_eq!(
            generated(&rule),
            input,
            "{} generated parser output",
            parser.label()
        );
        if id == "adg-html-adg-length" {
            parser.assert_current(&format!(
                "{{\"accepted\":true,\"generated\":{}}}",
                json_string(input)
            ));
        } else {
            parser.assert_current(r#"{"accepted":true}"#);
        }
        let conversion = fixture_check(id, 1, "conversion");
        conversion.assert_api("convert_rule");
        conversion.assert_options(&format!("{{\"target\":\"{}\"}}", target.as_str()));
        let result = convert_rule(&rule, &ConversionOptions::new(target))
            .unwrap_or_else(|error| panic!("{}: {error:?}", conversion.label()));
        assert!(result.converted, "{}", conversion.label());
        assert_eq!(
            generated(&result.rules[0]),
            output,
            "{} generated conversion",
            conversion.label()
        );
        conversion.assert_current(&format!("{{\"generated\":{}}}", json_string(output)));
    }

    let id = "adg-html-ubo-max-drop";
    let conversion = fixture_check(id, 1, "conversion");
    conversion.assert_api("convert_rule");
    conversion.assert_options(r#"{"target":"ubo_ext_chrome"}"#);
    let error = convert_rule(
        &parse_structured(fixture_input(id)),
        &ConversionOptions::new(SpecificPlatform::UboExtChrome),
    )
    .expect_err("uBlock must not broaden a maximum-length constraint");
    assert_eq!(error.kind(), ConversionErrorKind::UnsupportedSyntax);
    conversion.assert_current(r#"{"accepted":false,"error":"UnsupportedSyntax"}"#);

    let id = "adg-html-lossy-tag";
    let parser = fixture_check(id, 0, "parser_ast");
    parser.assert_api("parse_rule+generate_rule");
    parser.assert_options(r#"{"parse_html_filtering_bodies":false}"#);
    let input = fixture_input(id);
    let options = ParserOptions {
        parse_html_filtering_bodies: false,
        ..ParserOptions::default()
    };
    let rule = parse_rule(input, &options)
        .unwrap_or_else(|error| panic!("{} parse: {error:?}", parser.label()));
    assert_eq!(generated(&rule), input, "{}", parser.label());
    parser.assert_current(&format!(
        "{{\"accepted\":true,\"generated\":{}}}",
        json_string(input)
    ));
    let conversion = fixture_check(id, 1, "conversion");
    let result = convert_rule(
        &rule,
        &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
    )
    .unwrap_or_else(|error| panic!("{} conversion: {error:?}", conversion.label()));
    conversion.assert_api("convert_rule");
    assert!(!result.converted, "{}", conversion.label());
    assert_eq!(generated(&result.rules[0]), input, "{}", conversion.label());
    conversion.assert_options(r#"{"target":"adg_ext_chrome","parse_html_filtering_bodies":false}"#);
    conversion.assert_current(&format!(
        "{{\"accepted\":true,\"converted\":false,\"generated\":{}}}",
        json_string(input)
    ));
}

#[test]
fn adguard_empty_scriptlet_and_safari_ledger_inputs_use_public_pipelines() {
    let id = "adguard-safari-empty-exception";
    let parser = fixture_check(id, 0, "parser_ast");
    parser.assert_api("parse_rule+generate_rule");
    parser.assert_options(r#"{}"#);
    let input = fixture_input(id);
    let rule = parse(parser);
    assert_eq!(generated(&rule), input, "{}", parser.label());
    parser.assert_current(&format!(
        "{{\"accepted\":true,\"generated\":{}}}",
        json_string(input)
    ));
    let validation = fixture_check(id, 1, "static_validation");
    validation.assert_api("validate_rule");
    validation.assert_options(r#"{"target":"adg_ext_chrome","trusted":true}"#);
    let current = validate_rule(
        &rule,
        &ValidationOptions::new(SpecificPlatform::AdgExtChrome)
            .with_filter_list_trusted(true)
            .with_trusted_resource_eligible(true),
    );
    assert!(
        !current.is_valid(),
        "{} quoted empty name is a semantic xfail",
        validation.label()
    );
    validation.assert_current(r#"{"valid":false}"#);

    for (id, children) in [
        ("adguard-safari-affinity", 9),
        ("adguard-safari-advanced", 5),
    ] {
        let check = fixture_check(id, 0, "parser_ast");
        check.assert_api("parse_filter_list+generate_filter_list");
        check.assert_options(r#"{}"#);
        let input = fixture_input(id);
        let list = parse_filter_list(input, &ParserOptions::default())
            .unwrap_or_else(|error| panic!("{} parse: {error:?}", check.label()));
        assert_eq!(list.children.len(), children, "{}", check.label());
        assert_eq!(
            generate_filter_list(&list).expect(id),
            input,
            "{}",
            check.label()
        );
        check.assert_current(&format!("{{\"children\":{children}}}"));
    }
}

fn assert_ubo_representative_support(id: &'static str, target: SpecificPlatform) {
    let parser = fixture_check(id, 0, "parser_ast");
    parser.assert_api("parse_rule+generate_rule");
    parser.assert_options(r#"{}"#);
    let scriptlet = parse(parser);
    parser.assert_current(r#"{"accepted":true}"#);
    let validation = fixture_check(id, 1, "static_validation");
    validation.assert_api("redirects+scriptlets+validate_rule");
    validation.assert_options(&format!("{{\"target\":\"{}\"}}", target.as_str()));
    assert!(
        validate_rule(&scriptlet, &ValidationOptions::new(target)).is_valid(),
        "{} scriptlet validation on {target:?}",
        validation.label()
    );
    let redirect = parse_rule("||example.org^$redirect=noop.js", &ParserOptions::default())
        .unwrap_or_else(|error| panic!("{} redirect parse: {error:?}", validation.label()));
    assert!(
        validate_rule(&redirect, &ValidationOptions::new(target)).is_valid(),
        "{} redirect validation on {target:?}",
        validation.label()
    );
    assert!(
        scriptlets().single("set-constant.js", target).is_some(),
        "{} scriptlet catalog",
        validation.label()
    );
    assert!(
        redirects().single("noop.js", target).is_some(),
        "{} redirect catalog",
        validation.label()
    );
    assert_eq!(
        redirects().all_for_platform(target).len(),
        51,
        "{} committed redirect catalog",
        validation.label()
    );
    assert_eq!(
        scriptlets().all_for_platform(target).len(),
        100,
        "{} committed scriptlet catalog",
        validation.label()
    );
    let redirect_alias = redirects()
        .single("google-ima3-dai", target)
        .expect("exact redirect alias");
    assert_eq!(redirect_alias.metadata.name, "google-ima-dai.js");
    assert!(redirect_alias.requires_trust);
    let scriptlet_alias = scriptlets()
        .single("urlskip.js", target)
        .expect("exact scriptlet alias");
    assert_eq!(scriptlet_alias.metadata.name, "href-sanitizer.js");
    assert!(
        !scriptlets()
            .single("trusted-prevent-xhr", target)
            .expect("non-trusted exact registration")
            .requires_trust
    );
    let current = if target == SpecificPlatform::UboExtChrome {
        r#"{"redirect":"noop.js","scriptlet":"set-constant.js","valid":true,"redirect_alias":"google-ima3-dai","redirect_canonical":"google-ima-dai.js","redirect_requires_trust":true,"scriptlet_alias":"urlskip.js","scriptlet_canonical":"href-sanitizer.js","trusted_prevent_xhr":false,"redirect_alias_exact":true,"redirect_extensionless":false,"redirect_abp_priority":20,"exception_trust_bypass":true,"badfilter_trust_bypass":true}"#
    } else {
        r#"{"scriptlet":"set-constant.js","valid":true,"redirect_alias":"google-ima3-dai","redirect_canonical":"google-ima-dai.js","redirect_requires_trust":true,"scriptlet_alias":"urlskip.js","scriptlet_canonical":"href-sanitizer.js","trusted_prevent_xhr":false,"redirect_alias_exact":true,"redirect_extensionless":false,"redirect_abp_priority":20,"exception_trust_bypass":true,"badfilter_trust_bypass":true}"#
    };
    validation.assert_current(current);
}

#[test]
fn ubo_catalog_fixtures_separate_representative_support_from_head_counts() {
    assert_ubo_representative_support("ubo-exact-catalog", SpecificPlatform::UboExtChrome);
    assert_ubo_representative_support("ubol-exact-catalog", SpecificPlatform::UboExtChromeMv3);

    let gitlink_id = "ubol-gitlink";
    let gitlink_parser = fixture_check(gitlink_id, 0, "parser_ast");
    gitlink_parser.assert_api("parse_rule");
    gitlink_parser.assert_options(r#"{}"#);
    let ledger_input = fixture_input(gitlink_id);
    let ledger = parse(gitlink_parser);
    assert_eq!(
        generated(&ledger),
        ledger_input,
        "{}",
        gitlink_parser.label()
    );
    gitlink_parser.assert_current(r#"{"accepted":true,"kind":"comment"}"#);

    for target in [
        SpecificPlatform::UboExtChrome,
        SpecificPlatform::UboExtChromeMv3,
    ] {
        for name in [
            "transcend-reject.js",
            "fundingchoices-reject.js",
            "google-ima-dai.js",
        ] {
            assert!(redirects().single(name, target).is_some(), "{name}");
        }
        let unknown_contract = scriptlets()
            .single("trusted-create-html.js", target)
            .expect("committed uBO scriptlet");
        assert!(!unknown_contract.parameters_known);
        assert!(unknown_contract.parameters.is_empty());
        assert!(unknown_contract.requires_trust);
        let known_contract = scriptlets()
            .single("set-constant.js", target)
            .expect("existing uBO semantic contract");
        assert!(known_contract.parameters_known);
        assert!(!known_contract.parameters.is_empty());
        let trusted = ValidationOptions::new(target)
            .with_filter_list_trusted(true)
            .with_trusted_resource_eligible(true);
        let unknown = parse_rule(
            "example.org##+js(trusted-create-html.js, arbitrary, extra, arguments)",
            &ParserOptions::default(),
        )
        .expect("new committed scriptlet parses");
        assert!(
            validate_rule(&unknown, &trusted).is_valid(),
            "unknown arguments must remain opaque for trusted-create-html.js on {target:?}"
        );
        let known = parse_rule(
            "example.org##+js(set-constant.js)",
            &ParserOptions::default(),
        )
        .expect("known committed scriptlet parses");
        assert!(
            validate_rule(&known, &ValidationOptions::new(target))
                .errors
                .iter()
                .any(|error| error.kind() == ValidationErrorKind::InvalidValue),
            "known set-constant.js parameter semantics must remain validated on {target:?}"
        );
        assert!(
            validate_rule(
                &parse_rule(
                    "example.org#@#+js(prevent-clipboard-write)",
                    &ParserOptions::default(),
                )
                .expect("scriptlet exception parses"),
                &ValidationOptions::new(target),
            )
            .is_valid()
        );
        let badfilter = validate_rule(
            &parse_rule(
                "||example.org^$script,redirect=google-ima3-dai,badfilter",
                &ParserOptions::default(),
            )
            .expect("redirect badfilter parses"),
            &ValidationOptions::new(target),
        );
        assert!(
            badfilter
                .errors
                .iter()
                .all(|e| e.kind() != ValidationErrorKind::TrustRequired),
            "{target:?}: {:?}",
            badfilter.errors
        );
        let redirected = convert_rule(
            &parse_rule(
                "||example.org^$redirect=google-ima3-dai",
                &ParserOptions::default(),
            )
            .expect("redirect alias parses"),
            &ConversionOptions::new(target)
                .with_filter_list_trusted(true)
                .with_trusted_resource_eligible(true),
        )
        .expect("committed uBO redirect alias converts");
        assert_eq!(
            generated(&redirected.rules[0]),
            "||example.org^$redirect=google-ima-dai.js",
            "{target:?} canonical redirect output"
        );
    }
}

#[test]
fn brave_head_modifier_facts_now_match_static_results() {
    let pair = fixture_check("brave-pair-0-14", 0, "parser_ast");
    pair.assert_api("parse_rule");
    pair.assert_options(r#"{}"#);
    let pair_input = fixture_input(pair.fixture_id);
    assert_eq!(generated(&parse(pair)), pair_input, "{}", pair.label());
    pair.assert_current(r#"{"accepted":true,"kind":"comment"}"#);

    let popup_id = "brave-popup-ios";
    let popup_parser = fixture_check(popup_id, 0, "parser_ast");
    popup_parser.assert_api("parse_rule+generate_rule");
    popup_parser.assert_options(r#"{}"#);
    let popup = parse(popup_parser);
    assert_eq!(
        generated(&popup),
        fixture_input(popup_id),
        "{}",
        popup_parser.label()
    );
    popup_parser.assert_current(&format!(
        "{{\"accepted\":true,\"generated\":{}}}",
        json_string(fixture_input(popup_id))
    ));
    let popup_validation = fixture_check(popup_id, 1, "static_validation");
    popup_validation.assert_api("validate_rule");
    popup_validation.assert_options(r#"{"target":"brave_os_ios"}"#);
    assert!(
        validate_rule(
            &popup,
            &ValidationOptions::new(SpecificPlatform::BraveOsIos)
        )
        .is_valid(),
        "{} popup is admitted at committed Brave HEAD",
        popup_validation.label()
    );
    popup_validation.assert_current(r#"{"valid":true}"#);

    let tag_id = "brave-tag-removed";
    let tag_parser = fixture_check(tag_id, 0, "parser_ast");
    tag_parser.assert_api("parse_rule+generate_rule");
    tag_parser.assert_options(r#"{}"#);
    let tagged = parse(tag_parser);
    assert_eq!(
        generated(&tagged),
        fixture_input(tag_id),
        "{}",
        tag_parser.label()
    );
    tag_parser.assert_current(&format!(
        "{{\"accepted\":true,\"generated\":{}}}",
        json_string(fixture_input(tag_id))
    ));
    let tag_validation = fixture_check(tag_id, 1, "static_validation");
    tag_validation.assert_api("validate_rule");
    tag_validation.assert_options(r#"{"target":"brave_os_linux"}"#);
    let tag_result = validate_rule(
        &tagged,
        &ValidationOptions::new(SpecificPlatform::BraveOsLinux),
    );
    assert!(
        !tag_result.is_valid(),
        "{} committed Brave HEAD removed tag",
        tag_validation.label()
    );
    assert!(
        tag_result
            .errors
            .iter()
            .any(|error| { error.kind() == ValidationErrorKind::UnsupportedPlatform }),
        "{} Brave tag rejection: {:?}",
        tag_validation.label(),
        tag_result.errors
    );
    tag_validation.assert_current(r#"{"valid":false,"error":"UnsupportedPlatform"}"#);
    assert!(
        !PlatformRegistry::builtins()
            .concrete_support(
                Platform::from(SpecificPlatform::BraveOsLinux),
                adblock_ast::compatibility_tables::SyntaxFeature::network_modifier("tag"),
            )
            .is_ok_and(|support| support.is_supported()),
        "{} Brave tag support was removed",
        tag_validation.label()
    );
}

#[test]
fn brave_head_resource_delta_is_exact_and_defined() {
    let id = "brave-68-resources";
    let parser = fixture_check(id, 0, "parser_ast");
    parser.assert_api("parse_rule+generate_rule");
    parser.assert_options(r#"{}"#);
    let target = SpecificPlatform::BraveOsLinux;
    let catalog = fixture_check(id, 1, "static_validation");
    catalog.assert_api("redirects+scriptlets");
    catalog.assert_options(r#"{"target":"brave_os_linux"}"#);
    assert_eq!(
        redirects().all_for_platform(target).len(),
        68,
        "{}",
        catalog.label()
    );
    assert_eq!(
        scriptlets().all_for_platform(target).len(),
        68,
        "{}",
        catalog.label()
    );
    let added = [
        "complianz-reject-unblock.js",
        "cookiebot-reject-unblock.js",
        "sirdata-reject-unblock.js",
        "sirdata-reject.js",
        "trustcommander-reject.js",
    ];
    for name in added {
        assert!(
            redirects().single(name, target).is_some(),
            "{} redirect delta {name}",
            catalog.label()
        );
        assert!(
            scriptlets().single(name, target).is_some(),
            "{} scriptlet delta {name}",
            catalog.label()
        );
    }

    let source = parse(parser);
    parser.assert_current(r#"{"accepted":true}"#);
    catalog.assert_current(
        r#"{"redirects":68,"scriptlets":68,"added":["complianz-reject-unblock.js","cookiebot-reject-unblock.js","sirdata-reject-unblock.js","sirdata-reject.js","trustcommander-reject.js"],"removed":[]}"#,
    );
    let conversion = fixture_check(id, 2, "conversion");
    conversion.assert_api("convert_rule");
    conversion.assert_options(r#"{"target":"brave_os_linux"}"#);
    let converted = convert_rule(&source, &ConversionOptions::new(target))
        .unwrap_or_else(|error| panic!("{} conversion: {error:?}", conversion.label()));
    assert_eq!(
        generated(&converted.rules[0]),
        fixture_input(id),
        "{}",
        conversion.label()
    );
    conversion.assert_current(r#"{"accepted":true}"#);
    assert!(
        redirects().single("brave-fix.js", target).is_some(),
        "{} existing redirect",
        catalog.label()
    );
    assert!(
        scriptlets().single("brave-fix.js", target).is_some(),
        "{} existing scriptlet",
        catalog.label()
    );
    assert!(
        PlatformRegistry::builtins()
            .concrete_support(
                Platform::from(target),
                adblock_ast::compatibility_tables::SyntaxFeature::redirect(added[0]),
            )
            .is_ok_and(|support| support.is_supported()),
        "{} Brave resource support",
        catalog.label()
    );
}

#[test]
fn wblock_html_text_lowering_matches_committed_head_conversion() {
    let id = "wblock-script-text-rmnt";
    let parser = fixture_check(id, 0, "parser_ast");
    parser.assert_api("parse_rule+generate_rule");
    parser
        .assert_options(r#"{"parse_ubo_specific_rules":true,"parse_html_filtering_bodies":true}"#);
    let html = fixture_input(id);
    let html_rule = parse_structured(html);
    assert_eq!(generated(&html_rule), html, "{}", parser.label());
    parser.assert_current(&format!(
        "{{\"accepted\":true,\"generated\":{}}}",
        json_string(html)
    ));
    let conversion = fixture_check(id, 2, "conversion");
    conversion.assert_api("convert_rule");
    conversion.assert_options(r#"{"target":"wblock_ext_safari_macos"}"#);
    let converted = convert_rule(
        &html_rule,
        &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos),
    )
    .unwrap_or_else(|error| panic!("{} conversion: {error:?}", conversion.label()));
    assert!(converted.converted, "{}", conversion.label());
    let output = "example.org##+js(remove-node-text, script, ads)";
    assert_eq!(
        generated(&converted.rules[0]),
        output,
        "{} generated conversion",
        conversion.label()
    );
    conversion.assert_current(&format!("{{\"generated\":{}}}", json_string(output)));

    let validation = fixture_check(id, 1, "static_validation");
    validation.assert_api("parse_rule+validate_rule");
    validation.assert_options(
        r#"{"target":"wblock_ext_safari_macos","direct_scriptlet":"example.org##+js(remove-node-text, script, ads)"}"#,
    );
    let direct = parse_rule(
        "example.org##+js(remove-node-text, script, ads)",
        &ParserOptions::default(),
    )
    .unwrap_or_else(|error| panic!("{} direct scriptlet parse: {error:?}", validation.label()));
    assert!(
        validate_rule(
            &direct,
            &ValidationOptions::new(SpecificPlatform::WblockExtSafariMacos)
        )
        .is_valid(),
        "{} direct scriptlet validation",
        validation.label()
    );
    assert!(
        generated(&direct).contains("remove-node-text"),
        "{}",
        validation.label()
    );
    validation.assert_current(r#"{"direct_scriptlet_valid":true}"#);
}

#[test]
fn wblock_raw_javascript_keeps_trust_and_text_conversion_boundaries() {
    let id = "wblock-trusted-raw-js";
    let target = SpecificPlatform::WblockExtSafariMacos;
    let untrusted_check = fixture_check(id, 0, "static_validation");
    untrusted_check.assert_api("validate_rule");
    untrusted_check.assert_options(r#"{"target":"wblock_ext_safari_macos","trusted":false}"#);
    let input = fixture_input(id);
    let rule = parse_rule(input, &ParserOptions::default()).unwrap_or_else(|error| {
        panic!(
            "{} raw JavaScript parse: {error:?}",
            untrusted_check.label()
        )
    });
    let untrusted = validate_rule(&rule, &ValidationOptions::new(target));
    assert!(
        !untrusted.is_valid(),
        "{} should require trusted list provenance",
        untrusted_check.label()
    );
    assert_eq!(
        untrusted
            .errors
            .iter()
            .map(|error| error.kind())
            .collect::<Vec<_>>(),
        [ValidationErrorKind::TrustRequired],
        "{} trust diagnostics",
        untrusted_check.label()
    );
    untrusted_check.assert_current(r#"{"valid":false,"errors":["TrustRequired"]}"#);
    let trusted_check = fixture_check(id, 1, "static_validation");
    trusted_check.assert_api("validate_rule");
    trusted_check.assert_options(r#"{"target":"wblock_ext_safari_macos","trusted":true}"#);
    let trusted = ValidationOptions::new(target).with_filter_list_trusted(true);
    assert!(
        validate_rule(&rule, &trusted).is_valid(),
        "{} trusted validation",
        trusted_check.label()
    );
    trusted_check.assert_current(r#"{"valid":true}"#);

    let conversion = fixture_check(id, 2, "host");
    conversion.assert_api("plan_wblock_raw_javascript");
    conversion.assert_options(r#"{"target":"wblock_ext_safari_macos","trusted":true}"#);
    let handoff = plan_wblock_raw_javascript(
        &rule,
        &ConversionOptions::new(target).with_filter_list_trusted(true),
    )
    .expect("trusted raw JavaScript has an admitted host handoff");
    assert_eq!(
        handoff.body.value,
        "globalThis.ads = false",
        "{}",
        conversion.label()
    );
    assert_eq!(handoff.domains.children.len(), 1);
    assert!(!handoff.exception);
    assert_eq!(handoff.source_rule, rule);
    conversion.assert_current(
        r#"{"accepted":true,"lane":"host_runtime_handoff","body":"globalThis.ads = false","domains":["example.org"],"exception":false}"#,
    );
}

#[test]
fn wblock_uri_transform_and_staging_are_static_ledger_contracts() {
    let uri_id = "wblock-uri-stage";
    let parser = fixture_check(uri_id, 0, "parser_ast");
    parser.assert_api("parse_rule+generate_rule");
    parser.assert_options(r#"{}"#);
    let target = SpecificPlatform::WblockExtSafariMacos;
    let rule = parse(parser);
    assert!(
        generated(&rule).contains("$uritransform="),
        "{}",
        parser.label()
    );
    parser.assert_current(r#"{"accepted":true}"#);
    let validation = fixture_check(uri_id, 1, "static_validation");
    validation.assert_api("validate_rule");
    validation.assert_options(r#"{"target":"wblock_ext_safari_macos","trusted":true}"#);
    let trusted = ValidationOptions::new(target).with_filter_list_trusted(true);
    assert!(
        validate_rule(&rule, &trusted).is_valid(),
        "{}",
        validation.label()
    );
    validation.assert_current(r#"{"valid":true}"#);
    let conversion = fixture_check(uri_id, 2, "conversion");
    conversion.assert_api("convert_rule");
    conversion.assert_options(r#"{"target":"wblock_ext_safari_macos","trusted":true}"#);
    let converted = convert_rule(
        &rule,
        &ConversionOptions::new(target).with_filter_list_trusted(true),
    )
    .unwrap_or_else(|error| panic!("{} conversion: {error:?}", conversion.label()));
    assert_eq!(
        generated(&converted.rules[0]),
        fixture_input(uri_id),
        "{}",
        conversion.label()
    );
    conversion.assert_current(r#"{"accepted":true}"#);

    let staging_id = "wblock-staging-drift";
    let staging_parser = fixture_check(staging_id, 0, "parser_ast");
    staging_parser.assert_api("parse_rule");
    staging_parser.assert_options(r#"{}"#);
    let staging_input = fixture_input(staging_id);
    assert_eq!(
        generated(&parse(staging_parser)),
        staging_input,
        "{}",
        staging_parser.label()
    );
    staging_parser.assert_current(r#"{"accepted":true,"kind":"comment"}"#);
    let staging_ledger = fixture_check(staging_id, 1, "static_validation");
    staging_ledger.assert_api("provenance-ledger");
    staging_ledger.assert_options(r#"{}"#);
    assert!(
        staging_ledger.current.is_some(),
        "{} provenance blobs must be present",
        staging_ledger.label()
    );
}

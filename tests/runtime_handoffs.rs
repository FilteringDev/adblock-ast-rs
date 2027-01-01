use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::converter::{ConversionOptions, convert_filter_list, convert_rule};
use adblock_ast::errors::ConversionErrorKind;
use adblock_ast::generator::generate_filter_list;
use adblock_ast::parser::{ParserOptions, parse_filter_list, parse_rule};
use adblock_ast::runtime_handoff::{
    RuntimeHandoffErrorKind, SafariAffinityScope, SafariContentBlocker, SafariListPlanOptions,
    SafariRuleLane, WblockRawJavaScriptHandoff, plan_safari_filter_list,
    plan_wblock_raw_javascript,
};
use adblock_ast::validator::{ValidationOptions, validate_rule};

fn list(input: &str) -> adblock_ast::nodes::FilterList {
    parse_filter_list(input, &ParserOptions::default()).expect("filter list parses")
}

fn rule(input: &str) -> adblock_ast::nodes::Rule {
    parse_rule(input, &ParserOptions::default()).expect("rule parses")
}

fn safari_options() -> SafariListPlanOptions {
    SafariListPlanOptions::default().with_filter_list_preprocessed(true)
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn wblock_raw_javascript_handoff_retains_exact_owned_source_facts() {
    assert_send_sync::<WblockRawJavaScriptHandoff>();
    let input = "example.org,~ignored.example#%#globalThis.ads = false;";
    let source = rule(input);
    let options = ConversionOptions::new(SpecificPlatform::WblockExtSafariVisionos)
        .with_filter_list_trusted(true);

    let handoff = plan_wblock_raw_javascript(&source, &options).expect("trusted host handoff");
    assert_eq!(handoff.target, SpecificPlatform::WblockExtSafariVisionos);
    assert_eq!(handoff.body(), "globalThis.ads = false;");
    assert_eq!(handoff.body.raw.as_deref(), Some("globalThis.ads = false;"));
    assert_eq!(handoff.domains.children.len(), 2);
    assert_eq!(handoff.domains.children[0].value.value, "example.org");
    assert!(!handoff.domains.children[0].exception);
    assert_eq!(handoff.domains.children[1].value.value, "ignored.example");
    assert!(handoff.domains.children[1].exception);
    assert!(!handoff.exception);
    assert_eq!(handoff.source_rule, source);
    assert_eq!(handoff.source_rule(), &source);

    let generated = convert_rule(&source, &options).expect_err("no fake uBO conversion");
    assert_eq!(generated.kind(), ConversionErrorKind::UnsupportedSyntax);
}

#[test]
fn wblock_raw_javascript_uses_exact_list_trust_and_safari_runtime_only() {
    let source = rule("example.org#%#globalThis.ads = false");
    for target in [
        SpecificPlatform::WblockExtSafariMacos,
        SpecificPlatform::WblockExtSafariIos,
        SpecificPlatform::WblockExtSafariIpados,
        SpecificPlatform::WblockExtSafariVisionos,
    ] {
        let list_only = ConversionOptions::new(target).with_filter_list_trusted(true);
        assert!(
            plan_wblock_raw_javascript(&source, &list_only).is_ok(),
            "{target:?}"
        );
        assert!(
            validate_rule(
                &source,
                &ValidationOptions::new(target).with_filter_list_trusted(true),
            )
            .is_valid(),
            "{target:?} requires no resource eligibility for raw JavaScript"
        );
        let resource_only = ConversionOptions::new(target).with_trusted_resource_eligible(true);
        assert_eq!(
            plan_wblock_raw_javascript(&source, &resource_only)
                .expect_err("trusted resource is not list provenance")
                .kind(),
            RuntimeHandoffErrorKind::TrustRequired,
            "{target:?}"
        );
    }

    for target in [
        SpecificPlatform::WblockCbMacos,
        SpecificPlatform::WblockCbIos,
        SpecificPlatform::WblockCbIpados,
        SpecificPlatform::WblockCbVisionos,
        SpecificPlatform::AdgExtChrome,
    ] {
        let error = plan_wblock_raw_javascript(
            &source,
            &ConversionOptions::new(target).with_filter_list_trusted(true),
        )
        .expect_err("only Safari-extension wBlock targets have a host handoff");
        assert_eq!(
            error.kind(),
            RuntimeHandoffErrorKind::UnsupportedPlatform,
            "{target:?}"
        );
    }

    let exception = rule("example.org#@%#globalThis.ads = true");
    let handoff = plan_wblock_raw_javascript(
        &exception,
        &ConversionOptions::new(SpecificPlatform::WblockExtSafariMacos),
    )
    .expect("non-executing source exception retains its state");
    assert!(handoff.exception);
    assert_eq!(handoff.source_rule, exception);
}

#[test]
fn safari_affinity_planner_preserves_scopes_comments_and_source_order() {
    let input = "!#safari_cb_affinity(general)\n\
example.org##.outer\n\
!#safari_cb_affinity(general,privacy)\n\
example.org##.inner\n\
!#safari_cb_affinity\n\
!#safari_cb_affinity\n\
!#safari_cb_affinity\n\
!#safari_cb_affinity(other)\n\
other.org##.ad";
    let source = list(input);
    let before = source.clone();
    let plan = plan_safari_filter_list(&source, &safari_options()).expect("affinity plan");

    assert_eq!(
        source, before,
        "planner must not mutate or consume AST state"
    );
    assert_eq!(plan.rules.len(), 3);
    assert_eq!(
        plan.rules
            .iter()
            .map(|rule| rule.source_index)
            .collect::<Vec<_>>(),
        [1, 3, 8]
    );
    assert_eq!(
        plan.rules[0].affinity,
        SafariAffinityScope::Slots(vec![SafariContentBlocker::General])
    );
    assert_eq!(
        plan.rules[1].affinity,
        SafariAffinityScope::Slots(vec![
            SafariContentBlocker::General,
            SafariContentBlocker::Privacy
        ])
    );
    assert_eq!(
        plan.rules[2].affinity,
        SafariAffinityScope::Slots(vec![SafariContentBlocker::Other])
    );
    assert!(
        plan.rules
            .iter()
            .all(|rule| rule.lane == SafariRuleLane::Native)
    );
    assert_eq!(
        generate_filter_list(&source).expect("comments remain generatable"),
        input
    );
    let converted = convert_filter_list(
        &source,
        &ConversionOptions::new(SpecificPlatform::AdgExtChrome),
    )
    .expect("normal conversion remains independent");
    assert!(!converted.converted);
    assert_eq!(
        generate_filter_list(&converted.filter_list).expect("converted list"),
        input
    );
}

#[test]
fn safari_advanced_planner_selects_each_typed_lane_without_state_leak() {
    let input = "!#safari_advanced\n\
||advanced.example^\n\
!#safari_advanced(false)\n\
||classic.example^\n\
!#safari_advanced";
    let source = list(input);
    let advanced = plan_safari_filter_list(&source, &safari_options().with_advanced_blocking(true))
        .expect("advanced plan");
    let native = plan_safari_filter_list(&source, &safari_options().with_advanced_blocking(false))
        .expect("native plan");
    assert_eq!(advanced.rules.len(), 1);
    assert_eq!(advanced.rules[0].source_index, 1);
    assert_eq!(advanced.rules[0].lane, SafariRuleLane::Advanced);
    assert_eq!(native.rules.len(), 1);
    assert_eq!(native.rules[0].source_index, 3);
    assert_eq!(native.rules[0].lane, SafariRuleLane::Native);

    let fresh = list("second.example##.ad");
    let fresh_plan = plan_safari_filter_list(&fresh, &safari_options()).expect("fresh batch");
    assert_eq!(fresh_plan.rules.len(), 1);
    assert_eq!(fresh_plan.rules[0].affinity, SafariAffinityScope::Default);
}

#[test]
fn safari_planner_matches_ignored_blocks_fallbacks_and_bounds() {
    let source = list(
        "!#safari_cb_affinity(unknown)\n\
ignored.example##.ad\n\
!#safari_cb_affinity(privacy)\n\
nested.example##.ad\n\
!#safari_cb_affinity\n\
!#safari_advanced\n\
still-ignored.example##.ad\n\
!#safari_cb_affinity\n\
default.example##.ad\n\
!#safari_cb_affinity()\n\
fallback.example##.ad\n\
!#safari_cb_affinity",
    );
    let plan =
        plan_safari_filter_list(&source, &safari_options()).expect("ignored and fallback blocks");
    assert_eq!(
        plan.rules
            .iter()
            .filter_map(|entry| match &entry.source_rule {
                adblock_ast::nodes::Rule::Cosmetic(rule) => Some(&rule.metadata().raw),
                _ => None,
            })
            .filter_map(Option::as_ref)
            .map(|raw| raw.text.as_str())
            .collect::<Vec<_>>(),
        ["default.example##.ad", "fallback.example##.ad"]
    );
    assert!(
        plan.rules
            .iter()
            .all(|rule| rule.affinity == SafariAffinityScope::Default)
    );

    let depth = list("!#safari_cb_affinity(general)");
    assert_eq!(
        plan_safari_filter_list(&depth, &safari_options().with_max_affinity_depth(1),)
            .expect("one opening fits exactly")
            .rules
            .len(),
        0
    );
    let error = plan_safari_filter_list(
        &list("!#safari_cb_affinity(general)\n!#safari_cb_affinity(privacy)"),
        &safari_options().with_max_affinity_depth(1),
    )
    .expect_err("nested affinity exceeds configured bound");
    assert_eq!(error.kind(), RuntimeHandoffErrorKind::CapacityExceeded);
    let count_error = plan_safari_filter_list(&source, &safari_options().with_max_rules(2))
        .expect_err("source child count is bounded");
    assert_eq!(
        count_error.kind(),
        RuntimeHandoffErrorKind::CapacityExceeded
    );
}

#[test]
fn safari_planner_requires_explicit_preprocessing_provenance() {
    let source = list("first.example##.ad\nsecond.example##.ad");
    let before = source.clone();
    let error = plan_safari_filter_list(&source, &SafariListPlanOptions::default())
        .expect_err("clean but unestablished input must not plan");
    assert_eq!(error.kind(), RuntimeHandoffErrorKind::InvalidConfiguration);
    assert!(error.message().contains("preprocessed"));
    assert_eq!(
        source, before,
        "failed planning must not expose partial state"
    );
}

#[test]
fn safari_planner_rejects_every_unresolved_stateful_directive() {
    for (name, directive) in [
        ("if", "!#if (platform == safari)"),
        ("else", "!#else"),
        ("endif", "!#endif"),
        ("include", "!#include included.txt"),
    ] {
        let input = format!("first.example##.ad\n{directive}\nsecond.example##.ad");
        let source = list(&input);
        let before = source.clone();
        let error = plan_safari_filter_list(&source, &safari_options())
            .expect_err("unresolved preprocessor state must never return a partial plan");
        assert_eq!(
            error.kind(),
            RuntimeHandoffErrorKind::UnresolvedPreprocessorState,
            "{name}"
        );
        assert!(
            error.message().contains(&format!("!#{name}")),
            "{name}: {error}"
        );
        assert!(error.span().is_some(), "{name}");
        assert_eq!(
            source, before,
            "{name}: failed planning must not mutate the source AST"
        );
    }
}

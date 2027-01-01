use adblock_ast::parser::{ParserOptions, parse_filter_list};
use adblock_ast::runtime_handoff::{
    SafariAffinityScope, SafariContentBlocker, SafariListPlanOptions, SafariRuleLane,
    plan_safari_filter_list,
};

use super::{fixture_check, fixture_input, generated, json_string};

#[test]
fn committed_head_safari_affinity_uses_the_public_plan() {
    let check = fixture_check("adguard-safari-affinity", 1, "engine");
    check.assert_api("plan_safari_filter_list");
    check.assert_options(r#"{"preprocessed":true}"#);
    let list = parse_filter_list(
        fixture_input("adguard-safari-affinity"),
        &ParserOptions::default(),
    )
    .expect("Safari affinity fixture parses");
    let plan = plan_safari_filter_list(
        &list,
        &SafariListPlanOptions::default().with_filter_list_preprocessed(true),
    )
    .expect("Safari affinity fixture plans");

    assert_eq!(plan.rules.len(), 3, "{}", check.label());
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
    check.assert_current(
        r#"{"outer_scope":["general"],"inner_scope":["general","privacy"],"extra_close_noop":true,"batch_state_leak":false}"#,
    );
}

#[test]
fn committed_head_safari_advanced_rows_use_the_public_plan() {
    for (advanced, check_index, source_index, expected, lane) in [
        (true, 1, 1, "||advanced.example^", SafariRuleLane::Advanced),
        (false, 2, 3, "||classic.example^", SafariRuleLane::Native),
    ] {
        let check = fixture_check("adguard-safari-advanced", check_index, "engine");
        check.assert_api("plan_safari_filter_list");
        check.assert_options(&format!(r#"{{"advanced":{advanced},"preprocessed":true}}"#));
        let list = parse_filter_list(
            fixture_input("adguard-safari-advanced"),
            &ParserOptions::default(),
        )
        .expect("Safari advanced fixture parses");
        let plan = plan_safari_filter_list(
            &list,
            &SafariListPlanOptions::default()
                .with_filter_list_preprocessed(true)
                .with_advanced_blocking(advanced),
        )
        .expect("Safari advanced fixture plans");
        assert_eq!(plan.rules.len(), 1, "{}", check.label());
        assert_eq!(plan.rules[0].source_index, source_index);
        assert_eq!(
            generated(&plan.rules[0].source_rule),
            expected,
            "{}",
            check.label()
        );
        assert_eq!(plan.rules[0].lane, lane, "{}", check.label());
        check.assert_current(&format!("{{\"retained\":[{}]}}", json_string(expected)));
    }
}

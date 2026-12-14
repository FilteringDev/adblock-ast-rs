use std::io::{self, BufRead};

use adblock::filters::cosmetic::{CosmeticFilter, CosmeticFilterAction, CosmeticFilterOperator};
use adblock::resources::PermissionMask;
use serde_json::{Value, json};

fn operator_name(operator: &CosmeticFilterOperator) -> Option<&'static str> {
    Some(match operator {
        CosmeticFilterOperator::CssSelector(_) => return None,
        CosmeticFilterOperator::HasText(_) => "has-text",
        CosmeticFilterOperator::MatchesAttr(_) => "matches-attr",
        CosmeticFilterOperator::MatchesCss(_) => "matches-css",
        CosmeticFilterOperator::MatchesCssBefore(_) => "matches-css-before",
        CosmeticFilterOperator::MatchesCssAfter(_) => "matches-css-after",
        CosmeticFilterOperator::MatchesPath(_) => "matches-path",
        CosmeticFilterOperator::MinTextLength(_) => "min-text-length",
        CosmeticFilterOperator::Upward(_) => "upward",
        CosmeticFilterOperator::Xpath(_) => "xpath",
    })
}

fn action_name(action: &CosmeticFilterAction) -> &'static str {
    match action {
        CosmeticFilterAction::Remove => "remove",
        CosmeticFilterAction::Style(_) => "style",
        CosmeticFilterAction::RemoveAttr(_) => "remove-attr",
        CosmeticFilterAction::RemoveClass(_) => "remove-class",
    }
}

fn observe(request: &Value) -> Value {
    let input = request["input"].as_str().unwrap_or_default();
    let parsed = CosmeticFilter::parse(input, false, PermissionMask::default());
    let Ok(filter) = parsed else {
        let reason = parsed.expect_err("parse result checked").to_string();
        let mut observation = json!({"accepted": false, "reason": reason});
        if request["stage"] == "analyze" {
            observation["issues"] = json!(["invalid"]);
        }
        return observation;
    };
    let operators: Vec<_> = filter
        .selector
        .iter()
        .filter_map(operator_name)
        .collect();
    let mut observation = json!({"accepted": true});
    match request["stage"].as_str() {
        Some("parse") => {
            observation["operators"] = json!(operators);
            if let Some(action) = &filter.action {
                observation["actions"] = json!([action_name(action)]);
            }
        }
        Some("normalize") => {
            observation["normalized"] = json!(operators.join(":"));
            observation["operators"] = json!(operators);
            if let Some(action) = &filter.action {
                observation["actions"] = json!([action_name(action)]);
            }
        }
        Some("analyze") => observation["issues"] = json!([]),
        _ => {}
    }
    observation
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.expect("stdin line");
        let request: Value = serde_json::from_str(&line).expect("request JSON");
        let response = json!({
            "v": 1,
            "id": request["id"].clone(),
            "observation": observe(&request),
        });
        println!("{}", serde_json::to_string(&response).expect("response JSON"));
    }
}

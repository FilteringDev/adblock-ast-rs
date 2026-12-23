use std::io::{self, BufRead};

use serde_json::{Value, json};
use wbe::ast::{CosmeticBody, ParsedLine, Rule, SourceRef};

fn observe(request: &Value) -> Value {
    let input = request["input"].as_str().unwrap_or_default();
    let parsed = wbe::parse_line(input, SourceRef::default());
    if matches!(parsed, ParsedLine::Rule(Rule::Scriptlet(_))) {
        let mut observation = json!({"accepted": true});
        if request["stage"] == "parse" {
            observation["operators"] = json!([]);
        } else if request["stage"] == "normalize" {
            observation["normalized"] = json!(input);
            observation["operators"] = json!([]);
        } else if request["stage"] == "analyze" {
            observation["issues"] = json!([]);
        }
        return observation;
    }
    let ParsedLine::Rule(Rule::Cosmetic(rule)) = parsed else {
        let reason = match parsed {
            ParsedLine::Unsupported { reason } => reason,
            ParsedLine::Invalid { reason } => reason,
            _ => "line is not a cosmetic rule".to_owned(),
        };
        let mut observation = json!({"accepted": false, "reason": reason});
        if request["stage"] == "analyze" {
            observation["issues"] = json!(["unsupported-or-invalid"]);
        }
        return observation;
    };
    let body_kind = match &rule.body {
        CosmeticBody::Hide(_) => "native",
        CosmeticBody::Procedural(_) => "runtime",
        CosmeticBody::Style(_) => "runtime-style",
    };
    let body = match &rule.body {
        CosmeticBody::Hide(value)
        | CosmeticBody::Procedural(value)
        | CosmeticBody::Style(value) => value.clone(),
    };
    let mut operators = Vec::new();
    for name in [
        "has-text",
        "matches-attr",
        "matches-css",
        "matches-media",
        "matches-prop",
        "min-text-length",
        "others",
        "shadow",
        "upward",
        "watch-attr",
        "xpath",
    ] {
        if body.contains(&format!(":{name}(")) {
            operators.push(name);
        }
    }
    let actions = [
        "remove",
        "remove-attr",
        "remove-class",
        "style",
    ]
    .into_iter()
    .filter(|name| body.contains(&format!(":{name}(")))
    .collect::<Vec<_>>();
    let mut observation = json!({"accepted": true});
    match request["stage"].as_str() {
        Some("parse") => {
            observation["operators"] = json!(operators);
            if !actions.is_empty() {
                observation["actions"] = json!(actions);
            }
        }
        Some("normalize") => {
            observation["normalized"] = json!(body);
            observation["operators"] = json!(operators);
            if !actions.is_empty() {
                observation["actions"] = json!(actions);
            }
        }
        Some("analyze") => {
            observation["issues"] = if body_kind == "native" {
                json!([])
            } else {
                json!([body_kind])
            };
        }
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

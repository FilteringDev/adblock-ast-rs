use etp_engine::lists::{parse_filter, ParseOptions};
use etp_engine::request::Request;
use etp_engine::Engine;
use serde_json::{json, Value};
use std::io::{self, Read};

fn accepted() -> Value {
    json!({"accepted": true})
}

fn rejected(reason: &str) -> Value {
    json!({"accepted": false, "reason": reason})
}

fn field<'a>(request: &'a Value, name: &str) -> &'a str {
    request[name].as_str().expect("request field")
}

fn recognizes(input: &str) -> bool {
    parse_filter(input, false, ParseOptions::default()).is_ok()
}

fn hostname(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#', ':'])
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn request_for(url: &str, options: &Value) -> Request {
    let source = options
        .get("source_url")
        .and_then(Value::as_str)
        .unwrap_or(url);
    Request::preparsed(
        url,
        &hostname(url),
        &hostname(source),
        options
            .get("request_type")
            .and_then(Value::as_str)
            .unwrap_or("script"),
        options
            .get("third_party")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    )
}

fn observe(request: &Value) -> Value {
    let stage = field(request, "stage");
    let input = field(request, "input");
    if stage == "recognize" {
        return if recognizes(input) {
            accepted()
        } else {
            rejected("syntax-error")
        };
    }
    if stage == "compile" {
        if !recognizes(input) {
            return rejected("syntax-error");
        }
        let engine = Engine::from_rules([input], ParseOptions::default());
        let _ = engine.check_network_request(&request_for(
            "https://example.test/ads",
            &request["options"],
        ));
        let debug = engine.get_debug_info().regex_debug_info;
        if debug.compiled_regex_count == 0 {
            return rejected("regex-not-exercised");
        }
        return if debug
            .regex_data
            .iter()
            .any(|entry| entry.regex.as_deref() == Some("ERROR"))
        {
            rejected("regex-compile-rejected")
        } else {
            accepted()
        };
    }
    if stage != "match" {
        return rejected("unsupported-stage");
    }
    if !recognizes(input) {
        return rejected("syntax-error");
    }
    let engine = Engine::from_rules([input], ParseOptions::default());
    let matches = request["subjects"]
        .as_array()
        .expect("subjects")
        .iter()
        .map(|subject| {
            let result = engine.check_network_request(&request_for(
                subject.as_str().expect("subject"),
                &request["options"],
            ));
            if field(request, "context") == "redirect-resource" {
                result.redirect.is_some()
            } else {
                result.important || (result.matched && result.exception.is_none())
            }
        })
        .collect::<Vec<_>>();
    json!({"matches": matches})
}

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).expect("request");
    let request: Value = serde_json::from_str(&input).expect("request JSON");
    println!("{}", observe(&request));
}

use adblock::cosmetic_filter_cache::UrlSpecificResources;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::resources::Resource;
use adblock::url_parser::ResolvesDomain;
use adblock::Engine;
use serde_json::{json, Value};
use std::io::{self, Read};

struct TestResolver;

impl ResolvesDomain for TestResolver {
    fn get_host_domain(&self, host: &str) -> (usize, usize) {
        let labels = host.rmatch_indices('.').take(2).collect::<Vec<_>>();
        let start = labels.get(1).map_or(0, |(index, _)| index + 1);
        (start, host.len())
    }
}

fn accepted() -> Value {
    json!({"accepted": true})
}

fn rejected(reason: &str) -> Value {
    json!({"accepted": false, "reason": reason})
}

fn field<'a>(request: &'a Value, name: &str) -> &'a str {
    request[name].as_str().expect("request field")
}

fn resources() -> Vec<Resource> {
    let path = std::env::var("ADBLOCK_AST_BRAVE_RESOURCES_JSON").expect("resource bundle path");
    let contents = std::fs::read(path).expect("resource bundle");
    serde_json::from_slice(&contents).expect("resource JSON")
}

fn recognizes(input: &str) -> bool {
    adblock::lists::parse_filter(input, false, ParseOptions::default()).is_ok()
}

fn native_engine(input: &str, with_resources: bool) -> Option<Engine> {
    if !recognizes(input) {
        return None;
    }
    let mut filters = FilterSet::new(false);
    filters.add_filter_list(input.to_owned(), ParseOptions::default());
    let mut engine = Engine::new_with_filter_set(filters);
    if with_resources {
        engine.use_resources(resources());
    }
    Some(engine)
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
    let request_type = options
        .get("request_type")
        .and_then(Value::as_str)
        .unwrap_or("script");
    Request::preparsed(
        url,
        &hostname(url),
        &hostname(source),
        request_type,
        options
            .get("third_party")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "get",
    )
}

fn matches(engine: &Engine, request: &Value) -> Vec<bool> {
    let context = field(request, "context");
    let subjects = request["subjects"].as_array().expect("subjects");
    let options = &request["options"];
    subjects
        .iter()
        .map(|subject| {
            let subject = subject.as_str().expect("subject");
            if context == "redirect-resource" {
                engine
                    .check_network_request(&request_for(subject, options))
                    .redirect
                    .is_some()
            } else if context == "scriptlet-resource" {
                let result: UrlSpecificResources = engine.url_cosmetic_resources(subject);
                !result.injected_script.is_empty()
            } else {
                engine
                    .check_network_request(&request_for(subject, options))
                    .should_block()
            }
        })
        .collect()
}

fn translate(input: &str) -> Value {
    let mut filters = FilterSet::new(true);
    filters.add_filter_list(input.to_owned(), ParseOptions::default());
    match filters.into_content_blocking() {
        Ok((rules, used)) if !rules.is_empty() && used.len() == 1 => accepted(),
        Ok(_) => rejected("not-represented"),
        Err(()) => rejected("not-represented"),
    }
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
        return if native_engine(input, true).is_some() {
            accepted()
        } else {
            rejected("syntax-error")
        };
    }
    if stage == "translate" {
        return translate(input);
    }
    if stage == "match" {
        return native_engine(input, true).map_or_else(
            || rejected("syntax-error"),
            |engine| json!({"matches": matches(&engine, request)}),
        );
    }
    rejected("unsupported-stage")
}

fn main() {
    assert!(adblock::url_parser::set_domain_resolver(Box::new(TestResolver)).is_ok());
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).expect("request");
    let request: Value = serde_json::from_str(&input).expect("request JSON");
    println!("{}", observe(&request));
}

use std::collections::HashMap;

use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::nodes::{ExtendedCssActionKind, ExtendedCssDialect, SelectorList, SimpleSelector};
use adblock_ast::{
    ExtendedCssActionAdapter, ExtendedCssDomAdapter, ExtendedCssParser, ExtendedCssRuntime,
    ExtendedCssRuntimeCapabilities, ExtendedCssRuntimeError, ExtendedCssRuntimeErrorKind,
    ExtendedCssRuntimeNeed, ExtendedCssRuntimeOptions, ExtendedCssRuntimeProfile,
};

#[derive(Clone, Debug)]
struct Node {
    parent: Option<usize>,
    classes: Vec<String>,
    text: String,
    attributes: HashMap<String, String>,
    properties: HashMap<String, String>,
    css: HashMap<String, String>,
    content: Vec<usize>,
    shadow: Vec<usize>,
}

#[derive(Clone, Debug)]
struct Fixture {
    nodes: Vec<Node>,
    path: String,
    media: HashMap<String, bool>,
    capabilities: ExtendedCssRuntimeCapabilities,
    fail_regex: bool,
    applied: Vec<(usize, String)>,
    fail_action: bool,
}

impl Default for Fixture {
    fn default() -> Self {
        let root = Node {
            parent: None,
            classes: Vec::new(),
            text: String::new(),
            attributes: HashMap::new(),
            properties: HashMap::new(),
            css: HashMap::new(),
            content: Vec::new(),
            shadow: Vec::new(),
        };
        let ad = Node {
            parent: Some(0),
            classes: vec!["ad".to_owned()],
            text: "Sponsored item".to_owned(),
            attributes: HashMap::from([
                ("data-ad".to_owned(), "true".to_owned()),
                ("role".to_owned(), "banner".to_owned()),
            ]),
            properties: HashMap::from([
                ("owner.active".to_owned(), "yes".to_owned()),
                ("meta.kind".to_owned(), "sponsor".to_owned()),
            ]),
            css: HashMap::from([
                ("display".to_owned(), "block".to_owned()),
                ("visibility".to_owned(), "visible".to_owned()),
            ]),
            content: Vec::new(),
            shadow: Vec::new(),
        };
        let sponsor = Node {
            parent: Some(1),
            classes: vec!["sponsor".to_owned(), "child".to_owned()],
            text: "child".to_owned(),
            attributes: HashMap::new(),
            properties: HashMap::new(),
            css: HashMap::new(),
            content: Vec::new(),
            shadow: Vec::new(),
        };
        let plain = Node {
            parent: Some(0),
            classes: vec!["ad".to_owned()],
            text: "ordinary item".to_owned(),
            attributes: HashMap::from([("data-ad".to_owned(), "false".to_owned())]),
            properties: HashMap::from([("owner.active".to_owned(), "no".to_owned())]),
            css: HashMap::from([("display".to_owned(), "none".to_owned())]),
            content: Vec::new(),
            shadow: Vec::new(),
        };
        let panel = Node {
            parent: Some(3),
            classes: vec!["panel".to_owned()],
            text: String::new(),
            attributes: HashMap::new(),
            properties: HashMap::new(),
            css: HashMap::new(),
            content: Vec::new(),
            shadow: Vec::new(),
        };
        let template = Node {
            parent: None,
            classes: vec!["template-content".to_owned()],
            text: "template".to_owned(),
            attributes: HashMap::new(),
            properties: HashMap::new(),
            css: HashMap::new(),
            content: Vec::new(),
            shadow: Vec::new(),
        };
        let host = Node {
            parent: Some(0),
            classes: vec!["host".to_owned()],
            text: String::new(),
            attributes: HashMap::new(),
            properties: HashMap::new(),
            css: HashMap::new(),
            content: vec![5],
            shadow: vec![5],
        };
        Self {
            nodes: vec![root, ad, sponsor, plain, panel, template, host],
            path: "/shop".to_owned(),
            media: HashMap::from([("screen".to_owned(), true), ("print".to_owned(), false)]),
            capabilities: ExtendedCssRuntimeCapabilities::ALL,
            fail_regex: false,
            applied: Vec::new(),
            fail_action: false,
        }
    }
}

impl Fixture {
    fn descendants(&self, root: usize) -> Vec<usize> {
        self.nodes
            .iter()
            .enumerate()
            .filter_map(|(index, node)| {
                let mut parent = node.parent;
                while let Some(candidate) = parent {
                    if candidate == root {
                        return Some(index);
                    }
                    parent = self.nodes[candidate].parent;
                }
                None
            })
            .collect()
    }
}

impl ExtendedCssDomAdapter for Fixture {
    type Node = usize;

    fn capabilities(&self) -> ExtendedCssRuntimeCapabilities {
        self.capabilities
    }

    fn all_nodes(
        &self,
        scope: Option<Self::Node>,
    ) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        Ok(match scope {
            Some(root) => self.descendants(root),
            None => (0..self.nodes.len()).collect(),
        })
    }

    fn query_selector_all(
        &self,
        scope: Option<Self::Node>,
        selector: &SelectorList,
    ) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        let (class, direct_child) = simple_class(selector);
        let candidates = match scope {
            None => (0..self.nodes.len()).collect(),
            Some(root) if direct_child => self
                .nodes
                .iter()
                .enumerate()
                .filter_map(|(index, node)| (node.parent == Some(root)).then_some(index))
                .collect(),
            Some(root) => {
                let mut descendants = self.descendants(root);
                descendants.insert(0, root);
                descendants
            }
        };
        Ok(candidates
            .into_iter()
            .filter(|candidate| {
                class.as_deref().is_none_or(|class| {
                    self.nodes[*candidate]
                        .classes
                        .iter()
                        .any(|value| value == class)
                })
            })
            .collect())
    }

    fn matches_selector(
        &self,
        node: Self::Node,
        selector: &SelectorList,
    ) -> Result<bool, ExtendedCssRuntimeError> {
        let (class, _) = simple_class(selector);
        Ok(class.is_none_or(|class| self.nodes[node].classes.contains(&class)))
    }

    fn text_content(&self, node: Self::Node) -> Result<String, ExtendedCssRuntimeError> {
        Ok(self.nodes[node].text.clone())
    }

    fn matches_regex(
        &self,
        pattern: &str,
        flags: &str,
        subject: &str,
    ) -> Result<bool, ExtendedCssRuntimeError> {
        if self.fail_regex {
            return Err(ExtendedCssRuntimeError::host("fixture regex failure"));
        }
        if flags.contains('i') {
            Ok(subject
                .to_ascii_lowercase()
                .contains(&pattern.to_ascii_lowercase()))
        } else {
            Ok(subject.contains(pattern))
        }
    }

    fn attribute_names(&self, node: Self::Node) -> Result<Vec<String>, ExtendedCssRuntimeError> {
        let mut names: Vec<_> = self.nodes[node].attributes.keys().cloned().collect();
        names.sort();
        Ok(names)
    }

    fn attribute_value(
        &self,
        node: Self::Node,
        name: &str,
    ) -> Result<Option<String>, ExtendedCssRuntimeError> {
        Ok(self.nodes[node].attributes.get(name).cloned())
    }

    fn property_value(
        &self,
        node: Self::Node,
        path: &str,
    ) -> Result<Option<String>, ExtendedCssRuntimeError> {
        Ok(self.nodes[node].properties.get(path).cloned())
    }

    fn computed_style(
        &self,
        node: Self::Node,
        property: &str,
        pseudo_element: Option<&str>,
    ) -> Result<Option<String>, ExtendedCssRuntimeError> {
        let property = pseudo_element.map_or_else(
            || property.to_owned(),
            |pseudo| format!("{pseudo}:{property}"),
        );
        Ok(self.nodes[node].css.get(&property).cloned())
    }

    fn computed_style_declaration_block(
        &self,
        node: Self::Node,
    ) -> Result<Option<String>, ExtendedCssRuntimeError> {
        let mut declarations: Vec<_> = self.nodes[node]
            .css
            .iter()
            .filter(|(property, _)| !property.contains(':'))
            .map(|(property, value)| format!("{property}: {value};"))
            .collect();
        declarations.sort();
        Ok((!declarations.is_empty()).then(|| declarations.join(" ")))
    }

    fn ancestors(&self, node: Self::Node) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        let mut output = Vec::new();
        let mut parent = self.nodes[node].parent;
        while let Some(candidate) = parent {
            output.push(candidate);
            parent = self.nodes[candidate].parent;
        }
        Ok(output)
    }

    fn sibling_nodes(&self, node: Self::Node) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        let parent = self.nodes[node].parent;
        Ok(self
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                (index != node && candidate.parent == parent).then_some(index)
            })
            .collect())
    }

    fn is_others_traversal_boundary(
        &self,
        node: Self::Node,
    ) -> Result<bool, ExtendedCssRuntimeError> {
        Ok(node == 0)
    }

    fn xpath(
        &self,
        node: Self::Node,
        expression: &str,
    ) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        Ok(if expression == "//panel" {
            self.descendants(node)
                .into_iter()
                .filter(|candidate| self.nodes[*candidate].classes.contains(&"panel".to_owned()))
                .collect()
        } else {
            Vec::new()
        })
    }

    fn content_roots(&self, node: Self::Node) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        Ok(self.nodes[node].content.clone())
    }

    fn shadow_roots(&self, node: Self::Node) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        Ok(self.nodes[node].shadow.clone())
    }

    fn media_query_matches(&self, query: &str) -> Result<bool, ExtendedCssRuntimeError> {
        self.media
            .get(query)
            .copied()
            .ok_or_else(|| ExtendedCssRuntimeError::host("fixture media query unavailable"))
    }

    fn document_path(&self) -> Result<String, ExtendedCssRuntimeError> {
        Ok(self.path.clone())
    }
}

impl ExtendedCssActionAdapter for Fixture {
    fn apply_action(
        &mut self,
        node: Self::Node,
        action: &adblock_ast::nodes::ExtendedCssAction,
    ) -> Result<(), ExtendedCssRuntimeError> {
        if self.fail_action {
            return Err(ExtendedCssRuntimeError::host("fixture action failure"));
        }
        self.applied.push((node, action.name.value.clone()));
        Ok(())
    }
}

fn parse(input: &str) -> adblock_ast::nodes::ExtendedCssRule {
    ExtendedCssParser.parse(input).expect("parse runtime rule")
}

fn simple_class(selector: &SelectorList) -> (Option<String>, bool) {
    let complex = &selector.children[0];
    let class = complex.compounds.first().and_then(|compound| {
        compound.children.iter().find_map(|simple| match simple {
            SimpleSelector::Class(value) => Some(value.value.clone()),
            _ => None,
        })
    });
    (
        class,
        complex
            .leading_combinator
            .as_ref()
            .is_some_and(|value| value.value == adblock_ast::SelectorCombinator::Child),
    )
}

#[test]
fn evaluates_nested_text_regex_and_plans_final_action_without_mutation() {
    let rule =
        parse("example.org#?#.ad:has(> .sponsor):has-text(/Sponsored/i):remove-attr(data-ad)");
    let result = ExtendedCssRuntime
        .evaluate(
            &rule,
            &Fixture::default(),
            &ExtendedCssRuntimeOptions::default(),
        )
        .unwrap();
    assert_eq!(result.matches, [1]);
    assert_eq!(result.actions.len(), 1);
    assert_eq!(
        result.actions[0].action.kind,
        Some(ExtendedCssActionKind::RemoveAttribute)
    );
    assert_eq!(result.actions[0].nodes, [1]);
    assert!(result.operations > 0);
}

#[test]
fn evaluates_attribute_property_computed_css_and_ancestor_operators() {
    let fixture = Fixture::default();
    let rule = parse(
        "example.org#?#.ad:matches-attr(/data-ad/i=/true/i):matches-property(owner.active=yes):matches-css(display: block):upward(1)",
    );
    let result = ExtendedCssRuntime
        .evaluate(&rule, &fixture, &ExtendedCssRuntimeOptions::default())
        .unwrap();
    assert_eq!(result.matches, [0]);

    let closer = parse("example.org#?#.sponsor:upward(.ad)");
    assert_eq!(
        ExtendedCssRuntime
            .evaluate(&closer, &fixture, &ExtendedCssRuntimeOptions::default())
            .unwrap()
            .matches,
        [1]
    );
}

#[test]
fn evaluates_abp_stylesheet_patterns_with_computed_css_capability() {
    let fixture = Fixture::default();
    let abp = ExtendedCssRuntimeOptions {
        profile: Some(ExtendedCssRuntimeProfile::for_dialect(
            ExtendedCssDialect::AdblockPlus,
        )),
        ..ExtendedCssRuntimeOptions::default()
    };

    for input in [
        "example.org#?#.ad:-abp-properties(DISPLAY: BLOCK)",
        "example.org#?#.ad:-abp-properties(/display: block/)",
    ] {
        let result = ExtendedCssRuntime
            .evaluate(&parse(input), &fixture, &abp)
            .unwrap();
        assert_eq!(result.matches, [1], "{input}");
    }

    let limited = Fixture {
        capabilities: ExtendedCssRuntimeCapabilities::NONE
            .with(ExtendedCssRuntimeNeed::Dom)
            .with(ExtendedCssRuntimeNeed::Property),
        ..Fixture::default()
    };
    let error = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.ad:-abp-properties(display: block)"),
            &limited,
            &abp,
        )
        .expect_err("ABP properties requires computed CSS");
    assert_eq!(
        error.capability(),
        Some(ExtendedCssRuntimeNeed::ComputedCss)
    );
}

#[test]
fn evaluates_path_media_xpath_content_and_shadow_boundaries() {
    let fixture = Fixture::default();
    let path = parse("example.org#?#:matches-path(/shop/) .ad");
    assert_eq!(
        ExtendedCssRuntime
            .evaluate(&path, &fixture, &ExtendedCssRuntimeOptions::default())
            .unwrap()
            .matches,
        [1, 3]
    );
    let media = parse("example.org##:matches-media(screen) .ad:style(display: none)");
    let result = ExtendedCssRuntime
        .evaluate(&media, &fixture, &ExtendedCssRuntimeOptions::default())
        .unwrap();
    assert_eq!(result.matches, [1, 3]);
    assert_eq!(
        result.actions[0].action.kind,
        Some(ExtendedCssActionKind::Style)
    );
    let xpath = parse("example.org#?#.ad:xpath(//panel)");
    assert_eq!(
        ExtendedCssRuntime
            .evaluate(&xpath, &fixture, &ExtendedCssRuntimeOptions::default())
            .unwrap()
            .matches,
        [4]
    );
    let shadow = parse("example.org#?#.host:shadow(.template-content)");
    assert_eq!(
        ExtendedCssRuntime
            .evaluate(&shadow, &fixture, &ExtendedCssRuntimeOptions::default())
            .unwrap()
            .matches,
        [5]
    );
    let content = parse("example.org#?#.host:content(.template-content)");
    let ubo = ExtendedCssRuntimeOptions {
        profile: Some(ExtendedCssRuntimeProfile::for_dialect(
            ExtendedCssDialect::UBlockOrigin,
        )),
        ..ExtendedCssRuntimeOptions::default()
    };
    assert_eq!(
        ExtendedCssRuntime
            .evaluate(&content, &fixture, &ubo)
            .unwrap()
            .matches,
        [5]
    );
}

#[test]
fn ubo_path_literals_search_anywhere_and_preserve_regex_and_unicode() {
    let ubo = ExtendedCssRuntimeOptions {
        profile: Some(ExtendedCssRuntimeProfile::for_dialect(
            ExtendedCssDialect::UBlockOrigin,
        )),
        ..ExtendedCssRuntimeOptions::default()
    };
    let mut fixture = Fixture {
        path: "/offers/shop/items?campaign=caf%C3%A9".to_owned(),
        ..Fixture::default()
    };

    for input in [
        "example.org#?#:matches-path(shop) .ad",
        "example.org#?#:matches-path(/shop/) .ad",
        "example.org#?#:matches-path(\"shop\") .ad",
        r#"example.org#?#:matches-path("/offers") .ad"#,
        "example.org#?#:matches-path(café) .ad",
    ] {
        assert_eq!(
            ExtendedCssRuntime
                .evaluate(&parse(input), &fixture, &ubo)
                .unwrap()
                .matches,
            [1, 3],
            "{input}"
        );
    }

    fixture.path = r#"/offers/a"b\c/items"#.to_owned();
    for input in [
        r#"example.org#?#:matches-path("a\"b") .ad"#,
        r#"example.org#?#:matches-path("b\\c") .ad"#,
    ] {
        assert_eq!(
            ExtendedCssRuntime
                .evaluate(&parse(input), &fixture, &ubo)
                .unwrap()
                .matches,
            [1, 3],
            "{input}"
        );
    }

    fixture.path = "/offers//items".to_owned();
    assert_eq!(
        ExtendedCssRuntime
            .evaluate(
                &parse("example.org#?#:matches-path(//) .ad"),
                &fixture,
                &ubo,
            )
            .unwrap()
            .matches,
        [1, 3]
    );

    fixture.path = "/offers/shop/g".to_owned();
    assert_eq!(
        ExtendedCssRuntime
            .evaluate(
                &parse("example.org#?#:matches-path(/shop/g) .ad"),
                &fixture,
                &ubo,
            )
            .unwrap()
            .matches,
        [1, 3]
    );
    fixture.path = "/offers/shop/items".to_owned();
    assert!(
        ExtendedCssRuntime
            .evaluate(
                &parse("example.org#?#:matches-path(/shop/g) .ad"),
                &fixture,
                &ubo,
            )
            .unwrap()
            .matches
            .is_empty()
    );

    fixture.path = "/offers/cafe/items".to_owned();
    assert!(
        ExtendedCssRuntime
            .evaluate(
                &parse("example.org#?#:matches-path(café) .ad"),
                &fixture,
                &ubo,
            )
            .unwrap()
            .matches
            .is_empty()
    );

    let adguard = ExtendedCssRuntimeOptions {
        profile: Some(ExtendedCssRuntimeProfile::for_dialect(
            ExtendedCssDialect::AdGuard,
        )),
        ..ExtendedCssRuntimeOptions::default()
    };
    assert!(
        ExtendedCssRuntime
            .evaluate(
                &parse("example.org#?#:matches-path(shop) .ad"),
                &fixture,
                &adguard,
            )
            .unwrap()
            .matches
            .is_empty()
    );
}

#[test]
fn adguard_has_uses_all_branches_while_other_dialects_use_any() {
    let mut rule = parse("example.org#?#.ad:has(.sponsor, .missing)");
    rule.dialect = ExtendedCssDialect::AdGuard;
    let fixture = Fixture::default();
    assert!(
        ExtendedCssRuntime
            .evaluate(&rule, &fixture, &ExtendedCssRuntimeOptions::default())
            .unwrap()
            .matches
            .is_empty()
    );
    rule.dialect = ExtendedCssDialect::UBlockOrigin;
    assert_eq!(
        ExtendedCssRuntime
            .evaluate(&rule, &fixture, &ExtendedCssRuntimeOptions::default())
            .unwrap()
            .matches,
        [1]
    );
}

#[test]
fn reports_missing_capability_capacity_host_error_and_invalid_model() {
    let limited = Fixture {
        capabilities: ExtendedCssRuntimeCapabilities::NONE.with(ExtendedCssRuntimeNeed::Dom),
        ..Fixture::default()
    };
    let text_error = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.ad:has-text(x)"),
            &limited,
            &ExtendedCssRuntimeOptions::default(),
        )
        .expect_err("missing text capability");
    assert_eq!(
        text_error.kind(),
        ExtendedCssRuntimeErrorKind::UnsupportedCapability
    );
    assert_eq!(text_error.capability(), Some(ExtendedCssRuntimeNeed::Text));

    let capacity = ExtendedCssRuntimeOptions {
        max_candidates: 1,
        ..ExtendedCssRuntimeOptions::default()
    };
    let capacity_error = ExtendedCssRuntime
        .evaluate(&parse("example.org#?#.ad"), &Fixture::default(), &capacity)
        .expect_err("candidate cap");
    assert_eq!(
        capacity_error.kind(),
        ExtendedCssRuntimeErrorKind::CapacityExceeded
    );

    let failing = Fixture {
        fail_regex: true,
        ..Fixture::default()
    };
    let host_error = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.ad:has-text(/Sponsored/)"),
            &failing,
            &ExtendedCssRuntimeOptions::default(),
        )
        .expect_err("host regex");
    assert_eq!(host_error.kind(), ExtendedCssRuntimeErrorKind::HostError);

    let mut invalid = parse("example.org#?#.ad:remove()");
    invalid.body.selector.children[0].components.push(
        parse("example.org#?#.child").body.selector.children[0]
            .components
            .remove(0),
    );
    assert_eq!(
        ExtendedCssRuntime
            .evaluate(
                &invalid,
                &Fixture::default(),
                &ExtendedCssRuntimeOptions::default(),
            )
            .expect_err("invalid action position")
            .kind(),
        ExtendedCssRuntimeErrorKind::InvalidModel
    );
}

#[test]
fn runtime_types_are_send_sync_and_action_nodes_remain_stable() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ExtendedCssRuntimeOptions>();
    assert_send_sync::<ExtendedCssRuntimeCapabilities>();
    assert_send_sync::<ExtendedCssRuntimeError>();

    let result = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.ad:remove()"),
            &Fixture::default(),
            &ExtendedCssRuntimeOptions::default(),
        )
        .unwrap();
    assert_eq!(result.matches, [1, 3]);
    assert_eq!(result.actions[0].nodes, [1, 3]);
    assert!(matches!(
        result.actions[0].action.kind,
        Some(ExtendedCssActionKind::Remove)
    ));
}

#[test]
fn evaluates_abp_braced_remove_body_without_empty_style_error() {
    let result = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.ad { remove: true; }"),
            &Fixture::default(),
            &ExtendedCssRuntimeOptions::for_platform(SpecificPlatform::AbpExtChrome),
        )
        .expect("braced ABP remove");
    assert_eq!(result.matches, [1, 3]);
    assert_eq!(result.actions[0].nodes, [1, 3]);
    assert_eq!(
        result.actions[0].action.kind,
        Some(ExtendedCssActionKind::Remove)
    );
}

#[test]
fn valid_unhandled_modifiers_are_runtime_unsupported() {
    let rule = parse("example.org#?#:matches-path(shop) .ad");
    let mut unsupported = rule.clone();
    unsupported
        .modifiers
        .get_or_insert_with(|| adblock_ast::nodes::ModifierList::new(Vec::new()))
        .children
        .push(adblock_ast::nodes::Modifier::new("domain"));
    let error = ExtendedCssRuntime
        .evaluate(
            &unsupported,
            &Fixture::default(),
            &ExtendedCssRuntimeOptions::default(),
        )
        .expect_err("valid unsupported modifier");
    assert_eq!(
        error.kind(),
        ExtendedCssRuntimeErrorKind::UnsupportedCapability
    );
}

#[test]
fn product_profiles_add_others_and_observation_plans_and_restrict_content_support() {
    let ubo = ExtendedCssRuntimeOptions {
        profile: Some(ExtendedCssRuntimeProfile::for_dialect(
            ExtendedCssDialect::UBlockOrigin,
        )),
        ..ExtendedCssRuntimeOptions::default()
    };
    let others = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.ad:others()"),
            &Fixture::default(),
            &ubo,
        )
        .unwrap();
    assert_eq!(others.matches, [6]);

    let ancestor_others = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.sponsor:others()"),
            &Fixture::default(),
            &ubo,
        )
        .unwrap();
    assert_eq!(ancestor_others.matches, [3, 6]);

    let observed = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.ad:watch-attr(class,data-ad)"),
            &Fixture::default(),
            &ubo,
        )
        .unwrap();
    assert_eq!(observed.observations.len(), 1);
    assert_eq!(observed.observations[0].nodes, [1, 3]);
    assert_eq!(observed.observations[0].attributes, ["class", "data-ad"]);

    let ubol = ExtendedCssRuntimeOptions::for_platform(SpecificPlatform::UboExtChromeMv3);
    let content_error = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.host:content(.template-content)"),
            &Fixture::default(),
            &ubol,
        )
        .expect_err("uBOL content runtime is unavailable");
    assert_eq!(
        content_error.kind(),
        ExtendedCssRuntimeErrorKind::UnsupportedCapability
    );

    let origin = ExtendedCssRuntimeOptions::for_platform(SpecificPlatform::UboExtChrome);
    assert_eq!(
        origin.profile,
        Some(ExtendedCssRuntimeProfile::for_dialect(
            ExtendedCssDialect::UBlockOrigin
        ))
    );
    let origin_result = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.host:content(.template-content)"),
            &Fixture::default(),
            &origin,
        )
        .expect("uBlock Origin exposes content()");
    assert_eq!(origin_result.matches, [5]);

    let wblock = ExtendedCssRuntimeOptions {
        profile: Some(ExtendedCssRuntimeProfile::for_dialect(
            ExtendedCssDialect::WBlock,
        )),
        ..ExtendedCssRuntimeOptions::default()
    };
    let content_error = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.host:content(.template-content)"),
            &Fixture::default(),
            &wblock,
        )
        .expect_err("wBlock content runtime is unavailable");
    assert_eq!(
        content_error.kind(),
        ExtendedCssRuntimeErrorKind::UnsupportedCapability
    );

    let native = ExtendedCssRuntimeOptions::for_platform(SpecificPlatform::WblockCbMacos);
    assert!(
        !native
            .profile
            .expect("wBlock native profile")
            .runtime_available
    );
    let lane_error = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.ad:has-text(foo)"),
            &Fixture::default(),
            &native,
        )
        .expect_err("native WebKit has no procedural runtime");
    assert_eq!(
        lane_error.kind(),
        ExtendedCssRuntimeErrorKind::UnsupportedCapability
    );
}

#[test]
fn empty_trimmed_is_runtime_gated_to_adguard() {
    let rule = parse("example.org#?#.panel:empty-trimmed");
    for dialect in [ExtendedCssDialect::UBlockOrigin, ExtendedCssDialect::WBlock] {
        let options = ExtendedCssRuntimeOptions {
            profile: Some(ExtendedCssRuntimeProfile::for_dialect(dialect)),
            ..ExtendedCssRuntimeOptions::default()
        };
        let error = ExtendedCssRuntime
            .evaluate(&rule, &Fixture::default(), &options)
            .expect_err("empty-trimmed must be unavailable");
        assert_eq!(
            error.kind(),
            ExtendedCssRuntimeErrorKind::UnsupportedCapability,
            "{dialect:?}"
        );
    }

    let adguard = ExtendedCssRuntimeOptions {
        profile: Some(ExtendedCssRuntimeProfile::for_dialect(
            ExtendedCssDialect::AdGuard,
        )),
        ..ExtendedCssRuntimeOptions::default()
    };
    let result = ExtendedCssRuntime
        .evaluate(&rule, &Fixture::default(), &adguard)
        .expect("AdGuard supports empty-trimmed");
    assert_eq!(result.matches, [4]);
}

#[test]
fn explicit_action_application_is_bounded_and_host_owned() {
    let mut fixture = Fixture::default();
    let result = ExtendedCssRuntime
        .evaluate(
            &parse("example.org#?#.ad:remove()"),
            &fixture,
            &ExtendedCssRuntimeOptions::default(),
        )
        .unwrap();
    let applied = ExtendedCssRuntime
        .apply_actions(
            &mut fixture,
            &result.actions,
            &ExtendedCssRuntimeOptions::default(),
        )
        .unwrap();
    assert_eq!(applied, 2);
    assert_eq!(
        fixture.applied,
        [(1, "remove".to_owned()), (3, "remove".to_owned())]
    );

    let mut bounded = Fixture::default();
    assert_eq!(
        ExtendedCssRuntime
            .apply_actions(
                &mut bounded,
                &result.actions,
                &ExtendedCssRuntimeOptions {
                    max_action_targets: 1,
                    ..ExtendedCssRuntimeOptions::default()
                },
            )
            .expect_err("action cap")
            .kind(),
        ExtendedCssRuntimeErrorKind::CapacityExceeded
    );
    assert!(bounded.applied.is_empty());

    let mut failing = Fixture {
        fail_action: true,
        ..Fixture::default()
    };
    assert_eq!(
        ExtendedCssRuntime
            .apply_actions(
                &mut failing,
                &result.actions,
                &ExtendedCssRuntimeOptions::default(),
            )
            .expect_err("host action")
            .kind(),
        ExtendedCssRuntimeErrorKind::HostError
    );
}

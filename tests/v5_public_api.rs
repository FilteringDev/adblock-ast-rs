use std::sync::Arc;

use adblock_ast::compatibility_tables::SpecificPlatform;
use adblock_ast::{
    AGTREE_PUBLIC_SURFACE_COMMIT, AGTREE_VERSION, ConversionOptions, FeatureSupport,
    FilterListGenerator, FilterListParseOptions, FilterListPipeline, ModifierValidationScope,
    ModifierValidator, NodeType, ParseErrorKind, ParseMode, ParseOptions, ParserCapacity, Platform,
    PlatformDefinition, PlatformGroup, PlatformGroupDefinition, PlatformQuery,
    PlatformRegexBehavior, PlatformRegistry, RawRuleConverter, RegexContext, RegexContextBehavior,
    RegexEngine, RegexProfile, RegexStage, RegexStageProfile, RuleCategory, RuleConverter,
    RuleFamily, RuleGenerator, RuleParserPipeline, RuleValidator, SyntaxFeature, SyntaxFlags,
    ValidationOptions, ValueKind, WalkAction, WalkOptions, find, find_all, parse_app_list,
    parse_domain_list, parse_method_list, parse_modifier, parse_stealth_option_list,
};

#[test]
fn agtree_public_surface_version_is_a_reference_snapshot() {
    assert_eq!(AGTREE_VERSION, "5.0.0-alpha.0");
    assert_eq!(
        AGTREE_PUBLIC_SURFACE_COMMIT,
        "7828893091d4a8e2198ed6f126d3e979bcaf6607"
    );
}

#[test]
fn root_regex_platform_descriptors_are_constructible() {
    let behavior = RegexContextBehavior::pipeline([RegexStageProfile::new(
        RegexStage::RuntimeJavaScript,
        RegexEngine::JavaScript,
        RegexProfile::ecmascript_legacy(),
    )]);
    assert_eq!(
        behavior.stages().unwrap()[0].stage(),
        RegexStage::RuntimeJavaScript
    );
    let resolved = PlatformRegexBehavior::new(
        SpecificPlatform::AdgExtChrome,
        RegexContext::NetworkPattern,
        behavior,
    );
    assert_eq!(resolved.context(), RegexContext::NetworkPattern);
    assert_eq!(resolved.platform(), &Platform::AdgExtChrome);
}

#[test]
fn v5_style_root_entry_points_round_trip_rules_and_lists() {
    let mut parser = RuleParserPipeline::default();
    let rule = parser
        .parse("||example.org^$script")
        .expect("supported rule");
    assert_eq!(rule.node_type(), NodeType::NetworkRule);
    assert!(rule.syntax_flags().contains(SyntaxFlags::ADGUARD));
    assert!(rule.syntax_flags().contains(SyntaxFlags::UBLOCK_ORIGIN));
    assert_eq!(
        RuleGenerator::generate(&rule).expect("generated rule"),
        "||example.org^$script"
    );

    let list = FilterListPipeline::default()
        .parse("! title\n||example.org^\n")
        .expect("filter list");
    assert_eq!(
        FilterListGenerator::generate(&list).expect("generated filter list"),
        "! title\n||example.org^\n"
    );
}

#[test]
fn v5_ignore_options_preserve_recognized_rules_as_raw_nodes() {
    let mut parser = RuleParserPipeline::default();
    let options = ParseOptions {
        ignore_network: true,
        ..ParseOptions::default()
    };
    let rule = parser
        .parse_with_options("||example.org^$script", &options)
        .expect("ignored network rule");
    let raw = rule.as_raw().expect("raw rule");
    assert_eq!(rule.category(), RuleCategory::Raw);
    assert_eq!(rule.node_type(), NodeType::RawRule);
    assert_eq!(raw.kind, RuleCategory::Network);
    assert_eq!(raw.raw, "||example.org^$script");
    assert_eq!(RuleGenerator::generate(&rule).unwrap(), raw.raw);
    let malformed = parser
        .parse_with_options("ads$", &options)
        .expect("classification-only raw network");
    assert_eq!(malformed.category(), RuleCategory::Raw);

    let cosmetic = parser
        .parse_with_options(
            "example.org##.ad",
            &ParseOptions {
                ignore_cosmetic: true,
                ..ParseOptions::default()
            },
        )
        .expect("ignored cosmetic rule");
    assert_eq!(
        cosmetic.as_raw().expect("raw cosmetic").kind,
        RuleCategory::Cosmetic
    );
}

#[test]
fn v5_filter_list_defaults_are_tolerant_and_strict_is_opt_in() {
    let pipeline = FilterListPipeline::default();
    let tolerant = pipeline
        .parse("||valid.example^\nads$\n! tail")
        .expect("tolerant list");
    assert_eq!(tolerant.children[1].category(), RuleCategory::Invalid);

    let strict = FilterListParseOptions {
        parser: ParseOptions::default(),
        tolerant: false,
    };
    assert_eq!(strict.parser.mode, ParseMode::Strict);
    assert!(
        pipeline
            .parse_with_options("||valid.example^\nads$", &strict)
            .is_err()
    );
}

#[test]
fn semantic_value_kinds_are_public_without_changing_value_text() {
    let value = adblock_ast::Value::<String>::new("example.org").with_kind(ValueKind::DomainList);
    assert_eq!(value.value, "example.org");
    assert_eq!(value.kind, Some(ValueKind::DomainList));
}

#[test]
fn walker_supports_enter_leave_filter_skip_and_find_queries() {
    let list = FilterListPipeline::default()
        .parse("||example.org^$script\nexample.org##.ad")
        .expect("filter list");
    let mut options = WalkOptions::new(Vec::<(bool, NodeType)>::new())
        .with_filter([NodeType::FilterList, NodeType::NetworkRule])
        .with_enter(|node, _, events| {
            events.push((true, node.node_type()));
            if node.node_type() == NodeType::NetworkRule {
                WalkAction::Skip
            } else {
                WalkAction::Continue
            }
        })
        .with_leave(|node, _, events| {
            events.push((false, node.node_type()));
            WalkAction::Continue
        });
    adblock_ast::walk(&list, &mut options);
    assert_eq!(
        options.into_context(),
        [
            (true, NodeType::FilterList),
            (true, NodeType::NetworkRule),
            (false, NodeType::NetworkRule),
            (false, NodeType::FilterList),
        ]
    );

    let network =
        find(&list, |node| node.node_type() == NodeType::NetworkRule).expect("network rule");
    assert_eq!(network.node_type(), NodeType::NetworkRule);
    assert_eq!(
        find_all(&list, |node| node.node_type() == NodeType::Modifier).len(),
        1
    );

    let structured = RuleParserPipeline::default()
        .parse_with_options(
            "example.org$$div > span",
            &ParseOptions {
                parse_html_filtering_bodies: true,
                ..ParseOptions::default()
            },
        )
        .expect("structured selector");
    assert_eq!(
        find_all(&structured, |node| {
            node.node_type() == NodeType::SelectorCombinator
        })
        .len(),
        1
    );
}

#[test]
fn v5_converter_types_return_uniform_results() {
    let mut parser = RuleParserPipeline::default();
    let rule = parser
        .parse("example.org#%#//scriptlet('set-constant', 'ads', 'emptyArr')")
        .expect("scriptlet");
    let converted = RuleConverter::convert_to_ubo(&rule).expect("converted AST");
    assert!(converted.is_converted());
    assert_eq!(
        RuleGenerator::generate(&converted.result[0]).unwrap(),
        "example.org##+js(set-constant.js, ads, [])"
    );
    assert!(
        converted.result[0]
            .syntax_flags()
            .contains(SyntaxFlags::UBLOCK_ORIGIN)
    );
    assert!(
        !converted.result[0]
            .syntax_flags()
            .contains(SyntaxFlags::ADGUARD)
    );

    let raw = RawRuleConverter::convert_to_adg("||example.org^").expect("raw conversion");
    assert!(!raw.is_converted());
    assert_eq!(raw.result, ["||example.org^"]);
}

#[test]
fn independent_modifier_and_list_helpers_are_v5_style_root_exports() {
    let domains = parse_domain_list("example.org|~example.com").expect("domain list");
    assert_eq!(domains.children.len(), 2);
    assert!(!domains.children[0].exception);
    assert!(domains.children[1].exception);

    let regex_domains =
        parse_domain_list(r#"/anilife\d+\.(com|tv)/|plain.example|~/excluded\.\w+/"#)
            .expect("regex domain list");
    assert_eq!(regex_domains.children.len(), 3);
    assert_eq!(
        regex_domains.children[0].value.value,
        r#"/anilife\d+\.(com|tv)/"#
    );
    assert_eq!(regex_domains.children[1].value.value, "plain.example");
    assert!(regex_domains.children[2].exception);
    assert_eq!(regex_domains.children[2].value.value, r#"/excluded\.\w+/"#);

    let modifier = parse_modifier("domain=example.org|example.com").expect("modifier");
    assert_eq!(modifier.name.value, "domain");
    assert_eq!(
        modifier.value.as_ref().expect("modifier value").value,
        "example.org|example.com"
    );

    assert_eq!(
        parse_app_list("Example.exe|~Bad.exe")
            .unwrap()
            .children
            .len(),
        2
    );
    assert_eq!(parse_method_list("get|post").unwrap().children.len(), 2);
    assert_eq!(
        parse_stealth_option_list("referrer|~dpi")
            .unwrap()
            .children
            .len(),
        2
    );
}

#[test]
fn responsibility_modules_expose_v5_composition_types() {
    use adblock_ast::generator::CosmeticRuleGenerator;
    use adblock_ast::parser::{RuleClassifier, RuleKind, StructuralRuleParser};

    assert_eq!(
        RuleClassifier::classify("example.org##.ad"),
        RuleKind::Cosmetic
    );
    let rule = StructuralRuleParser::parse("example.org##.ad", &ParseOptions::default())
        .expect("structural parser");
    let cosmetic = rule.as_cosmetic().expect("cosmetic rule");
    assert_eq!(
        CosmeticRuleGenerator::generate(cosmetic).unwrap(),
        "example.org##.ad"
    );
}

#[test]
fn parser_capacity_failures_are_typed_and_resettable() {
    let capacity = ParserCapacity {
        token_capacity: 2,
        grow: false,
        ..ParserCapacity::default()
    };
    let mut parser = RuleParserPipeline::with_capacity(capacity);
    let error = parser
        .parse("||example.org^")
        .expect_err("capacity must fail");
    assert_eq!(error.kind(), ParseErrorKind::CapacityOverflow);
    let overflow = error.capacity_overflow().expect("capacity details");
    assert!(overflow.requested() > overflow.limit());
    parser.reset();
    assert_eq!(parser.capacity(), capacity);
}

#[test]
fn custom_platform_support_is_explicit_and_fail_closed_across_feature_categories() {
    let registry = Arc::new(
        PlatformRegistry::builder()
            .with_platform(
                PlatformDefinition::new("custom_adg", SpecificPlatform::AdgExtChrome)
                    .with_override(
                        SyntaxFeature::network_modifier("script"),
                        FeatureSupport::Removed,
                    )
                    .with_override(
                        SyntaxFeature::cosmetic_modifier("app"),
                        FeatureSupport::Removed,
                    )
                    .with_override(
                        SyntaxFeature::scriptlet_injection("set-constant"),
                        FeatureSupport::Removed,
                    ),
            )
            .build()
            .expect("custom platform"),
    );
    let target = Platform::custom("custom_adg");
    let validation = ValidationOptions::for_platform(target.clone(), Arc::clone(&registry))
        .expect("registered custom platform");
    let mut parser = RuleParserPipeline::default();

    for input in [
        "ads.example$script",
        "[$app=browser]example.org##.ad",
        "example.org#%#//scriptlet('set-constant', 'ads', 'false')",
    ] {
        let rule = parser.parse(input).expect(input);
        assert!(
            !RuleValidator::validate(&rule, &validation).is_valid(),
            "{input}"
        );
    }

    let source = parser.parse("ads.example$script").unwrap();
    let conversion = ConversionOptions::for_platform(target, registry).expect("conversion target");
    assert!(
        RuleConverter::convert(&source, &conversion).is_err(),
        "custom target must reject a removed feature"
    );

    let network_modifier = parse_modifier("script").unwrap();
    assert!(
        !ModifierValidator::validate(
            &network_modifier,
            false,
            &validation,
            ModifierValidationScope::Network,
        )
        .is_valid()
    );
    let cosmetic_modifier = parse_modifier("app=browser").unwrap();
    assert!(
        !ModifierValidator::validate(
            &cosmetic_modifier,
            false,
            &validation,
            ModifierValidationScope::Cosmetic,
        )
        .is_valid()
    );

    let no_network = Arc::new(
        PlatformRegistry::builder()
            .with_platform(
                PlatformDefinition::new("no-network", SpecificPlatform::AdgExtChrome)
                    .with_override(
                        SyntaxFeature::rule_family(RuleFamily::Network),
                        FeatureSupport::Removed,
                    ),
            )
            .build()
            .unwrap(),
    );
    let common = parser.parse("||common.example^").unwrap();
    let no_network_options =
        ConversionOptions::for_platform(Platform::custom("no-network"), no_network).unwrap();
    assert!(
        RuleConverter::convert(&common, &no_network_options).is_err(),
        "unchanged common rules must obey custom family support"
    );

    let raw = parser
        .parse_with_options(
            "ads.example$script",
            &ParseOptions {
                ignore_network: true,
                ..ParseOptions::default()
            },
        )
        .unwrap();
    assert!(
        RuleConverter::convert(&raw, &conversion).is_err(),
        "raw rules must not bypass custom feature inspection"
    );
    assert!(!RuleValidator::validate(&raw, &validation).is_valid());
    let invalid = parser
        .parse_with_options(
            "ads$",
            &ParseOptions {
                mode: ParseMode::Tolerant,
                ..ParseOptions::default()
            },
        )
        .unwrap();
    assert!(
        !RuleConverter::convert(&invalid, &conversion)
            .expect("invalid rules remain pass-through")
            .converted
    );

    let matches_path = parse_modifier("matches-path=/ads").unwrap();
    assert!(
        ModifierValidator::validate(
            &matches_path,
            false,
            &ValidationOptions::new(SpecificPlatform::UboExtChrome),
            ModifierValidationScope::Cosmetic,
        )
        .is_valid()
    );
}

#[test]
fn compatibility_tables_support_v5_get_support_and_query_vocabulary() {
    let registry = PlatformRegistry::builtins();
    let table = adblock_ast::compatibility_tables::modifiers();
    assert!(table.has("domain"));
    assert!(table.get("domain", &Platform::AdgExtChrome).is_some());
    assert!(table.supports("domain", &Platform::AdgExtChrome));
    let variants = table
        .query_all(
            "domain",
            PlatformQuery::group(PlatformGroup::AdgAny),
            &registry,
        )
        .expect("built-in group");
    assert!(!variants.is_empty());
    assert!(
        table
            .query(
                "domain",
                PlatformQuery::platform(Platform::UboExtChrome),
                &registry
            )
            .expect("concrete query")
            .is_some()
    );

    let selected = registry
        .evaluate_expression("adg_any|~adg_cb_android")
        .expect("platform expression");
    assert!(
        !selected
            .iter()
            .any(|platform| platform == &Platform::AdgCbAndroid)
    );

    let custom = PlatformRegistry::builder()
        .with_group(
            PlatformGroupDefinition::new("restricted_chrome", [Platform::AdgExtChrome])
                .with_override(
                    SyntaxFeature::network_modifier("domain"),
                    FeatureSupport::Removed,
                ),
        )
        .build()
        .expect("group");
    let support = custom
        .support_expression(
            "restricted_chrome",
            SyntaxFeature::network_modifier("domain"),
        )
        .expect("group expression support");
    assert_eq!(support[0].support, FeatureSupport::Removed);
}

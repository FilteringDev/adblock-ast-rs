use adblock_ast::compatibility_tables::{
    SpecificPlatform, extended_css_action, extended_css_action_support, extended_css_operator,
    extended_css_operator_by_kind, extended_css_operator_support, extended_css_platform_dialect,
};
use adblock_ast::{
    ExtendedCssArgumentShape, ExtendedCssDialect, ExtendedCssOperatorKind, ExtendedCssPlacement,
    ExtendedCssRuntimeNeed, FeatureSupport, Platform, PlatformDefinition, PlatformQueryError,
    PlatformRegistry, SyntaxFeature,
};

#[test]
fn resolves_canonical_and_alias_spelling_with_closed_world_lookup() {
    assert!(extended_css_operator("missing").is_none());
    assert!(extended_css_action("missing-action").is_none());

    for alias in ["has-text", "contains", "-abp-contains"] {
        let capability = extended_css_operator(alias).expect(alias);
        assert_eq!(capability.canonical_name, "has-text");
    }
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::AbpExtChrome, "contains"),
        FeatureSupport::Unsupported
    );
    for name in ["has-text", "-abp-contains"] {
        assert_eq!(
            extended_css_operator_support(SpecificPlatform::AbpExtChrome, name),
            FeatureSupport::Supported,
            "{name}"
        );
    }
    assert_eq!(
        extended_css_operator_by_kind(ExtendedCssOperatorKind::Upward).canonical_name,
        "upward"
    );
    assert_eq!(
        extended_css_operator("nth-ancestor").unwrap().argument,
        ExtendedCssArgumentShape::IntegerOrSelector
    );
    assert_eq!(
        extended_css_action("remove-attr").unwrap().placement,
        ExtendedCssPlacement::Final
    );
}

#[test]
fn capability_records_expose_argument_placement_and_runtime_needs() {
    let has = extended_css_operator("has").unwrap();
    assert_eq!(has.argument, ExtendedCssArgumentShape::Selector);
    assert!(has.argument_required);
    assert!(!has.empty_argument_allowed);
    assert!(has.runtime_needs.contains(&ExtendedCssRuntimeNeed::Dom));

    let xpath = extended_css_operator("xpath").unwrap();
    assert!(xpath.runtime_needs.contains(&ExtendedCssRuntimeNeed::XPath));
    assert_eq!(xpath.placement, ExtendedCssPlacement::Anywhere);

    let remove = extended_css_action("remove").unwrap();
    assert_eq!(remove.argument, ExtendedCssArgumentShape::None);
    assert!(remove.empty_argument_allowed);
    assert_eq!(remove.placement, ExtendedCssPlacement::Final);
    for action in ["remove-attr", "remove-class"] {
        assert!(
            extended_css_action(action)
                .unwrap()
                .forbids_quoted_or_regex_argument_prefix(ExtendedCssDialect::Brave)
        );
        assert!(
            !extended_css_action(action)
                .unwrap()
                .forbids_quoted_or_regex_argument_prefix(ExtendedCssDialect::UBlockOrigin)
        );
    }
    let style = extended_css_action("style").unwrap();
    assert!(style.requires_safe_style_declarations(ExtendedCssDialect::Brave));

    let has_text = extended_css_operator("has-text").unwrap();
    assert!(has_text.empty_argument_allowed);
    assert!(has_text.allows_empty_argument(ExtendedCssDialect::UBlockOrigin));
    assert!(!has_text.allows_empty_argument(ExtendedCssDialect::AdGuard));
    assert_eq!(
        extended_css_operator("matches-media").unwrap().placement,
        ExtendedCssPlacement::Anywhere
    );

    let abp_properties = extended_css_operator("-abp-properties").unwrap();
    assert_eq!(abp_properties.argument, ExtendedCssArgumentShape::Pattern);
    assert!(
        abp_properties
            .runtime_needs
            .contains(&ExtendedCssRuntimeNeed::ComputedCss)
    );
    assert!(
        !abp_properties
            .runtime_needs
            .contains(&ExtendedCssRuntimeNeed::Property)
    );
}

#[test]
fn separates_semantic_property_kind_from_product_source_spelling() {
    let property = extended_css_operator("matches-property").unwrap();
    assert_eq!(
        property.source_name(ExtendedCssDialect::AdGuard),
        Some("matches-property")
    );
    assert_eq!(
        property.source_name(ExtendedCssDialect::UBlockOrigin),
        Some("matches-prop")
    );
    assert!(property.admits_source_name(ExtendedCssDialect::UBlockOrigin, "matches-prop"));
    assert!(!property.admits_source_name(ExtendedCssDialect::UBlockOrigin, "matches-property"));
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::UboExtChrome, "matches-prop"),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::UboExtChrome, "matches-property"),
        FeatureSupport::Unsupported
    );
}

#[test]
fn dialect_support_preserves_product_differences_and_removed_states() {
    let has_text = extended_css_operator("has-text").unwrap();
    for dialect in [
        ExtendedCssDialect::AdGuard,
        ExtendedCssDialect::UBlockOrigin,
        ExtendedCssDialect::AdblockPlus,
        ExtendedCssDialect::Brave,
        ExtendedCssDialect::WBlock,
    ] {
        assert_eq!(has_text.support(dialect), FeatureSupport::Supported);
    }

    let if_not = extended_css_operator("if-not").unwrap();
    assert_eq!(
        if_not.support(ExtendedCssDialect::AdGuard),
        FeatureSupport::Removed
    );
    assert_eq!(
        if_not.support(ExtendedCssDialect::UBlockOrigin),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_operator("-abp-properties")
            .unwrap()
            .support(ExtendedCssDialect::AdblockPlus),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_operator("-abp-properties")
            .unwrap()
            .support(ExtendedCssDialect::Brave),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_operator("content")
            .unwrap()
            .support(ExtendedCssDialect::WBlock),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_operator("content")
            .unwrap()
            .support(ExtendedCssDialect::UBlockOrigin),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_operator("content")
            .unwrap()
            .support(ExtendedCssDialect::AdGuard),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_operator("if")
            .unwrap()
            .support(ExtendedCssDialect::Brave),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_operator("matches-path")
            .unwrap()
            .support(ExtendedCssDialect::Brave),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_operator("xpath")
            .unwrap()
            .support(ExtendedCssDialect::AdGuard),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_action("style")
            .unwrap()
            .support(ExtendedCssDialect::AdGuard),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_operator("empty-trimmed")
            .unwrap()
            .support(ExtendedCssDialect::AdGuard),
        FeatureSupport::Supported
    );
    for dialect in [
        ExtendedCssDialect::UBlockOrigin,
        ExtendedCssDialect::Brave,
        ExtendedCssDialect::WBlock,
    ] {
        assert_eq!(
            extended_css_operator("empty-trimmed")
                .unwrap()
                .support(dialect),
            FeatureSupport::Unsupported
        );
    }
}

#[test]
fn built_in_platform_support_handles_runtime_content_blocker_and_unavailable_targets() {
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::AdgExtChrome, "matches-attr"),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::UboExtChrome, "if-not"),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::UboExtChrome, "content"),
        FeatureSupport::Supported
    );
    for platform in [
        SpecificPlatform::UboExtChromeMv3,
        SpecificPlatform::UboExtOperaMv3,
        SpecificPlatform::UboExtEdgeMv3,
        SpecificPlatform::UboExtFirefoxMv3,
        SpecificPlatform::UboExtSafariMv3,
    ] {
        assert!(platform.is_ublock_origin_lite());
        assert_eq!(
            extended_css_operator_support(platform, "content"),
            FeatureSupport::Unsupported,
            "{platform:?}"
        );
    }
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::AbpExtChrome, "-abp-properties"),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::WblockCbMacos, "watch-attr"),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::WblockExtSafariMacos, "watch-attr"),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_action_support(SpecificPlatform::WblockCbMacos, "style"),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_action_support(SpecificPlatform::WblockExtSafariMacos, "style"),
        FeatureSupport::Supported
    );
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::WblockExtSafariMacos, "content"),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::AdgCbSafari, "upward"),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_action_support(SpecificPlatform::AdgCbSafari, "remove"),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::AdgExtFirefoxMv3, "has-text"),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        extended_css_operator_support(SpecificPlatform::UboExtChrome, "future"),
        FeatureSupport::Unknown
    );
    for platform in [
        SpecificPlatform::BraveOsLinux,
        SpecificPlatform::BraveOsWindows,
        SpecificPlatform::BraveOsMacos,
        SpecificPlatform::BraveOsAndroid,
        SpecificPlatform::BraveOsIos,
    ] {
        assert_eq!(
            extended_css_platform_dialect(platform),
            ExtendedCssDialect::Brave
        );
        assert_eq!(
            extended_css_operator_support(platform, "if"),
            FeatureSupport::Unsupported
        );
    }
    for platform in [
        SpecificPlatform::FirefoxOsLinux,
        SpecificPlatform::FirefoxOsWindows,
        SpecificPlatform::FirefoxOsMacos,
        SpecificPlatform::FirefoxOsAndroid,
    ] {
        assert_eq!(
            extended_css_platform_dialect(platform),
            ExtendedCssDialect::UBlockOrigin
        );
        assert_eq!(
            extended_css_operator_support(platform, "has-text"),
            FeatureSupport::Unsupported
        );
    }
}

#[test]
fn registry_support_and_custom_overrides_use_extended_css_feature_tags() {
    let base = PlatformRegistry::builder().build().unwrap();
    for platform in [
        Platform::FirefoxOsLinux,
        Platform::FirefoxOsWindows,
        Platform::FirefoxOsMacos,
        Platform::FirefoxOsAndroid,
    ] {
        assert_eq!(
            base.concrete_support(platform, SyntaxFeature::extended_css_operator("has-text"),)
                .unwrap(),
            FeatureSupport::Unsupported
        );
    }
    assert_eq!(
        base.concrete_support(
            Platform::UboExtChrome,
            SyntaxFeature::extended_css_operator("watch-attrs"),
        )
        .unwrap(),
        FeatureSupport::Supported
    );
    assert_eq!(
        base.concrete_support(
            Platform::WblockCbMacos,
            SyntaxFeature::extended_css_operator("has-text"),
        )
        .unwrap(),
        FeatureSupport::Unsupported
    );
    assert_eq!(
        base.concrete_support(
            Platform::WblockExtSafariMacos,
            SyntaxFeature::extended_css_operator("has-text"),
        )
        .unwrap(),
        FeatureSupport::Supported
    );
    let unknown = base
        .concrete_support(
            Platform::UboExtChrome,
            SyntaxFeature::extended_css_operator("future"),
        )
        .expect_err("unknown feature must fail closed");
    assert!(matches!(
        unknown,
        PlatformQueryError::UndefinedSupport { .. }
    ));

    let operator = SyntaxFeature::extended_css_operator("if");
    let custom = PlatformDefinition::new("abp-with-if", Platform::AbpExtChrome)
        .with_support(operator.clone(), FeatureSupport::Supported);
    let registry = PlatformRegistry::builder()
        .platform(custom)
        .build()
        .unwrap();
    assert_eq!(
        registry
            .concrete_support(Platform::custom("abp-with-if"), operator)
            .unwrap(),
        FeatureSupport::Supported
    );
}

use std::collections::{HashMap, HashSet};

use crate::compatibility_tables::{
    CompatibilityRecord, CompatibilityTable, JsonPathDialect, RegexContextBehavior,
    SpecificPlatform, modifiers, redirects, reserved_platform_availability, scriptlets,
};
use crate::nodes::AdblockProduct;
use crate::regex::RegexContext;

use super::*;

pub(super) const PLATFORM_NAME_ERROR: &str = "name must start with a lowercase ASCII letter and contain only lowercase ASCII letters, digits, '_' or '-'";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RegisteredPlatform {
    pub(super) value: Platform,
    pub(super) specific: SpecificPlatform,
    pub(super) overrides: HashMap<SyntaxFeature, FeatureSupport>,
    pub(super) regex_overrides: HashMap<RegexContext, RegexContextBehavior>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ExpandedGroupMember {
    pub(super) platform: Platform,
    pub(super) overrides: HashMap<SyntaxFeature, FeatureSupport>,
    pub(super) regex_overrides: HashMap<RegexContext, RegexContextBehavior>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RegisteredGroup {
    pub(super) members: Vec<ExpandedGroupMember>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RawPlatformDefinition {
    pub(super) base: Platform,
    pub(super) overrides: HashMap<SyntaxFeature, FeatureSupport>,
    pub(super) regex_overrides: HashMap<RegexContext, RegexContextBehavior>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RawGroupDefinition {
    pub(super) members: Vec<PlatformQuery>,
    pub(super) overrides: HashMap<SyntaxFeature, FeatureSupport>,
    pub(super) regex_overrides: HashMap<RegexContext, RegexContextBehavior>,
}

pub(super) fn validate_platform_name(name: &str) -> Result<(), PlatformDefinitionError> {
    let mut bytes = name.bytes();
    if !bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        || !bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
    {
        return Err(PlatformDefinitionError::InvalidName {
            name: name.to_owned(),
            reason: PLATFORM_NAME_ERROR,
        });
    }
    Ok(())
}

pub(super) fn reject_reserved_platform_name(name: &str) -> Result<(), PlatformDefinitionError> {
    if let Some(availability) = reserved_platform_availability(name) {
        return Err(PlatformDefinitionError::ReservedName {
            name: name.to_owned(),
            availability,
        });
    }
    Ok(())
}

pub(super) fn reject_custom_platform_name(name: &str) -> Result<(), PlatformDefinitionError> {
    if SpecificPlatform::from_name(name).is_some() || PlatformGroup::from_name(name).is_some() {
        return Err(PlatformDefinitionError::DuplicateName {
            name: name.to_owned(),
        });
    }
    reject_reserved_platform_name(name)
}

pub(super) fn validate_query_name(name: &str) -> Result<(), PlatformQueryError> {
    validate_platform_name(name).map_err(|error| match error {
        PlatformDefinitionError::InvalidName { name, reason } => {
            PlatformQueryError::InvalidName { name, reason }
        }
        _ => unreachable!("platform-name validation only emits InvalidName"),
    })
}

pub(super) fn claim_name(
    claimed: &mut HashMap<String, &'static str>,
    name: &str,
) -> Result<(), PlatformDefinitionError> {
    if claimed.contains_key(name) {
        return Err(PlatformDefinitionError::DuplicateName {
            name: name.to_owned(),
        });
    }
    reject_custom_platform_name(name)?;
    claimed.insert(name.to_owned(), "custom");
    Ok(())
}

pub(super) fn compile_overrides(
    owner: &str,
    overrides: Vec<(SyntaxFeature, FeatureSupport)>,
) -> Result<HashMap<SyntaxFeature, FeatureSupport>, PlatformDefinitionError> {
    let mut compiled = HashMap::new();
    for (feature, support) in overrides {
        if let Some(previous) = compiled.insert(feature.clone(), support)
            && previous != support
        {
            return Err(PlatformDefinitionError::ConflictingOverride {
                owner: owner.to_owned(),
                platform: None,
                feature,
                previous,
                current: support,
            });
        }
    }
    Ok(compiled)
}

pub(super) fn compile_regex_overrides(
    owner: &str,
    overrides: Vec<(RegexContext, RegexContextBehavior)>,
) -> Result<HashMap<RegexContext, RegexContextBehavior>, PlatformDefinitionError> {
    let mut compiled = HashMap::new();
    for (context, behavior) in overrides {
        if let Some(previous) = compiled.insert(context, behavior.clone())
            && previous != behavior
        {
            return Err(PlatformDefinitionError::ConflictingRegexOverride {
                owner: owner.to_owned(),
                platform: None,
                context,
                previous,
                current: behavior,
            });
        }
    }
    Ok(compiled)
}

pub(super) fn reject_duplicate_direct_members(
    group: &str,
    members: &[PlatformQuery],
) -> Result<(), PlatformDefinitionError> {
    let mut seen = HashSet::new();
    for member in members {
        if !seen.insert(member) {
            return Err(PlatformDefinitionError::DuplicateMember {
                group: group.to_owned(),
                member: member.to_string(),
            });
        }
    }
    Ok(())
}

pub(super) fn resolve_custom_platform(
    name: &str,
    definitions: &HashMap<String, RawPlatformDefinition>,
    resolved: &mut HashMap<String, RegisteredPlatform>,
    path: &mut Vec<String>,
) -> Result<RegisteredPlatform, PlatformDefinitionError> {
    if let Some(platform) = resolved.get(name) {
        return Ok(platform.clone());
    }

    if let Some(position) = path.iter().position(|item| item == name) {
        let mut cycle = path[position..].to_vec();
        cycle.push(name.to_owned());
        return Err(PlatformDefinitionError::InheritanceCycle { cycle });
    }

    let definition = definitions
        .get(name)
        .expect("custom platform resolver receives a known definition");
    path.push(name.to_owned());
    let base = match &definition.base {
        Platform::Custom(base_name) => {
            let key = base_name.to_string();
            if let Some(platform) = resolved.get(&key) {
                platform.clone()
            } else if definitions.contains_key(&key) {
                resolve_custom_platform(&key, definitions, resolved, path)?
            } else {
                return Err(PlatformDefinitionError::UnknownBase {
                    platform: name.to_owned(),
                    base: key,
                });
            }
        }
        base => {
            let key = base.as_str();
            resolved
                .get(key)
                .expect("all built-in platforms are registered")
                .clone()
        }
    };

    let mut overrides = base.overrides;
    for (feature, support) in &definition.overrides {
        overrides.insert(feature.clone(), *support);
    }
    let mut regex_overrides = base.regex_overrides;
    for (context, behavior) in &definition.regex_overrides {
        regex_overrides.insert(*context, behavior.clone());
    }
    let registered = RegisteredPlatform {
        value: Platform::custom(name),
        specific: base.specific,
        overrides,
        regex_overrides,
    };
    path.pop();
    resolved.insert(name.to_owned(), registered.clone());
    Ok(registered)
}

pub(super) fn resolve_custom_group(
    name: &str,
    platform_definitions: &HashMap<String, RawPlatformDefinition>,
    group_definitions: &HashMap<String, RawGroupDefinition>,
    platforms: &HashMap<String, RegisteredPlatform>,
    groups: &mut HashMap<String, RegisteredGroup>,
    path: &mut Vec<String>,
) -> Result<RegisteredGroup, PlatformDefinitionError> {
    if let Some(group) = groups.get(name) {
        return Ok(group.clone());
    }
    if let Some(position) = path.iter().position(|item| item == name) {
        let mut cycle = path[position..].to_vec();
        cycle.push(name.to_owned());
        return Err(PlatformDefinitionError::GroupCycle { cycle });
    }

    let definition = group_definitions
        .get(name)
        .expect("custom group resolver receives a known definition");
    path.push(name.to_owned());
    let mut members: Vec<ExpandedGroupMember> = Vec::new();
    for member in &definition.members {
        let expanded = expand_definition_member(
            name,
            member,
            platform_definitions,
            group_definitions,
            platforms,
            groups,
            path,
        )?;
        for candidate in expanded {
            if let Some(position) = members
                .iter()
                .position(|existing| existing.platform == candidate.platform)
            {
                merge_group_overrides(
                    name,
                    &candidate.platform,
                    &mut members[position].overrides,
                    &candidate.overrides,
                )?;
                merge_group_regex_overrides(
                    name,
                    &candidate.platform,
                    &mut members[position].regex_overrides,
                    &candidate.regex_overrides,
                )?;
                continue;
            }
            members.push(candidate);
        }
    }
    for member in &mut members {
        merge_group_overrides(
            name,
            &member.platform,
            &mut member.overrides,
            &definition.overrides,
        )?;
        merge_group_regex_overrides(
            name,
            &member.platform,
            &mut member.regex_overrides,
            &definition.regex_overrides,
        )?;
    }
    path.pop();
    let registered = RegisteredGroup { members };
    groups.insert(name.to_owned(), registered.clone());
    Ok(registered)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn expand_definition_member(
    owner: &str,
    member: &PlatformQuery,
    platform_definitions: &HashMap<String, RawPlatformDefinition>,
    group_definitions: &HashMap<String, RawGroupDefinition>,
    platforms: &HashMap<String, RegisteredPlatform>,
    groups: &mut HashMap<String, RegisteredGroup>,
    path: &mut Vec<String>,
) -> Result<Vec<ExpandedGroupMember>, PlatformDefinitionError> {
    let (name, forced_kind) = match member {
        PlatformQuery::Platform(platform) => (platform.as_str(), Some(false)),
        PlatformQuery::Group(group) => (group.as_str(), Some(true)),
        PlatformQuery::Name(name) => (name.as_ref(), None),
    };

    let direct_platform = platforms.get(name).map(|platform| ExpandedGroupMember {
        platform: platform.value.clone(),
        overrides: HashMap::new(),
        regex_overrides: HashMap::new(),
    });
    if forced_kind != Some(true)
        && let Some(platform) = direct_platform
    {
        return Ok(vec![platform]);
    }

    if forced_kind != Some(false) {
        if let Some(group) = groups.get(name) {
            return Ok(group.members.clone());
        }
        if group_definitions.contains_key(name) {
            return Ok(resolve_custom_group(
                name,
                platform_definitions,
                group_definitions,
                platforms,
                groups,
                path,
            )?
            .members);
        }
    }

    Err(PlatformDefinitionError::UnknownMember {
        group: owner.to_owned(),
        member: name.to_owned(),
    })
}

pub(super) fn merge_group_overrides(
    owner: &str,
    platform: &Platform,
    target: &mut HashMap<SyntaxFeature, FeatureSupport>,
    overrides: &HashMap<SyntaxFeature, FeatureSupport>,
) -> Result<(), PlatformDefinitionError> {
    for (feature, support) in overrides {
        if let Some(previous) = target.insert(feature.clone(), *support)
            && previous != *support
        {
            return Err(PlatformDefinitionError::ConflictingOverride {
                owner: owner.to_owned(),
                platform: Some(platform.to_string()),
                feature: feature.clone(),
                previous,
                current: *support,
            });
        }
    }
    Ok(())
}

pub(super) fn merge_group_regex_overrides(
    owner: &str,
    platform: &Platform,
    target: &mut HashMap<RegexContext, RegexContextBehavior>,
    overrides: &HashMap<RegexContext, RegexContextBehavior>,
) -> Result<(), PlatformDefinitionError> {
    for (context, behavior) in overrides {
        if let Some(previous) = target.insert(*context, behavior.clone())
            && previous != behavior.clone()
        {
            return Err(PlatformDefinitionError::ConflictingRegexOverride {
                owner: owner.to_owned(),
                platform: Some(platform.to_string()),
                context: *context,
                previous,
                current: behavior.clone(),
            });
        }
    }
    Ok(())
}

pub(super) fn built_in_support(
    platform: SpecificPlatform,
    feature: &SyntaxFeature,
) -> FeatureSupport {
    if platform.product() == AdblockProduct::Firefox {
        return match feature {
            SyntaxFeature::RuleFamily(family) => rule_family_support(platform, *family),
            SyntaxFeature::NetworkModifier(name) => table_support(modifiers(), name, platform),
            SyntaxFeature::Redirect(_)
            | SyntaxFeature::ScriptletInjection(_)
            | SyntaxFeature::CosmeticModifier(_)
            | SyntaxFeature::SelectorDialect(_)
            | SyntaxFeature::ExtendedCssOperator(_)
            | SyntaxFeature::ExtendedCssAction(_)
            | SyntaxFeature::JsonPathDialect(_)
            | SyntaxFeature::TrustGatedSyntax(_) => FeatureSupport::Unsupported,
        };
    }
    match feature {
        SyntaxFeature::RuleFamily(family) => rule_family_support(platform, *family),
        SyntaxFeature::NetworkModifier(name) => {
            if name.as_ref() == "addheader" {
                if platform.product() == AdblockProduct::AdblockPlus {
                    FeatureSupport::Supported
                } else {
                    FeatureSupport::Unsupported
                }
            } else if platform.is_wblock_content_blocker()
                && matches!(name.as_ref(), "redirect" | "redirect-rule" | "rewrite")
            {
                FeatureSupport::Unsupported
            } else {
                table_support(modifiers(), name, platform)
            }
        }
        SyntaxFeature::Redirect(_) if platform.is_wblock_content_blocker() => {
            FeatureSupport::Unsupported
        }
        SyntaxFeature::Redirect(name) => table_support(redirects(), name, platform),
        SyntaxFeature::ScriptletInjection(name) => {
            if platform.is_wblock_content_blocker() {
                FeatureSupport::Unsupported
            } else if platform.product() == AdblockProduct::WBlock {
                wblock_scriptlet_compat_name(name.as_ref()).map_or(
                    FeatureSupport::Unsupported,
                    |name| {
                        if scriptlets().exists_any(name) {
                            table_support(scriptlets(), name, platform)
                        } else {
                            FeatureSupport::Supported
                        }
                    },
                )
            } else {
                table_support(scriptlets(), name, platform)
            }
        }
        SyntaxFeature::CosmeticModifier(name) => cosmetic_modifier_support(platform, name),
        SyntaxFeature::SelectorDialect(dialect) => selector_dialect_support(platform, *dialect),
        SyntaxFeature::ExtendedCssOperator(name) => {
            crate::compatibility_tables::extended_css_operator_support(platform, name)
        }
        SyntaxFeature::ExtendedCssAction(name) => {
            crate::compatibility_tables::extended_css_action_support(platform, name)
        }
        SyntaxFeature::JsonPathDialect(dialect) => json_path_dialect_support(platform, *dialect),
        SyntaxFeature::TrustGatedSyntax(syntax) => trust_gated_support(platform, syntax),
    }
}

fn wblock_scriptlet_compat_name(name: &str) -> Option<&str> {
    crate::compatibility_tables::wblock_scriptlet_name(name)
}

pub(super) fn rule_family_support(
    platform: SpecificPlatform,
    family: RuleFamily,
) -> FeatureSupport {
    use RuleFamily::{
        Comment, Cosmetic, CssInjection, ElementHiding, Host, HtmlFiltering, JsInjection, Network,
        ScriptletInjection,
    };

    let known = if platform.product() == AdblockProduct::Firefox {
        matches!(family, Network | Comment)
    } else {
        match family {
            Network | Cosmetic | Comment => true,
            Host => matches!(
                platform.product(),
                AdblockProduct::Brave | AdblockProduct::WBlock
            ),
            ElementHiding => true,
            CssInjection => !platform.is_wblock_content_blocker(),
            HtmlFiltering => {
                !matches!(
                    platform.product(),
                    AdblockProduct::WBlock | AdblockProduct::Brave
                ) && (platform.accepts_syntax(crate::nodes::AdblockSyntax::AdGuard)
                    || platform.accepts_syntax(crate::nodes::AdblockSyntax::UBlockOrigin))
            }
            JsInjection => {
                !platform.is_wblock_content_blocker()
                    && platform.accepts_syntax(crate::nodes::AdblockSyntax::AdGuard)
            }
            ScriptletInjection => {
                !platform.is_wblock_content_blocker()
                    && (platform.accepts_syntax(crate::nodes::AdblockSyntax::AdGuard)
                        || platform.accepts_syntax(crate::nodes::AdblockSyntax::UBlockOrigin)
                        || platform.accepts_syntax(crate::nodes::AdblockSyntax::AdblockPlus))
            }
        }
    };
    if known {
        FeatureSupport::Supported
    } else {
        FeatureSupport::Unsupported
    }
}

pub(super) fn table_support<T: CompatibilityRecord + 'static>(
    table: &CompatibilityTable<T>,
    name: &str,
    platform: SpecificPlatform,
) -> FeatureSupport {
    if T::uses_consumer_catalog(platform) {
        return direct_table_support(table, name, platform);
    }
    if matches!(
        platform.product(),
        AdblockProduct::WBlock | AdblockProduct::Brave | AdblockProduct::Firefox
    ) {
        let mut lifecycle = FeatureSupport::Unsupported;
        let sources = if platform.product() != AdblockProduct::WBlock {
            [
                Some(SpecificPlatform::UboExtChrome),
                Some(SpecificPlatform::AbpExtChrome),
                None,
            ]
        } else {
            [
                Some(SpecificPlatform::UboExtChrome),
                Some(SpecificPlatform::AdgExtChrome),
                Some(SpecificPlatform::AbpExtChrome),
            ]
        };
        for source in sources.into_iter().flatten() {
            match direct_table_support(table, name, source) {
                FeatureSupport::Supported => return FeatureSupport::Supported,
                FeatureSupport::Deprecated => lifecycle = FeatureSupport::Deprecated,
                FeatureSupport::Removed => {
                    if lifecycle == FeatureSupport::Unsupported {
                        lifecycle = FeatureSupport::Removed;
                    }
                }
                FeatureSupport::Unsupported | FeatureSupport::Unknown => {}
            }
        }
        return if table.exists_any(name) {
            lifecycle
        } else {
            FeatureSupport::Unknown
        };
    }
    direct_table_support(table, name, platform)
}

pub(super) fn direct_table_support<T: CompatibilityRecord + 'static>(
    table: &CompatibilityTable<T>,
    name: &str,
    platform: SpecificPlatform,
) -> FeatureSupport {
    if T::uses_consumer_catalog(platform) {
        let Some(data) = table.single(name, platform) else {
            return if table.exists_any(name) || T::consumer_name_known(name, platform) {
                FeatureSupport::Unsupported
            } else {
                FeatureSupport::Unknown
            };
        };
        return lifecycle_support(data);
    }
    if !table.exists(name, platform.mask()) {
        return if table.exists_any(name) {
            FeatureSupport::Unsupported
        } else {
            FeatureSupport::Unknown
        };
    }
    let data = table
        .single(name, platform)
        .expect("an existing exact-name variant has platform data");
    lifecycle_support(data)
}

fn lifecycle_support<T: CompatibilityRecord>(data: &T) -> FeatureSupport {
    let metadata = data.metadata();
    if metadata.removed {
        FeatureSupport::Removed
    } else if metadata.deprecated {
        FeatureSupport::Deprecated
    } else {
        FeatureSupport::Supported
    }
}

pub(super) fn cosmetic_modifier_support(platform: SpecificPlatform, name: &str) -> FeatureSupport {
    if name == "matches-path" && platform.accepts_syntax(crate::nodes::AdblockSyntax::UBlockOrigin)
    {
        FeatureSupport::Supported
    } else if platform.accepts_syntax(crate::nodes::AdblockSyntax::AdGuard) {
        table_support(modifiers(), name, platform)
    } else if platform.accepts_syntax(crate::nodes::AdblockSyntax::UBlockOrigin) {
        if modifiers().exists_any(name) {
            FeatureSupport::Unsupported
        } else {
            FeatureSupport::Unknown
        }
    } else {
        match platform.product() {
            AdblockProduct::AdblockPlus => {
                if modifiers().exists_any(name) || name == "matches-path" {
                    FeatureSupport::Unsupported
                } else {
                    FeatureSupport::Unknown
                }
            }
            AdblockProduct::AdGuard
            | AdblockProduct::UBlockOrigin
            | AdblockProduct::WBlock
            | AdblockProduct::Brave
            | AdblockProduct::Firefox => FeatureSupport::Unknown,
        }
    }
}

pub(super) fn selector_dialect_support(
    platform: SpecificPlatform,
    dialect: SelectorDialect,
) -> FeatureSupport {
    let syntax = match dialect {
        SelectorDialect::CommonCss => return FeatureSupport::Supported,
        SelectorDialect::AdGuard => crate::nodes::AdblockSyntax::AdGuard,
        SelectorDialect::UBlockOrigin => crate::nodes::AdblockSyntax::UBlockOrigin,
        SelectorDialect::AdblockPlus => crate::nodes::AdblockSyntax::AdblockPlus,
    };
    if platform.accepts_syntax(syntax) {
        FeatureSupport::Supported
    } else {
        FeatureSupport::Unsupported
    }
}

pub(super) fn json_path_dialect_support(
    platform: SpecificPlatform,
    dialect: JsonPathDialect,
) -> FeatureSupport {
    let syntax = match dialect {
        JsonPathDialect::AdGuard => crate::nodes::AdblockSyntax::AdGuard,
        JsonPathDialect::UBlockOrigin => crate::nodes::AdblockSyntax::UBlockOrigin,
        JsonPathDialect::AdblockPlus => crate::nodes::AdblockSyntax::AdblockPlus,
    };
    if platform.accepts_syntax(syntax) {
        FeatureSupport::Supported
    } else {
        FeatureSupport::Unsupported
    }
}

pub(super) fn trust_gated_support(
    platform: SpecificPlatform,
    syntax: &TrustGatedSyntax,
) -> FeatureSupport {
    if platform.is_wblock_content_blocker() && matches!(syntax, TrustGatedSyntax::Scriptlet(_)) {
        return FeatureSupport::Unsupported;
    }
    match syntax {
        TrustGatedSyntax::RawJavaScript => {
            if matches!(
                platform.product(),
                AdblockProduct::AdGuard | AdblockProduct::WBlock
            ) {
                if platform.product() == AdblockProduct::WBlock
                    && (platform.is_wblock_content_blocker()
                        || !crate::compatibility_tables::WBLOCK_TRUSTED_SCRIPTLETS
                            .contains(&"adg:js"))
                {
                    FeatureSupport::Unsupported
                } else {
                    FeatureSupport::Supported
                }
            } else {
                FeatureSupport::Unsupported
            }
        }
        TrustGatedSyntax::Scriptlet(name) => {
            if platform.product() == AdblockProduct::Brave {
                let Some(data) = scriptlets().single(name, platform) else {
                    return if scriptlets().exists_any(name) {
                        FeatureSupport::Unsupported
                    } else {
                        FeatureSupport::Unknown
                    };
                };
                return if data.metadata.removed {
                    FeatureSupport::Removed
                } else if data.metadata.deprecated {
                    FeatureSupport::Deprecated
                } else if data.requires_trust {
                    FeatureSupport::Supported
                } else {
                    FeatureSupport::Unsupported
                };
            }
            if matches!(platform.product(), AdblockProduct::WBlock) {
                let mut result = FeatureSupport::Unsupported;
                let sources = [
                    Some(SpecificPlatform::UboExtChrome),
                    Some(SpecificPlatform::AdgExtChrome),
                    Some(SpecificPlatform::AbpExtChrome),
                ];
                for source in sources.into_iter().flatten() {
                    if let Some(data) = scriptlets().single(name, source)
                        && scriptlets().exists(name, source.mask())
                    {
                        let candidate = if data.metadata.removed {
                            FeatureSupport::Removed
                        } else if data.metadata.deprecated {
                            FeatureSupport::Deprecated
                        } else if data.requires_trust {
                            FeatureSupport::Supported
                        } else {
                            FeatureSupport::Unsupported
                        };
                        if candidate == FeatureSupport::Supported {
                            return candidate;
                        }
                        if candidate == FeatureSupport::Deprecated
                            || result == FeatureSupport::Unsupported
                        {
                            result = candidate;
                        }
                    }
                }
                return if scriptlets().exists_any(name) {
                    result
                } else {
                    FeatureSupport::Unknown
                };
            }
            if !scriptlets().exists(name, platform.mask()) {
                return table_support(scriptlets(), name, platform);
            }
            let Some(data) = scriptlets().single(name, platform) else {
                return FeatureSupport::Unknown;
            };
            if data.metadata.removed {
                FeatureSupport::Removed
            } else if data.metadata.deprecated {
                FeatureSupport::Deprecated
            } else if data.requires_trust || platform.product() == AdblockProduct::AdGuard {
                FeatureSupport::Supported
            } else {
                FeatureSupport::Unsupported
            }
        }
        TrustGatedSyntax::JsonPathAssignment(dialect) => {
            json_path_dialect_support(platform, *dialect)
        }
        TrustGatedSyntax::Custom(_) => FeatureSupport::Unknown,
    }
}

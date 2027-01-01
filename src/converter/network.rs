use std::collections::HashSet;

use crate::compatibility_tables::{
    RedirectData, ResourceType, SpecificPlatform, modifiers, redirects,
};
use crate::errors::{ConversionError, ConversionErrorKind};
use crate::nodes::{AdblockProduct, Modifier, ModifierList, NetworkRule, Rule};

use super::orchestration::ConversionOptions;
use super::shared::{error_at, semantic_modifier};

pub(super) fn convert_network(
    network: &NetworkRule,
    options: &ConversionOptions,
) -> Result<Vec<Rule>, ConversionError> {
    if let NetworkRule::Host(rule) = network {
        if crate::compatibility_tables::host_rule_max_hostnames(options.target).is_none() {
            return Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                "hosts-file rules have no proven adblock network conversion",
                network.metadata().span,
            ));
        }
        return Ok(vec![Rule::Network(NetworkRule::Host(rule.clone()))]);
    }
    let NetworkRule::Basic(rule) = network else {
        unreachable!("all network rule variants handled");
    };
    let mut output = rule.clone();
    if let Some(list) = &mut output.modifiers {
        convert_modifier_list(list, rule.exception, options)?;
        if list.children.is_empty() {
            return Err(error_at(
                ConversionErrorKind::IncompatibleModifier,
                "network modifier conversion produced an empty list",
                list.span.or(rule.metadata.span),
            ));
        }
    }
    if output == *rule {
        Ok(vec![Rule::Network(NetworkRule::Basic(rule.clone()))])
    } else {
        Ok(vec![Rule::Network(NetworkRule::Basic(output))])
    }
}

fn convert_modifier_list(
    list: &mut ModifierList,
    rule_exception: bool,
    options: &ConversionOptions,
) -> Result<(), ConversionError> {
    let original = list.clone();
    let mut converted = Vec::new();
    let merge_csp = options.target_output_product() == AdblockProduct::AdGuard
        && original.children.iter().any(|modifier| {
            matches!(
                modifier.name.value.as_str(),
                "inline-font" | "inline-script"
            )
        });
    for modifier in &original.children {
        converted.extend(convert_modifier(modifier, rule_exception, options)?);
    }
    if merge_csp {
        let mut values = Vec::new();
        if let Some(modifier) = converted
            .iter()
            .find(|modifier| modifier.name.value == "csp" && modifier.exception)
        {
            return Err(error_at(
                ConversionErrorKind::IncompatibleModifier,
                "negated inline CSP modifiers cannot be represented in AdGuard",
                modifier.span.or(list.span),
            ));
        }
        converted.retain(|modifier| {
            if modifier.name.value == "csp"
                && let Some(value) = &modifier.value
            {
                values.push(value.value.clone());
                return false;
            }
            true
        });
        if !values.is_empty() {
            converted.push(semantic_modifier("csp", Some(&values.join("; ")), false));
        }
    }
    deduplicate_modifiers(&mut converted);

    if matches!(
        options.target_output_product(),
        AdblockProduct::UBlockOrigin
    ) {
        add_ubo_redirect_types(&mut converted, options.target, list.span)?;
    }
    list.children = converted;
    Ok(())
}

fn convert_modifier(
    modifier: &Modifier,
    rule_exception: bool,
    options: &ConversionOptions,
) -> Result<Vec<Modifier>, ConversionError> {
    let source_name = modifier.name.value.as_str();
    if source_name == "addheader" && options.target_output_product() == AdblockProduct::AdblockPlus
    {
        return Ok(vec![modifier.clone()]);
    }

    if let Some(first_party) = party_polarity(source_name, modifier.exception) {
        let identity = if first_party {
            "modifiers/first-party"
        } else {
            "modifiers/third-party"
        };
        let target_row = modifiers()
            .rows()
            .iter()
            .find(|row| row.identity == identity)
            .expect("generated party modifier row");
        let target_data = target_row
            .entries
            .iter()
            .find(|entry| entry.platforms.contains(options.target.mask()))
            .map(|entry| &entry.data);
        if options.target_output_product() == AdblockProduct::AdGuard {
            let third_party = modifiers()
                .rows()
                .iter()
                .find(|row| row.identity == "modifiers/third-party")
                .and_then(|row| {
                    row.entries
                        .iter()
                        .find(|entry| entry.platforms.contains(options.target.mask()))
                })
                .map(|entry| &entry.data)
                .expect("AdGuard third-party modifier");
            return Ok(vec![semantic_modifier(
                third_party.metadata.name,
                None,
                first_party,
            )]);
        }
        if let Some(target_data) = target_data {
            return Ok(vec![semantic_modifier(
                target_data.metadata.name,
                None,
                false,
            )]);
        }
        let Some(third_party) = modifiers()
            .rows()
            .iter()
            .find(|row| row.identity == "modifiers/third-party")
            .and_then(|row| {
                row.entries
                    .iter()
                    .find(|entry| entry.platforms.contains(options.target.mask()))
            })
            .map(|entry| &entry.data)
        else {
            return Err(error_at(
                ConversionErrorKind::IncompatibleModifier,
                format!(
                    "party modifier has no equivalent on {}",
                    options.target.as_str()
                ),
                modifier.name.span.or(modifier.span),
            ));
        };
        return Ok(vec![semantic_modifier(
            third_party.metadata.name,
            None,
            first_party,
        )]);
    }

    if options.target_output_product() == AdblockProduct::AdGuard {
        let special = match source_name {
            "css" => Some(("stylesheet", None, false)),
            "doc" => Some(("document", None, false)),
            "ehide" => Some(("elemhide", None, false)),
            "frame" => Some(("subdocument", None, false)),
            "ghide" => Some(("generichide", None, false)),
            "queryprune" => Some(("removeparam", None, false)),
            "shide" => Some(("specifichide", None, false)),
            "xhr" => Some(("xmlhttprequest", None, false)),
            "empty" => Some(("redirect", Some("nooptext"), false)),
            "inline-font" => Some((
                "csp",
                Some(
                    "font-src 'self' 'unsafe-eval' http: https: data: blob: mediastream: filesystem:",
                ),
                false,
            )),
            "inline-script" => Some((
                "csp",
                Some(
                    "script-src 'self' 'unsafe-eval' http: https: data: blob: mediastream: filesystem:",
                ),
                false,
            )),
            _ => None,
        };
        if source_name == "mp4" {
            return Ok(vec![
                semantic_modifier("redirect", Some("noopmp4-1s"), false),
                semantic_modifier("media", None, false),
            ]);
        }
        if let Some((name, value, invert)) = special {
            return Ok(vec![semantic_modifier(
                name,
                value,
                modifier.exception ^ invert,
            )]);
        }
    }

    let source_redirect = matches!(source_name, "redirect" | "redirect-rule" | "rewrite");
    if source_redirect {
        return convert_redirect_modifier(modifier, rule_exception, options)
            .map(|modifier| vec![modifier]);
    }

    let data = modifiers()
        .row(source_name)
        .and_then(|row| {
            row.entries
                .iter()
                .find(|entry| entry.platforms.contains(options.target.mask()))
                .map(|entry| &entry.data)
        })
        .or_else(|| modifiers().single(source_name, options.target))
        .ok_or_else(|| {
            error_at(
                ConversionErrorKind::IncompatibleModifier,
                format!(
                    "modifier {source_name:?} has no equivalent on {}",
                    options.target.as_str()
                ),
                modifier.name.span.or(modifier.span),
            )
        })?;
    if data.metadata.removed {
        return Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            format!(
                "modifier {source_name:?} is unavailable on {}",
                options.target.as_str()
            ),
            modifier.span,
        ));
    }

    let name = data.metadata.name;
    let mut exception = modifier.exception;
    if matches!(source_name, "1p" | "first-party") && name == "third-party" {
        exception = !exception;
    }
    let value = modifier.value.as_ref().map(|value| value.value.as_str());
    Ok(vec![semantic_modifier(name, value, exception)])
}

fn party_polarity(name: &str, exception: bool) -> Option<bool> {
    let row = modifiers().row(name)?;
    match row.identity {
        "modifiers/first-party" => Some(!exception),
        "modifiers/third-party" => Some(exception),
        _ => None,
    }
}

fn convert_redirect_modifier(
    modifier: &Modifier,
    rule_exception: bool,
    options: &ConversionOptions,
) -> Result<Modifier, ConversionError> {
    if modifier.exception {
        return Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            format!(
                "redirect modifier {:?} cannot be negated",
                modifier.name.value
            ),
            modifier.span,
        ));
    }
    if modifier.name.value == "redirect-rule"
        && options.target_output_product() == AdblockProduct::AdblockPlus
    {
        return Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            "redirect-rule has no Adblock Plus rewrite equivalent",
            modifier.name.span.or(modifier.span),
        ));
    }
    let Some(value) = &modifier.value else {
        if rule_exception && modifier.name.value != "rewrite" {
            let name = redirect_modifier_name(&modifier.name.value, options.target);
            return Ok(semantic_modifier(&name, None, false));
        }
        return Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            format!(
                "redirect modifier {:?} requires a resource",
                modifier.name.value
            ),
            modifier.span,
        ));
    };

    let parsed = crate::compatibility_tables::parse_redirect_name(&value.value);
    let lookup_name =
        if parsed.abp_resource && options.target.product() == AdblockProduct::UBlockOrigin {
            std::borrow::Cow::Owned(format!("abp-resource:{}", parsed.name))
        } else {
            std::borrow::Cow::Borrowed(parsed.name)
        };
    let data = redirect_for_target(&lookup_name, options.target).ok_or_else(|| {
        let description = if redirects().exists_any(parsed.name) {
            format!(
                "redirect resource {:?} is unavailable on {}",
                parsed.name,
                options.target.as_str()
            )
        } else {
            format!("redirect resource {:?} is unknown", parsed.name)
        };
        error_at(
            ConversionErrorKind::IncompatibleModifier,
            description,
            value.span.or(modifier.span),
        )
    })?;
    let output_value = match options.target_output_product() {
        AdblockProduct::AdblockPlus => {
            if parsed.priority.is_some() {
                return Err(error_at(
                    ConversionErrorKind::IncompatibleModifier,
                    "Adblock Plus rewrite values cannot carry redirect priorities",
                    value.span.or(modifier.span),
                ));
            }
            format!("abp-resource:{}", data.metadata.name)
        }
        AdblockProduct::UBlockOrigin
        | AdblockProduct::WBlock
        | AdblockProduct::Brave
        | AdblockProduct::Firefox => parsed.priority.map_or_else(
            || data.metadata.name.to_owned(),
            |priority| format!("{}:{}", data.metadata.name, priority.raw),
        ),
        AdblockProduct::AdGuard => data.metadata.name.to_owned(),
    };
    Ok(semantic_modifier(
        &redirect_modifier_name(&modifier.name.value, options.target),
        Some(&output_value),
        false,
    ))
}

/// Resolves the redirect record whose spelling `target` accepts.
fn redirect_for_target(name: &str, target: SpecificPlatform) -> Option<&'static RedirectData> {
    let table = redirects();
    if target.product() == AdblockProduct::UBlockOrigin
        && let Some(exact) = table.row_for_platform(name, target)
    {
        return Some(exact);
    } else if target.product() == AdblockProduct::UBlockOrigin {
        let logical = source_redirect_data(name, SpecificPlatform::UboExtChrome)?;
        return table.single(logical.metadata.name, target);
    }
    if target.product() != AdblockProduct::WBlock {
        return table.row_for_platform(name, target);
    }
    // wBlock admits names only, so another spelling of the same logical
    // resource may be the one its catalog accepts. Prefer the uBO spelling,
    // then the source spelling, then the AdGuard name its stand-ins come from.
    let canonical = |source| source_redirect_data(name, source).map(|data| data.metadata.name);
    canonical(SpecificPlatform::UboExtChrome)
        .into_iter()
        .chain(std::iter::once(name))
        .chain(canonical(SpecificPlatform::AdgExtChrome))
        .chain(
            table
                .row(name)
                .into_iter()
                .flat_map(|row| row.names.iter().copied()),
        )
        .find_map(|spelling| table.single(spelling, target))
}

/// Returns the generated `source` platform record of one logical redirect.
fn source_redirect_data(name: &str, source: SpecificPlatform) -> Option<&'static RedirectData> {
    redirects()
        .row(name)?
        .entries
        .iter()
        .find(|entry| entry.platforms.contains(source.mask()))
        .map(|entry| &entry.data)
}

fn redirect_modifier_name(source: &str, target: SpecificPlatform) -> String {
    if target.output_syntax().product() == Some(AdblockProduct::AdblockPlus) {
        "rewrite".to_owned()
    } else if source == "rewrite" {
        "redirect".to_owned()
    } else {
        source.to_owned()
    }
}

fn add_ubo_redirect_types(
    list: &mut Vec<Modifier>,
    target: SpecificPlatform,
    span: Option<crate::nodes::SourceSpan>,
) -> Result<(), ConversionError> {
    let redirect_values: Vec<String> = list
        .iter()
        .filter(|modifier| matches!(modifier.name.value.as_str(), "redirect" | "redirect-rule"))
        .filter_map(|modifier| modifier.value.as_ref().map(|value| value.value.clone()))
        .collect();
    for value in redirect_values {
        let data = if target.product() == AdblockProduct::WBlock {
            source_redirect_data(&value, SpecificPlatform::UboExtChrome)
        } else {
            redirects().single(&value, target)
        };
        let Some(data) = data else {
            if target.product() == AdblockProduct::WBlock {
                // wBlock itself narrows a rule without types by file type, so
                // a resource without uBO metadata needs no explicit types.
                continue;
            }
            return Err(error_at(
                ConversionErrorKind::IncompatibleModifier,
                format!("redirect resource {value:?} is unavailable for conversion"),
                span,
            ));
        };
        if data.metadata.name == "noop.txt"
            && data
                .resource_types
                .iter()
                .any(|resource| resource_type_present(list, *resource, target))
        {
            continue;
        }
        if data
            .resource_types
            .iter()
            .all(|resource| resource_type_present(list, *resource, target))
        {
            continue;
        }
        for resource in data.resource_types {
            let source = resource_modifier_name(*resource);
            let Some(canonical) = modifiers()
                .single(source, target)
                .map(|data| data.metadata.name)
            else {
                continue;
            };
            if !list.iter().any(|modifier| modifier.name.value == canonical) {
                list.push(semantic_modifier(canonical, None, false));
            }
        }
    }
    Ok(())
}

fn resource_type_present(
    list: &[Modifier],
    resource: ResourceType,
    target: SpecificPlatform,
) -> bool {
    let source = resource_modifier_name(resource);
    modifiers().single(source, target).is_some_and(|data| {
        list.iter().any(|modifier| {
            modifier.name.value == data.metadata.name
                || data
                    .metadata
                    .aliases
                    .contains(&modifier.name.value.as_str())
        })
    })
}

const fn resource_modifier_name(resource: ResourceType) -> &'static str {
    match resource {
        ResourceType::MainFrame => "document",
        ResourceType::SubFrame => "subdocument",
        ResourceType::Stylesheet => "stylesheet",
        ResourceType::Script => "script",
        ResourceType::Image => "image",
        ResourceType::Font => "font",
        ResourceType::Object => "object",
        ResourceType::XmlHttpRequest => "xmlhttprequest",
        ResourceType::Ping => "ping",
        ResourceType::Media => "media",
        ResourceType::WebSocket => "websocket",
        ResourceType::Other => "other",
    }
}

fn deduplicate_modifiers(modifiers: &mut Vec<Modifier>) {
    let mut seen = HashSet::new();
    modifiers.retain(|modifier| {
        seen.insert((
            modifier.name.value.clone(),
            modifier.exception,
            modifier.value.as_ref().map(|value| value.value.clone()),
        ))
    });
}

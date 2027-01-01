//! Modifier identity, shape, lifecycle, and conflict validation.

use crate::compatibility_tables::{
    CompatibilityRecord, CompatibilityTable, ModifierData, SpecificPlatform, SyntaxFeature,
    consumer_modifier_data, consumer_modifier_identity, consumer_modifier_known, modifiers,
    uses_exact_modifier_consumer,
};
use crate::errors::ValidationErrorKind;
use crate::nodes::{AdblockProduct, AdblockSyntax, Modifier, SourceSpan};
use crate::regex::RegexContext;

use super::diagnostics::{ValidationResult, lifecycle_error, lifecycle_warning, push_error};
use super::dispatch::validate_registry_feature;
use super::modifier_values::validate_modifier_value;
use super::options::ValidationOptions;
use super::regex_inputs::validate_regex_input;

pub(super) enum ModifierScope {
    Network,
    Cosmetic,
}

#[derive(Copy, Clone)]
struct ModifierRuleContext {
    exception: bool,
    bypass_redirect_resource_trust: bool,
}

pub(super) fn compatibility_lookup_platform<T: CompatibilityRecord + 'static>(
    table: &CompatibilityTable<T>,
    name: &str,
    target: SpecificPlatform,
    preferred_syntax: Option<AdblockSyntax>,
) -> SpecificPlatform {
    if T::uses_consumer_catalog(target) {
        return target;
    }
    if !matches!(
        target.product(),
        AdblockProduct::WBlock | AdblockProduct::Brave | AdblockProduct::Firefox
    ) {
        return target;
    }
    let preferred = preferred_syntax
        .and_then(AdblockSyntax::product)
        .and_then(|product| match product {
            AdblockProduct::AdGuard => Some(SpecificPlatform::AdgExtChrome),
            AdblockProduct::UBlockOrigin => Some(SpecificPlatform::UboExtChrome),
            AdblockProduct::AdblockPlus => Some(SpecificPlatform::AbpExtChrome),
            AdblockProduct::WBlock | AdblockProduct::Brave | AdblockProduct::Firefox => None,
        });
    let fallback = if matches!(
        target.product(),
        AdblockProduct::Brave | AdblockProduct::Firefox
    ) {
        [
            SpecificPlatform::UboExtChrome,
            SpecificPlatform::AbpExtChrome,
            target,
        ]
    } else {
        [
            SpecificPlatform::UboExtChrome,
            SpecificPlatform::AdgExtChrome,
            SpecificPlatform::AbpExtChrome,
        ]
    };
    preferred
        .into_iter()
        .chain(fallback)
        .find(|platform| table.exists(name, platform.mask()))
        .unwrap_or(target)
}

pub(super) fn validate_modifiers(
    list: &[Modifier],
    options: &ValidationOptions,
    scope: ModifierScope,
    rule_exception: bool,
    rule_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    #[derive(Copy, Clone)]
    struct ResolvedModifier<'a> {
        modifier: &'a Modifier,
        data: &'a ModifierData,
        identity: &'static str,
    }

    let mut resolved = Vec::new();
    let has_wblock_uri_transform = matches!(scope, ModifierScope::Network)
        && options.platform.product() == AdblockProduct::WBlock
        && !options.platform.is_wblock_content_blocker()
        && list
            .iter()
            .any(|modifier| modifier.name.value == "uritransform");
    let bypass_redirect_resource_trust = options.platform.product() == AdblockProduct::UBlockOrigin
        && (rule_exception
            || list
                .iter()
                .any(|modifier| modifier.name.value == "badfilter"));
    let rule_context = ModifierRuleContext {
        exception: rule_exception,
        bypass_redirect_resource_trust,
    };
    for modifier in list {
        let source_name = modifier.name.value.as_str();
        let table = modifiers();
        if source_name.is_empty() {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "modifier name must not be empty",
                modifier.name.span.or(modifier.span).or(rule_span),
            );
            continue;
        }
        if matches!(scope, ModifierScope::Network)
            && source_name == "addheader"
            && options.platform.product() == AdblockProduct::AdblockPlus
        {
            if !validate_registry_feature(
                options,
                SyntaxFeature::network_modifier(source_name),
                ValidationErrorKind::UnsupportedPlatform,
                modifier.name.span.or(modifier.span).or(rule_span),
                result,
            ) {
                continue;
            }
            validate_abp_addheader(modifier, rule_exception, rule_span, result);
            continue;
        }
        if matches!(scope, ModifierScope::Cosmetic)
            && source_name == "matches-path"
            && options.platform.accepts_syntax(AdblockSyntax::UBlockOrigin)
        {
            if !validate_registry_feature(
                options,
                SyntaxFeature::cosmetic_modifier(source_name),
                ValidationErrorKind::UnsupportedPlatform,
                modifier.name.span.or(modifier.span).or(rule_span),
                result,
            ) {
                continue;
            }

            if modifier
                .value
                .as_ref()
                .is_none_or(|value| value.value.is_empty())
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "uBlock Origin matches-path modifier requires a non-empty value",
                    modifier.span.or(modifier.name.span).or(rule_span),
                );
            } else if let Some(value) = &modifier.value {
                validate_regex_input(
                    &value.value,
                    RegexContext::MatchesPath,
                    options,
                    value
                        .span
                        .or(modifier.span)
                        .or(modifier.name.span)
                        .or(rule_span),
                    true,
                    result,
                );
            }
            continue;
        }
        let source_row = table.row(source_name);
        let exact_consumer = uses_exact_modifier_consumer(options.platform);
        if source_row.is_none() && !(exact_consumer && consumer_modifier_known(source_name)) {
            push_error(
                result,
                ValidationErrorKind::UnknownModifier,
                format!("unknown modifier {source_name:?}"),
                modifier.name.span.or(modifier.span).or(rule_span),
            );
            continue;
        }
        let feature = match scope {
            ModifierScope::Network => SyntaxFeature::network_modifier(source_name),
            ModifierScope::Cosmetic => SyntaxFeature::cosmetic_modifier(source_name),
        };
        let raw_uri_option = has_wblock_uri_transform
            && super::url_transforms::is_wblock_uri_transform_raw_option(
                source_name,
                modifier.exception,
            );
        if !raw_uri_option
            && !validate_registry_feature(
                options,
                feature,
                ValidationErrorKind::UnsupportedPlatform,
                modifier.name.span.or(modifier.span).or(rule_span),
                result,
            )
        {
            continue;
        }
        let mut lookup_name = source_name.to_owned();
        let mut negation_consumed_by_alias = false;
        if modifier.exception
            && let Some(source_row) = source_row
        {
            for logical_name in std::iter::once(source_name).chain(
                source_row
                    .names
                    .iter()
                    .copied()
                    .filter(|name| *name != source_name),
            ) {
                let encoded_alias = format!("~{logical_name}");
                let alias_platform =
                    compatibility_lookup_platform(table, &encoded_alias, options.platform, None);
                if table.exists(&encoded_alias, alias_platform.mask()) {
                    lookup_name = encoded_alias;
                    negation_consumed_by_alias = true;
                    break;
                }
            }
        }
        let row = if negation_consumed_by_alias {
            table.row(&lookup_name)
        } else {
            source_row
        };
        let lookup_platform =
            compatibility_lookup_platform(table, &lookup_name, options.platform, None);
        let data = if exact_consumer {
            consumer_modifier_data(options.platform, &lookup_name)
        } else {
            table.single(&lookup_name, lookup_platform)
        };
        let Some(data) = data else {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                format!(
                    "modifier {source_name:?} is not supported on {}",
                    options.platform.as_str()
                ),
                modifier.name.span.or(modifier.span).or(rule_span),
            );
            continue;
        };
        if !exact_consumer && !table.exists(&lookup_name, lookup_platform.mask()) {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                format!(
                    "modifier spelling {source_name:?} is not available on {}",
                    options.platform.as_str()
                ),
                modifier.name.span.or(modifier.span).or(rule_span),
            );
            continue;
        }
        if data.metadata.removed {
            lifecycle_error(
                "modifier",
                source_name,
                &data.metadata,
                modifier,
                result,
                rule_span,
            );
            continue;
        }
        if data.metadata.deprecated {
            lifecycle_warning(
                "modifier",
                source_name,
                &data.metadata,
                modifier.name.span.or(modifier.span).or(rule_span),
                result,
            );
        }
        validate_modifier_shape(
            modifier,
            data,
            negation_consumed_by_alias,
            rule_context,
            options,
            rule_span,
            result,
        );
        resolved.push(ResolvedModifier {
            modifier,
            data,
            identity: if exact_consumer {
                consumer_modifier_identity(options.platform, &lookup_name).unwrap_or_else(|| {
                    row.expect("supported exact consumer modifier has an identity")
                        .identity
                })
            } else {
                row.expect("generated modifier has a logical row").identity
            },
        });
    }

    for right_index in 0..resolved.len() {
        let right = resolved[right_index];
        for left in &resolved[..right_index] {
            let duplicate = left.identity == right.identity;
            if duplicate {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!("duplicate modifier {:?}", right.data.metadata.name),
                    right
                        .modifier
                        .span
                        .or(right.modifier.name.span)
                        .or(rule_span),
                );
                continue;
            }
            if modifiers_conflict(left.data, right.identity)
                || modifiers_conflict(right.data, left.identity)
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!(
                        "modifiers {:?} and {:?} conflict",
                        left.data.metadata.name, right.data.metadata.name
                    ),
                    right
                        .modifier
                        .span
                        .or(right.modifier.name.span)
                        .or(left.modifier.span)
                        .or(rule_span),
                );
            }
        }
    }
}

fn validate_abp_addheader(
    modifier: &Modifier,
    rule_exception: bool,
    rule_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let span = modifier
        .value
        .as_ref()
        .and_then(|value| value.span)
        .or(modifier.span)
        .or(modifier.name.span)
        .or(rule_span);
    if modifier.exception || rule_exception {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "$addheader is available only on blocking rules",
            span,
        );
        return;
    }
    let Some(value) = modifier.value.as_ref().map(|value| value.value.as_str()) else {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "$addheader requires a header name and value",
            span,
        );
        return;
    };
    let parts = value.split(':').collect::<Vec<_>>();
    let (name, header_value) = if parts.first().is_some_and(|phase| {
        matches!(
            phase.trim().to_ascii_lowercase().as_str(),
            "request" | "response"
        )
    }) {
        if parts.len() < 3 {
            (None, None)
        } else {
            (
                Some(parts[1].trim()),
                Some(parts[2..].join(":").trim().to_owned()),
            )
        }
    } else if parts.len() >= 2 {
        (
            Some(parts[0].trim()),
            Some(parts[1..].join(":").trim().to_owned()),
        )
    } else {
        (None, None)
    };
    let Some((name, header_value)) = name.zip(header_value) else {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "$addheader requires a phase/name:value shape",
            span,
        );
        return;
    };
    let normalized = name.to_ascii_lowercase();
    let valid_name = !normalized.is_empty()
        && normalized.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
        && !matches!(
            normalized.as_str(),
            "x-content-type-options"
                | "x-download-options"
                | "x-frame-options"
                | "x-permitted-cross-domain-policies"
                | "x-powered-by"
                | "x-xss-protection"
        )
        && (normalized.starts_with("x-") || normalized == "set-cookie");
    let valid_value = !header_value.is_empty()
        && header_value
            .bytes()
            .all(|byte| (0x20..=0x7e).contains(&byte));
    if !valid_name || !valid_value {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "invalid $addheader name or value",
            span,
        );
    }
}

fn modifiers_conflict(data: &ModifierData, other_identity: &str) -> bool {
    let listed = data.conflicts.iter().any(|conflict| {
        modifiers()
            .row(conflict)
            .is_some_and(|row| row.identity == other_identity)
    });
    if data.inverse_conflicts {
        !listed
    } else {
        listed
    }
}

fn validate_modifier_shape(
    modifier: &Modifier,
    data: &ModifierData,
    negation_consumed_by_alias: bool,
    context: ModifierRuleContext,
    options: &ValidationOptions,
    rule_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let span = modifier.span.or(modifier.name.span).or(rule_span);
    if modifier.exception && !negation_consumed_by_alias && !data.negatable {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!("modifier {:?} cannot be negated", modifier.name.value),
            span,
        );
    }
    if data.block_only && context.exception {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!("modifier {:?} is block-only", modifier.name.value),
            span,
        );
    }
    if data.exception_only && !context.exception {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!("modifier {:?} is exception-only", modifier.name.value),
            span,
        );
    }
    match &modifier.value {
        Some(value) => {
            if !data.assignable {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!("modifier {:?} does not accept a value", modifier.name.value),
                    value.span.or(span),
                );
                return;
            }
            if value.value.is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!(
                        "modifier {:?} requires a non-empty value",
                        modifier.name.value
                    ),
                    value.span.or(span),
                );
                return;
            }
            validate_modifier_value(modifier, data, value, options, result, rule_span);
            if matches!(
                modifier.name.value.as_str(),
                "redirect" | "redirect-rule" | "rewrite"
            ) {
                let parsed = crate::compatibility_tables::parse_redirect_name(&value.value);
                let resource = if parsed.abp_resource
                    && options.platform.product() == AdblockProduct::UBlockOrigin
                {
                    std::borrow::Cow::Owned(format!("abp-resource:{}", parsed.name))
                } else {
                    std::borrow::Cow::Borrowed(parsed.name)
                };
                let supported = validate_registry_feature(
                    options,
                    SyntaxFeature::redirect(resource.clone().into_owned()),
                    ValidationErrorKind::UnsupportedPlatform,
                    value.span.or(span),
                    result,
                );
                if supported
                    && !context.bypass_redirect_resource_trust
                    && crate::compatibility_tables::redirects()
                        .single(resource.as_ref(), options.platform)
                        .is_some_and(|redirect| redirect.requires_trust)
                {
                    validate_redirect_resource_trust(
                        resource.as_ref(),
                        options,
                        value.span.or(span),
                        result,
                    );
                }
            }
        }
        None => {
            if data.assignable && !modifier_value_may_be_omitted(data, context.exception) {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!(
                        "modifier {:?} requires an assigned value",
                        modifier.name.value
                    ),
                    span,
                );
            }
        }
    }
}

fn validate_redirect_resource_trust(
    resource: &str,
    options: &ValidationOptions,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    if !options.filter_list_trusted {
        push_error(
            result,
            ValidationErrorKind::TrustRequired,
            format!("redirect resource {resource:?} requires a trusted filter-list context"),
            span,
        );
    }
    if !options.trusted_resource_eligible {
        push_error(
            result,
            ValidationErrorKind::TrustRequired,
            format!("redirect resource {resource:?} requires trusted-resource eligibility"),
            span,
        );
    }
}

const fn modifier_value_may_be_omitted(data: &ModifierData, rule_exception: bool) -> bool {
    data.value_optional && (!data.value_optional_exception_only || rule_exception)
}

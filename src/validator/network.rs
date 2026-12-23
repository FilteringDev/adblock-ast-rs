//! Network and hosts-file rule validation.

use std::net::IpAddr;

use crate::compatibility_tables::SpecificPlatform;
use crate::errors::ValidationErrorKind;
use crate::nodes::{NetworkRule, RawRule, RuleCategory, SourceSpan};
use crate::regex::RegexContext;

use super::diagnostics::{ValidationResult, push_error};
use super::domains::valid_host_name;
use super::modifiers::{ModifierScope, validate_modifiers};
use super::options::ValidationOptions;
use super::regex_inputs::validate_regex_input;
use super::url_transforms::validate_wblock_uri_transform;

/// Validates a parsed network rule while preserving source order.
pub(super) fn validate(
    rule: &NetworkRule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    match rule {
        NetworkRule::Basic(network) => {
            if is_abp_mv3(options.platform) && !network.pattern.value.is_ascii() {
                push_error(
                    result,
                    ValidationErrorKind::UnsupportedPlatform,
                    "Adblock Plus MV3 network filters require ASCII text",
                    network.pattern.span.or(network.metadata.span),
                );
            }
            let (input, source_span) = network.metadata.raw.as_ref().map_or(
                (network.pattern.value.as_str(), network.pattern.span),
                |raw| (raw.text.as_str(), network.metadata.span),
            );
            validate_raw_host_cardinality(input, source_span, options, result);
            if crate::validator::regex::is_committed_network_regex(&network.pattern.value) {
                validate_regex_input(
                    &network.pattern.value,
                    RegexContext::NetworkPattern,
                    options,
                    network.pattern.span.or(network.metadata.span),
                    true,
                    result,
                );
            }

            if network.pattern.value.trim().is_empty()
                && network
                    .modifiers
                    .as_ref()
                    .is_none_or(|list| list.children.is_empty())
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "network pattern must not be empty",
                    network.pattern.span.or(network.metadata.span),
                );
            }
            if let Some(list) = &network.modifiers {
                if list.children.is_empty() {
                    push_error(
                        result,
                        ValidationErrorKind::InvalidValue,
                        "modifier list must not be empty",
                        list.span.or(network.metadata.span),
                    );
                } else {
                    validate_modifiers(
                        &list.children,
                        options,
                        ModifierScope::Network,
                        network.exception,
                        network.metadata.span,
                        result,
                    );
                    validate_wblock_uri_transform(network, list, options, result);
                }
            }
        }
        NetworkRule::Host(host) => {
            if host.ip.value.parse::<IpAddr>().is_err() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!("invalid hosts-file IP address {:?}", host.ip.value),
                    host.ip.span.or(host.metadata.span),
                );
            }
            if host.hostnames.children.is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "hosts rule requires at least one hostname",
                    host.hostnames.span.or(host.metadata.span),
                );
            }
            if let Some(max_hostnames) =
                crate::compatibility_tables::host_rule_max_hostnames(options.platform)
                && host.hostnames.children.len() > max_hostnames
            {
                let excess = &host.hostnames.children[max_hostnames];
                push_error(
                    result,
                    ValidationErrorKind::UnsupportedPlatform,
                    format!(
                        "hosts rule contains {} hostnames; target platform {} accepts only one hostname after the IP address",
                        host.hostnames.children.len(),
                        options.target
                    ),
                    excess.span.or(host.hostnames.span).or(host.metadata.span),
                );
            }
            for hostname in &host.hostnames.children {
                if !valid_host_name(hostname.value.as_str()) {
                    push_error(
                        result,
                        ValidationErrorKind::InvalidValue,
                        format!("invalid hostname {:?}", hostname.value),
                        hostname.span.or(host.metadata.span),
                    );
                }
            }
        }
    }
}

pub(super) fn is_abp_mv3(platform: SpecificPlatform) -> bool {
    matches!(
        platform,
        SpecificPlatform::AbpExtChromeMv3
            | SpecificPlatform::AbpExtOperaMv3
            | SpecificPlatform::AbpExtEdgeMv3
    )
}

pub(super) fn validate_raw_host(
    raw: &RawRule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) -> bool {
    raw.kind == RuleCategory::Network
        && validate_raw_host_cardinality(&raw.raw, raw.metadata.span, options, result)
}

fn validate_raw_host_cardinality(
    input: &str,
    source_span: Option<SourceSpan>,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) -> bool {
    let Some(max_hostnames) =
        crate::compatibility_tables::host_rule_max_hostnames(options.platform)
    else {
        return false;
    };
    let Some((start, end)) = crate::utils::host_rule_extra_hostname_range(input) else {
        return false;
    };
    let span = source_span
        .and_then(|span| {
            span.start()
                .checked_add(start)
                .zip(span.start().checked_add(end))
                .and_then(|(start, end)| {
                    (end <= span.end())
                        .then(|| SourceSpan::new(start, end).ok())
                        .flatten()
                })
        })
        .or(source_span);
    push_error(
        result,
        ValidationErrorKind::UnsupportedPlatform,
        format!(
            "target platform {} accepts only {max_hostnames} hostname after an IP address in hosts-file syntax",
            options.target
        ),
        span,
    );
    true
}

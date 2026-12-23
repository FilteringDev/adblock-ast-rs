//! Network and hosts-file rule validation.

use std::net::IpAddr;

use crate::compatibility_tables::SpecificPlatform;
use crate::errors::ValidationErrorKind;
use crate::nodes::{AdblockProduct, NetworkRule, RawRule, RuleCategory, SourceSpan};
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
                } else {
                    validate_consumer_host_name(
                        &hostname.value,
                        options,
                        hostname.span.or(host.metadata.span),
                        result,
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
    if let Some((hostname, start, end)) = raw_host_name(input) {
        let span = source_span
            .and_then(|span| {
                SourceSpan::new(
                    span.start().checked_add(start)?,
                    span.start().checked_add(end)?,
                )
                .ok()
            })
            .or(source_span);
        if !valid_host_name(hostname) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!("invalid hostname {hostname:?}"),
                span,
            );
        } else {
            validate_consumer_host_name(hostname, options, span, result);
        }
    }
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

fn raw_host_name(input: &str) -> Option<(&str, usize, usize)> {
    let uncommented = input.split('#').next()?.trim();
    let mut fields = uncommented.split_whitespace();
    fields.next()?.parse::<IpAddr>().ok()?;
    let hostname = fields.next()?;
    let start = input.find(hostname)?;
    Some((hostname, start, start + hostname.len()))
}

fn validate_consumer_host_name(
    hostname: &str,
    options: &ValidationOptions,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let unsupported = match options.platform.product() {
        AdblockProduct::Brave => hostname == "localhost" || !hostname.contains('.'),
        AdblockProduct::WBlock => {
            is_wblock_hosts_redirect(hostname) || !valid_wblock_host_name(hostname)
        }
        _ => false,
    };
    if unsupported {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!(
                "{} does not admit hosts hostname {hostname:?}",
                options.target
            ),
            span,
        );
    }
}

fn valid_wblock_host_name(value: &str) -> bool {
    let mut labels = value.split('.').peekable();
    while let Some(label) = labels.next() {
        let bytes = label.as_bytes();
        let Some((&first, rest)) = bytes.split_first() else {
            return false;
        };
        let final_label = labels.peek().is_none();
        if final_label {
            if rest.is_empty()
                || !is_lower_alphanumeric(first)
                || !is_lower_alphanumeric(*rest.last().unwrap_or(&0))
                || !rest[..rest.len() - 1]
                    .iter()
                    .all(|byte| is_lower_alphanumeric(*byte) || *byte == b'-')
            {
                return false;
            }
        } else if !is_lower_alphanumeric(first)
            || !rest
                .iter()
                .all(|byte| is_lower_alphanumeric(*byte) || matches!(byte, b'_' | b'-'))
        {
            return false;
        }
    }
    true
}

fn is_lower_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn is_wblock_hosts_redirect(hostname: &str) -> bool {
    let bytes = hostname.as_bytes();
    let term = |start: usize| {
        start >= bytes.len()
            || !(bytes[start].is_ascii_alphanumeric() || matches!(bytes[start], b'_' | b'.' | b'-'))
    };
    (0..bytes.len()).any(|start| {
        let suffix = &bytes[start..];
        (suffix.starts_with(b"0.0.0.0") && term(start + 7))
            || (suffix.starts_with(b"broadcasthost") && term(start + 13))
            || (suffix.starts_with(b"localhost") && term(start + 9))
            || (suffix.starts_with(b"localhost.localdomain") && term(start + 21))
            || (suffix.starts_with(b"local") && term(start + 5))
            || (suffix.starts_with(b"ip6-")
                && suffix[4..]
                    .iter()
                    .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
                    .next()
                    .is_some()
                && term(
                    start
                        + 4
                        + suffix[4..]
                            .iter()
                            .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
                            .count(),
                ))
    })
}

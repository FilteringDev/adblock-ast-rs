//! Domain, application, and hosts-name shape validation.

use std::net::IpAddr;

use crate::errors::ValidationErrorKind;
use crate::nodes::{DomainList, SourceSpan};
use crate::regex::RegexContext;
use crate::utils::split_by_unquoted_unescaped_non_regex;

use super::diagnostics::{ValidationResult, push_error};
use super::modifier_values::valid_delimited_regex;
use super::options::ValidationOptions;
use super::regex_inputs::validate_regex_input;

pub(super) fn validate_domain_modifier_value(
    value: &str,
    source_span: Option<SourceSpan>,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    let mut offset = 0;
    for raw_item in split_by_unquoted_unescaped_non_regex(value, b'|') {
        let item_offset = offset;
        offset += raw_item.len() + 1;
        let (exception, item) = raw_item
            .strip_prefix('~')
            .map_or((false, raw_item), |item| (true, item));
        let marker_offset = usize::from(exception);
        let item_span = source_span
            .filter(|span| span.len() == value.len())
            .and_then(|span| {
                let start = span.start().checked_add(item_offset + marker_offset)?;
                let end = start.checked_add(item.len())?;
                SourceSpan::new(start, end).ok()
            })
            .or(source_span);
        if item.is_empty() {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "domain modifier contains an empty item",
                item_span,
            );
            continue;
        }
        if super::network::is_abp_mv3(options.platform) && !item.is_ascii() {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                "Adblock Plus MV3 domain conditions require ASCII text",
                item_span,
            );
            continue;
        }
        if crate::validator::regex::is_committed_network_regex(item) {
            validate_regex_input(
                item,
                RegexContext::DomainItem,
                options,
                item_span,
                true,
                result,
            );
        } else if !valid_modifier_domain(item, true) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!("invalid domain modifier item {raw_item:?}"),
                item_span,
            );
        }
    }
}

pub(super) fn strip_domain_marker(value: &str) -> &str {
    value.strip_prefix('~').unwrap_or(value)
}

pub(super) fn has_abp_positive_domain(domains: &DomainList) -> bool {
    domains.children.iter().any(|domain| {
        !domain.exception
            && (domain.value.value == "localhost"
                || (domain.value.value.contains('.') && valid_domain(&domain.value.value)))
    })
}

pub(super) fn valid_domain_list(value: &str, allow_exceptions: bool, allow_regex: bool) -> bool {
    split_by_unquoted_unescaped_non_regex(value, b'|')
        .into_iter()
        .all(|item| {
            let (exception, domain) = item
                .strip_prefix('~')
                .map_or((false, item), |domain| (true, domain));
            !domain.is_empty()
                && (allow_exceptions || !exception)
                && if allow_exceptions {
                    valid_modifier_domain(domain, true)
                        || (allow_regex && valid_domain_regex(domain))
                } else {
                    !domain.contains('*') && valid_domain(domain)
                }
        })
}

pub(super) fn valid_domain(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || value.contains("..") {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
    })
}

pub(super) fn valid_modifier_domain(value: &str, allow_wildcard: bool) -> bool {
    if value == "*" {
        return allow_wildcard;
    }
    let without_tld_wildcard = value.strip_suffix(".*").unwrap_or(value);
    let without_subdomain_wildcard = without_tld_wildcard
        .strip_prefix("*.")
        .unwrap_or(without_tld_wildcard);
    if !allow_wildcard && (without_tld_wildcard != value || without_subdomain_wildcard != value) {
        return false;
    }
    valid_domain(without_subdomain_wildcard)
}

pub(super) fn valid_host_name(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
        || if value.contains('.') {
            valid_host_domain(value)
        } else {
            valid_host_label(value)
        }
}

pub(super) fn valid_host_domain(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || value.parse::<IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<_> = value.split('.').collect();
    labels.len() >= 2 && labels.into_iter().all(valid_host_label)
}

pub(super) fn valid_host_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .chars()
            .all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
        && value.chars().next().is_some_and(char::is_alphanumeric)
        && value.chars().next_back().is_some_and(char::is_alphanumeric)
}

pub(super) fn valid_domain_regex(value: &str) -> bool {
    value.ends_with('/') && valid_delimited_regex(value)
}

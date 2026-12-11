//! Network and hosts-file rule validation.

use std::net::IpAddr;

use crate::errors::ValidationErrorKind;
use crate::nodes::NetworkRule;
use crate::regex::RegexContext;

use super::diagnostics::{ValidationResult, push_error};
use super::domains::valid_host_name;
use super::modifiers::{ModifierScope, validate_modifiers};
use super::options::ValidationOptions;
use super::regex_inputs::validate_regex_input;

/// Validates a parsed network rule while preserving source order.
pub(super) fn validate(
    rule: &NetworkRule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    match rule {
        NetworkRule::Basic(network) => {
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

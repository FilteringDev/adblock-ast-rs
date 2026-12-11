//! Modifier value and copied-format validation.

use crate::compatibility_tables::ModifierData;
use crate::compatibility_tables::ModifierValueValidator;
use crate::errors::ValidationErrorKind;
use crate::nodes::{AdblockProduct, Modifier, SourceSpan, Value};
use crate::regex::RegexContext;

use super::diagnostics::{ValidationResult, ValidationWarning, ValidationWarningKind, push_error};
use super::domains::{
    strip_domain_marker, valid_domain_list, valid_modifier_domain, validate_domain_modifier_value,
};
use super::options::ValidationOptions;
use super::regex_inputs::{validate_jsonpath_inline_regexes, validate_regex_input};
use super::url_transforms::validate_urltransform_modifier;

pub(super) fn validate_modifier_value(
    modifier: &Modifier,
    data: &ModifierData,
    value: &Value<String>,
    options: &ValidationOptions,
    result: &mut ValidationResult,
    rule_span: Option<SourceSpan>,
) {
    let span = value
        .span
        .or(modifier.span)
        .or(modifier.name.span)
        .or(rule_span);
    if data.value_validator == Some(ModifierValueValidator::PipeSeparatedDomains) {
        validate_domain_modifier_value(
            &value.value,
            value.span.or(modifier.span).or(rule_span),
            options,
            result,
        );
        return;
    }
    if let Some(context) = modifier_regex_context(&modifier.name.value) {
        if context == RegexContext::ReplaceValue
            && options.platform.product() == AdblockProduct::UBlockOrigin
            && (value.value.starts_with("json:") || value.value.starts_with("jsonl:"))
        {
            let payload = value
                .value
                .strip_prefix("json:")
                .or_else(|| value.value.strip_prefix("jsonl:"))
                .expect("recognized JSON replacement prefix");
            validate_jsonpath_inline_regexes(payload, options, span, result);
            return;
        }
        if context == RegexContext::UrlTransformValue {
            validate_urltransform_modifier(&value.value, options, span, result);
            return;
        }
        let present = validate_regex_input(&value.value, context, options, span, true, result);
        if !present
            && matches!(
                context,
                RegexContext::ReplaceValue | RegexContext::UrlTransformValue
            )
        {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "modifier {:?} requires a slash-delimited substitution regular expression",
                    modifier.name.value
                ),
                span,
            );
        }
        return;
    }
    let valid = if let Some(validator) = data.value_validator {
        match validator {
            ModifierValueValidator::Regexp => validate_regex_input(
                &value.value,
                RegexContext::NetworkPattern,
                options,
                span,
                true,
                result,
            ),
            _ => validate_known_modifier_value(validator, &value.value),
        }
    } else if data.value_format.is_some() {
        let warning = ValidationWarning::new(
            ValidationWarningKind::UnverifiedModifierValue,
            format!(
                "modifier {:?} value uses copied regex syntax and was not fully validated",
                modifier.name.value
            )
            .to_string(),
        );
        result
            .warnings
            .push(span.map_or(warning.clone(), |span| warning.with_span(span)));
        true
    } else {
        true
    };
    if !valid {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "invalid value {:?} for modifier {:?}",
                value.value, modifier.name.value
            ),
            span,
        );
    }
}

pub(super) fn modifier_regex_context(name: &str) -> Option<RegexContext> {
    Some(match name {
        "header" => RegexContext::HeaderValue,
        "hls" => RegexContext::HlsValue,
        "removeparam" => RegexContext::RemoveParamValue,
        "replace" => RegexContext::ReplaceValue,
        "urltransform" => RegexContext::UrlTransformValue,
        _ => return None,
    })
}

fn validate_known_modifier_value(kind: ModifierValueValidator, value: &str) -> bool {
    match kind {
        ModifierValueValidator::Domain => valid_modifier_domain(strip_domain_marker(value), true),
        ModifierValueValidator::PipeSeparatedDomains => valid_domain_list(value, true, false),
        ModifierValueValidator::PipeSeparatedDenyallowDomains => {
            valid_domain_list(value, false, false)
        }
        ModifierValueValidator::PipeSeparatedApps => valid_app_list(value),
        ModifierValueValidator::PipeSeparatedMethods => valid_method_list(value),
        ModifierValueValidator::PipeSeparatedStealthOptions => {
            value.split('|').all(valid_stealth_option)
        }
        ModifierValueValidator::Url => valid_url(value),
        ModifierValueValidator::Regexp => valid_delimited_regex(value),
        ModifierValueValidator::CspValue => valid_csp_value(value),
        ModifierValueValidator::PermissionsValue => valid_permissions_value(value),
    }
}

fn valid_app_list(value: &str) -> bool {
    value.split('|').all(|item| {
        !item.is_empty()
            && item.split('.').all(|chunk| {
                !chunk.is_empty()
                    && chunk
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
    })
}

fn valid_url(value: &str) -> bool {
    (value.starts_with("http://") || value.starts_with("https://"))
        && value.len() > 8
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte < 0x20)
}

fn valid_method_list(value: &str) -> bool {
    let mut exception = None;
    value.split('|').all(|raw| {
        let (negated, method) = raw
            .strip_prefix('~')
            .map_or((false, raw), |method| (true, method));
        if exception.is_some_and(|expected| expected != negated) {
            return false;
        }
        exception = Some(negated);
        matches!(
            method,
            "connect" | "delete" | "get" | "head" | "options" | "patch" | "post" | "put" | "trace"
        )
    })
}

fn valid_stealth_option(value: &str) -> bool {
    matches!(
        value,
        "searchqueries"
            | "donottrack"
            | "3p-cookie"
            | "1p-cookie"
            | "3p-cache"
            | "3p-auth"
            | "webrtc"
            | "push"
            | "location"
            | "flash"
            | "java"
            | "referrer"
            | "useragent"
            | "ip"
            | "xclientdata"
            | "dpi"
            | "fingerprinting"
    )
}

fn valid_csp_value(value: &str) -> bool {
    if value.trim() != value || value.is_empty() {
        return false;
    }
    let directives = value.split(';').filter(|directive| !directive.is_empty());
    let mut saw_directive = false;
    for directive in directives {
        let directive = directive.trim();
        let mut chunks = directive.split_ascii_whitespace();
        let Some(name) = chunks.next() else {
            return false;
        };
        let recognized = matches!(
            name,
            "base-uri"
                | "block-all-mixed-content"
                | "child-src"
                | "connect-src"
                | "default-src"
                | "fenced-frame-src"
                | "font-src"
                | "form-action"
                | "frame-ancestors"
                | "frame-src"
                | "img-src"
                | "manifest-src"
                | "media-src"
                | "navigate-to"
                | "object-src"
                | "plugin-types"
                | "prefetch-src"
                | "referrer"
                | "report-to"
                | "report-uri"
                | "require-trusted-types-for"
                | "sandbox"
                | "script-src"
                | "script-src-attr"
                | "script-src-elem"
                | "style-src"
                | "style-src-attr"
                | "style-src-elem"
                | "trusted-types"
                | "upgrade-insecure-requests"
                | "worker-src"
        );
        if !recognized {
            return false;
        }
        let (allows_no_value, allows_value) = match name {
            "block-all-mixed-content" | "upgrade-insecure-requests" => (true, false),
            "sandbox" => (true, true),
            _ => (false, true),
        };
        let has_value = chunks.next().is_some();
        if (!has_value && !allows_no_value) || (has_value && !allows_value) {
            return false;
        }
        saw_directive = true;
    }
    saw_directive
}

fn valid_permissions_value(value: &str) -> bool {
    value.split("\\,").all(valid_permission)
}

fn valid_permission(value: &str) -> bool {
    let permission = value.trim();
    if permission.is_empty() || permission.contains(',') {
        return false;
    }
    let Some((directive, allowlist)) = permission.split_once('=') else {
        return false;
    };
    if directive.is_empty()
        || directive.starts_with('-')
        || directive.ends_with('-')
        || !directive
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return false;
    }
    if matches!(allowlist, "*" | "()") {
        return true;
    }
    let Some(origins) = allowlist
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
    else {
        return false;
    };
    origins.split_ascii_whitespace().all(|origin| {
        origin.eq_ignore_ascii_case("self")
            || (origin.len() >= 2
                && origin.starts_with('"')
                && origin.ends_with('"')
                && valid_url(&origin[1..origin.len() - 1]))
    })
}

pub(super) fn valid_delimited_regex(value: &str) -> bool {
    if !value.starts_with('/') {
        return false;
    }
    let bytes = value.as_bytes();
    let mut escaped = false;
    let mut in_class = false;
    for (index, byte) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        match *byte {
            b'\\' => escaped = true,
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'/' if !in_class => {
                return bytes[index + 1..]
                    .iter()
                    .all(|byte| byte.is_ascii_alphabetic());
            }
            _ => {}
        }
    }
    false
}

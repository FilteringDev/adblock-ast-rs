//! Adblock Plus inline-style property and value allowlist.

use super::diagnostics::{ValidationResult, push_error};
use crate::errors::ValidationErrorKind;
use crate::nodes::SourceSpan;

pub(super) fn validate_abp_style_declarations(
    declarations: &str,
    span: Option<SourceSpan>,
    fallback_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let valid = declarations
        .split(';')
        .filter(|declaration| !declaration.trim().is_empty())
        .all(|declaration| {
            let Some((name, value)) = declaration.split_once(':') else {
                return false;
            };
            let values = value
                .split_ascii_whitespace()
                .filter(|item| !item.is_empty())
                .collect::<Vec<_>>();
            valid_abp_css_property_name(name.trim())
                && name.trim() != "remove"
                && !values.is_empty()
                && values.into_iter().all(valid_abp_css_property_value)
        });
    if !valid || !declarations.contains(':') {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "Adblock Plus style declarations contain an unsupported property name or value",
            span.or(fallback_span),
        );
    }
}

fn valid_abp_css_property_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let mut index = 0;
    let mut groups = 0;
    while index < bytes.len() {
        index += usize::from(bytes[index] == b'-');
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_lowercase() {
            index += 1;
        }
        if index == start {
            return false;
        }
        groups += 1;
    }
    groups > 0
}

fn valid_abp_css_property_value(value: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "inherit",
        "initial",
        "none",
        "revert",
        "revert-layer",
        "unset",
        "currentcolor",
        "absolute",
        "all",
        "auto",
        "block",
        "both",
        "clip",
        "collapse",
        "contain",
        "dashed",
        "default",
        "dotted",
        "double",
        "element",
        "fit-content",
        "fixed",
        "flex",
        "flow-root",
        "flow",
        "grid",
        "groove",
        "hidden",
        "inline-block",
        "inline-flex",
        "inline-grid",
        "inline-table",
        "inline",
        "inset",
        "left",
        "list-item",
        "max-content",
        "min-content",
        "outset",
        "pointer",
        "relative",
        "ridge",
        "right",
        "ruby",
        "scroll",
        "solid",
        "static",
        "sticky",
        "table-row",
        "table",
        "text",
        "thin",
        "transparent",
        "true",
        "visible",
    ];
    let hex = value.strip_prefix('#').is_some_and(|digits| {
        (3..=8).contains(&digits.len())
            && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
            && digits.bytes().all(|byte| !byte.is_ascii_uppercase())
    });
    KEYWORDS.contains(&value) || hex || valid_abp_css_number(value)
}

fn valid_abp_css_number(value: &str) -> bool {
    const UNITS: &[&str] = &[
        "vmin", "vmax", "svw", "svh", "lvw", "lvh", "dvw", "dvh", "rem", "rlh", "cm", "mm", "in",
        "pc", "pt", "px", "em", "ex", "ch", "lh", "vw", "vh", "vb", "vi", "fr", "%", "q",
    ];
    let number = UNITS
        .iter()
        .find_map(|unit| value.strip_suffix(unit))
        .unwrap_or(value);
    let number = number.strip_prefix(['+', '-']).unwrap_or(number);
    let (mantissa, exponent) = number
        .split_once('e')
        .map_or((number, None), |(mantissa, exponent)| {
            (mantissa, Some(exponent))
        });
    let exponent_valid = exponent.is_none_or(|value| {
        let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    });
    let mut parts = mantissa.split('.');
    let before = parts.next().unwrap_or("");
    let after = parts.next();
    if parts.next().is_some() || !exponent_valid {
        return false;
    }
    if let Some(after) = after {
        !after.is_empty()
            && after.bytes().all(|byte| byte.is_ascii_digit())
            && (before.is_empty() || before.bytes().all(|byte| byte.is_ascii_digit()))
    } else {
        !before.is_empty() && before.bytes().all(|byte| byte.is_ascii_digit())
    }
}

//! URL-transform substitution pipeline validation.

use crate::compatibility_tables::RegexStage;
use crate::errors::ValidationErrorKind;
use crate::nodes::{AdblockProduct, BasicNetworkRule, ModifierList, SourceSpan};
use crate::regex::RegexContext;

use super::diagnostics::{ValidationResult, push_error};
use super::options::ValidationOptions;
use super::regex_inputs::{push_regex_error, validate_regex_input};

/// Validates the wBlock Safari DNR contract for `$uritransform`.
///
/// wBlock reads the directive only from trusted lists. It compiles a blocking
/// rule only from a regex pattern and a `//replacement/flags` value, because the
/// rule pattern itself becomes the DNR regex. Native content blockers never
/// reach this stage and are rejected by modifier support alone.
pub(super) fn validate_wblock_uri_transform(
    rule: &BasicNetworkRule,
    modifiers: &ModifierList,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    if options.platform.product() != AdblockProduct::WBlock
        || options.platform.is_wblock_content_blocker()
    {
        return;
    }
    for modifier in modifiers
        .children
        .iter()
        .filter(|modifier| modifier.name.value == "uritransform")
    {
        let name_span = modifier.name.span.or(modifier.span).or(rule.metadata.span);
        for conflict in modifiers.children.iter().filter(|candidate| {
            wblock_uri_transform_conflicts(candidate.name.value.as_str(), candidate.exception)
        }) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "wBlock URL transforms cannot combine with ${}",
                    conflict.name.value
                ),
                conflict.span.or(conflict.name.span).or(name_span),
            );
        }
        if !options.filter_list_trusted {
            push_error(
                result,
                ValidationErrorKind::TrustRequired,
                "wBlock URL transforms require a trusted filter-list context",
                name_span,
            );
        }
        if !rule.exception && !is_wblock_regex_pattern(&rule.pattern.value) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "wBlock URL transforms require a regular expression network pattern",
                rule.pattern.span.or(rule.metadata.span),
            );
        }
        if let Some(value) = &modifier.value
            && !value.value.is_empty()
            && !is_wblock_uri_transform_value(&value.value)
        {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "wBlock URL transforms require a \"//replacement/flags\" value",
                value.span.or(name_span),
            );
        }
    }
}

pub(super) fn is_wblock_uri_transform_raw_option(name: &str, negated: bool) -> bool {
    if matches!(name, "uritransform" | "badfilter") {
        return true;
    }
    if negated {
        return matches!(
            name,
            "third-party"
                | "doc"
                | "document"
                | "main_frame"
                | "subdocument"
                | "sub_frame"
                | "frame"
                | "stylesheet"
                | "css"
                | "script"
                | "image"
                | "font"
                | "xmlhttprequest"
                | "xhr"
                | "media"
                | "other"
                | "ping"
                | "beacon"
                | "websocket"
                | "popup"
                | "popunder"
                | "object"
                | "object-subrequest"
        );
    }
    matches!(
        name,
        "important"
            | "match-case"
            | "third-party"
            | "domain"
            | "to"
            | "denyallow"
            | "method"
            | "doc"
            | "document"
            | "main_frame"
            | "subdocument"
            | "sub_frame"
            | "frame"
            | "stylesheet"
            | "css"
            | "script"
            | "image"
            | "font"
            | "xmlhttprequest"
            | "xhr"
            | "media"
            | "other"
    )
}

fn wblock_uri_transform_conflicts(name: &str, negated: bool) -> bool {
    !is_wblock_uri_transform_raw_option(name, negated)
}

fn is_wblock_regex_pattern(pattern: &str) -> bool {
    let pattern = pattern.trim();
    pattern.len() > 2 && pattern.starts_with('/') && pattern.ends_with('/')
}

fn is_wblock_uri_transform_value(value: &str) -> bool {
    let value = value.trim();
    let quoted = value
        .chars()
        .next()
        .filter(|quote| matches!(quote, '"' | '\'' | '`'))
        .and_then(|quote| {
            let inner = &value[1..];
            let close = unescaped_position(inner, quote)?;
            (close + 1 == inner.len()).then(|| &inner[..close])
        });
    let Some(replacement) = quoted.unwrap_or(value).strip_prefix("//") else {
        return false;
    };
    unescaped_position(replacement, '/').is_some_and(|end| {
        replacement[end + 1..]
            .bytes()
            .all(|flag| b"dgimsuvy".contains(&flag))
    })
}

fn unescaped_position(input: &str, target: char) -> Option<usize> {
    let mut escaped = false;
    for (index, character) in input.char_indices() {
        if character == target && !escaped {
            return Some(index);
        }
        escaped = character == '\\' && !escaped;
    }
    None
}

pub(super) fn validate_urltransform_modifier(
    value: &str,
    options: &ValidationOptions,
    source_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let mut cursor = 0;
    while cursor < value.len() {
        let segment_start = cursor;
        let segment_end = if value.as_bytes().get(cursor) == Some(&b'/') {
            let Some(pattern_end) = urltransform_slash(value, cursor + 1, true) else {
                let incomplete = &value[cursor..];
                validate_urltransform_segment(incomplete, cursor, options, source_span, result);
                return;
            };
            let Some(replacement_end) = urltransform_slash(value, pattern_end + 1, false) else {
                let incomplete = &value[cursor..];
                validate_urltransform_segment(incomplete, cursor, options, source_span, result);
                return;
            };
            let mut end = replacement_end + 1;
            while value
                .as_bytes()
                .get(end)
                .is_some_and(u8::is_ascii_alphabetic)
            {
                end += 1;
            }
            end
        } else {
            value[cursor..]
                .find('|')
                .map_or(value.len(), |relative| cursor + relative)
        };
        let segment = &value[segment_start..segment_end];
        if segment.is_empty() {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "URL transform pipeline contains an empty segment",
                urltransform_segment_span(source_span, segment_start, segment_end, value.len()),
            );
        } else if matches!(segment, "b64" | "pct") {
            if options
                .regex_behavior(RegexContext::UrlTransformValue)
                .is_ok_and(|behavior| {
                    behavior.behavior().stages().is_some_and(|stages| {
                        stages
                            .iter()
                            .any(|stage| stage.stage() == RegexStage::DeclarativeNetwork)
                    })
                })
            {
                push_regex_error(
                    result,
                    ValidationErrorKind::UnsupportedPlatform,
                    format!(
                        "URL transform operation {segment:?} is not representable in a declarative-network pipeline"
                    ),
                    urltransform_segment_span(source_span, segment_start, segment_end, value.len()),
                    source_span,
                );
            }
        } else if segment.starts_with('/') {
            validate_urltransform_segment(segment, segment_start, options, source_span, result);
        } else {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!("unknown URL transform pipeline operation {segment:?}"),
                urltransform_segment_span(source_span, segment_start, segment_end, value.len()),
            );
        }
        if segment_end == value.len() {
            return;
        }
        if value.as_bytes().get(segment_end) != Some(&b'|') {
            let bad_end = value[segment_end..]
                .find('|')
                .map_or(value.len(), |relative| segment_end + relative);
            validate_urltransform_segment(
                &value[segment_start..bad_end],
                segment_start,
                options,
                source_span,
                result,
            );
            cursor = bad_end + usize::from(bad_end < value.len());
            continue;
        }
        cursor = segment_end + 1;
    }
}

fn validate_urltransform_segment(
    segment: &str,
    offset: usize,
    options: &ValidationOptions,
    source_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let segment_span = source_span.and_then(|span| {
        let start = span.start().checked_add(offset)?;
        let end = start.checked_add(segment.len())?;
        SourceSpan::new(start, end).ok()
    });
    let present = validate_regex_input(
        segment,
        RegexContext::UrlTransformValue,
        options,
        segment_span.or(source_span),
        segment_span.is_some(),
        result,
    );
    if !present {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "URL transform substitution requires a slash-delimited regular expression",
            segment_span.or(source_span),
        );
    }
}

fn urltransform_segment_span(
    source_span: Option<SourceSpan>,
    start: usize,
    end: usize,
    input_len: usize,
) -> Option<SourceSpan> {
    source_span
        .filter(|span| span.len() == input_len)
        .and_then(|span| {
            let start = span.start().checked_add(start)?;
            let end = span.start().checked_add(end)?;
            SourceSpan::new(start, end).ok()
        })
}

fn urltransform_slash(input: &str, mut index: usize, honor_class: bool) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut in_class = false;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 1;
            if index < bytes.len() {
                index += urltransform_char_width(input, index);
            }
            continue;
        }
        match bytes[index] {
            b'[' if honor_class && !in_class => in_class = true,
            b']' if honor_class && in_class => in_class = false,
            b'/' if !in_class => return Some(index),
            _ => {}
        }
        index += urltransform_char_width(input, index);
    }
    None
}

fn urltransform_char_width(input: &str, index: usize) -> usize {
    input[index..].chars().next().map_or(1, char::len_utf8)
}

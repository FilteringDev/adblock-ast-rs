//! URL-transform substitution pipeline validation.

use crate::compatibility_tables::RegexStage;
use crate::errors::ValidationErrorKind;
use crate::nodes::SourceSpan;
use crate::regex::RegexContext;

use super::diagnostics::{ValidationResult, push_error};
use super::options::ValidationOptions;
use super::regex_inputs::{push_regex_error, validate_regex_input};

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

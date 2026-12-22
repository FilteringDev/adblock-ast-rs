use std::borrow::Cow;

use crate::nodes::{
    ExtendedCssArgument, ExtendedCssArgumentValue, ExtendedCssPattern, ExtendedCssPatternKind,
    ExtendedCssSelectorList, SourceSpan, Value,
};

use super::{ExtendedCssDomAdapter, ExtendedCssRuntimeError, ExtendedCssRuntimeErrorKind};

pub(super) fn selector_argument(
    argument: Option<&ExtendedCssArgument>,
    span: Option<SourceSpan>,
) -> Result<&ExtendedCssSelectorList, ExtendedCssRuntimeError> {
    match argument.map(|argument| &argument.value) {
        Some(ExtendedCssArgumentValue::Selector(selector)) => Ok(selector),
        _ => Err(error(
            "extended-CSS operator requires a selector argument",
            span,
        )),
    }
}

pub(super) fn pattern_argument(
    argument: Option<&ExtendedCssArgument>,
    span: Option<SourceSpan>,
) -> Result<&ExtendedCssPattern, ExtendedCssRuntimeError> {
    argument
        .and_then(|argument| match &argument.value {
            ExtendedCssArgumentValue::Pattern(pattern) => Some(pattern),
            _ => None,
        })
        .ok_or_else(|| error("extended-CSS operator requires a pattern argument", span))
}

pub(super) fn pattern_from_argument(
    argument: &ExtendedCssArgument,
) -> Result<&ExtendedCssPattern, ExtendedCssRuntimeError> {
    match &argument.value {
        ExtendedCssArgumentValue::Pattern(pattern) => Ok(pattern),
        _ => Err(error(
            "name/value operator requires a pattern argument",
            argument.span,
        )),
    }
}

pub(super) fn name_value_argument(
    argument: Option<&ExtendedCssArgument>,
    span: Option<SourceSpan>,
) -> Result<(&Value<String>, Option<&ExtendedCssArgument>), ExtendedCssRuntimeError> {
    match argument.map(|argument| &argument.value) {
        Some(ExtendedCssArgumentValue::NameValue { name, value }) => Ok((name, value.as_deref())),
        _ => Err(error(
            "extended-CSS operator requires a name/value argument",
            span,
        )),
    }
}

pub(super) fn css_property_argument(
    argument: Option<&ExtendedCssArgument>,
    span: Option<SourceSpan>,
) -> Result<(&Value<String>, &ExtendedCssPattern), ExtendedCssRuntimeError> {
    match argument.map(|argument| &argument.value) {
        Some(ExtendedCssArgumentValue::CssProperty { property, pattern }) => {
            Ok((property, pattern))
        }
        _ => Err(error(
            "extended-CSS operator requires a CSS property/pattern argument",
            span,
        )),
    }
}

pub(super) fn raw_argument(
    argument: Option<&ExtendedCssArgument>,
    span: Option<SourceSpan>,
) -> Result<String, ExtendedCssRuntimeError> {
    match argument.map(|argument| &argument.value) {
        Some(ExtendedCssArgumentValue::Raw(value)) => Ok(value.value.clone()),
        _ => Err(error("extended-CSS operator requires a raw argument", span)),
    }
}

pub(super) fn integer_argument(
    argument: Option<&ExtendedCssArgument>,
    span: Option<SourceSpan>,
) -> Result<u32, ExtendedCssRuntimeError> {
    match argument.map(|argument| &argument.value) {
        Some(ExtendedCssArgumentValue::Integer(value)) => Ok(value.value),
        _ => Err(error(
            "extended-CSS operator requires an integer argument",
            span,
        )),
    }
}

#[derive(Copy, Clone)]
pub(super) enum MatchMode {
    Contains,
    Exact,
}

pub(super) fn matches_pattern<A: ExtendedCssDomAdapter>(
    adapter: &A,
    pattern: &ExtendedCssPattern,
    subject: &str,
    mode: MatchMode,
) -> Result<bool, ExtendedCssRuntimeError> {
    match pattern.kind {
        ExtendedCssPatternKind::Regex => adapter.matches_regex(
            &pattern.value.value,
            pattern
                .flags
                .as_ref()
                .map_or("", |flags| flags.value.as_str()),
            subject,
        ),
        ExtendedCssPatternKind::Wildcard => Ok(wildcard_matches(&pattern.value.value, subject)),
        ExtendedCssPatternKind::Literal => Ok(match mode {
            MatchMode::Contains => subject.contains(&pattern.value.value),
            MatchMode::Exact => subject == pattern.value.value,
        }),
    }
}

pub(super) fn matches_stylesheet_pattern<A: ExtendedCssDomAdapter>(
    adapter: &A,
    pattern: &ExtendedCssPattern,
    subject: &str,
) -> Result<bool, ExtendedCssRuntimeError> {
    match pattern.kind {
        ExtendedCssPatternKind::Regex => {
            let mut flags = pattern
                .flags
                .as_ref()
                .map_or_else(String::new, |flags| flags.value.clone());
            if !flags.contains('i') {
                flags.push('i');
            }
            adapter.matches_regex(&pattern.value.value, &flags, subject)
        }
        ExtendedCssPatternKind::Wildcard => Ok(wildcard_matches(
            &pattern.value.value.to_ascii_lowercase(),
            &subject.to_ascii_lowercase(),
        )),
        ExtendedCssPatternKind::Literal => {
            let pattern = match pattern.quote {
                crate::nodes::QuoteKind::Unquoted => Cow::Borrowed(pattern.value.value.as_str()),
                crate::nodes::QuoteKind::Single => Cow::Owned(format!("'{}'", pattern.value.value)),
                crate::nodes::QuoteKind::Double => {
                    Cow::Owned(format!("\"{}\"", pattern.value.value))
                }
                crate::nodes::QuoteKind::Backtick => {
                    return Err(ExtendedCssRuntimeError::new(
                        ExtendedCssRuntimeErrorKind::InvalidModel,
                        "ABP stylesheet patterns cannot use backtick quotes",
                    ));
                }
            };
            Ok(subject
                .to_ascii_lowercase()
                .contains(&pattern.to_ascii_lowercase()))
        }
    }
}

pub(super) fn matches_inline_pattern<A: ExtendedCssDomAdapter>(
    adapter: &A,
    pattern: &str,
    subject: &str,
) -> Result<bool, ExtendedCssRuntimeError> {
    if let Some(rest) = pattern.strip_prefix('/') {
        let Some(close) = rest.rfind('/') else {
            return Ok(pattern == subject);
        };
        adapter.matches_regex(&rest[..close], &rest[close + 1..], subject)
    } else if pattern.contains('*') {
        Ok(wildcard_matches(pattern, subject))
    } else {
        Ok(pattern == subject)
    }
}

pub(super) fn matches_path_pattern<A: ExtendedCssDomAdapter>(
    adapter: &A,
    pattern: &ExtendedCssPattern,
    subject: &str,
    ublock: bool,
) -> Result<bool, ExtendedCssRuntimeError> {
    let encoded;
    let value = if ublock {
        encoded = encode_non_ascii(&pattern.value.value);
        encoded.as_ref()
    } else {
        &pattern.value.value
    };
    match pattern.kind {
        ExtendedCssPatternKind::Regex => adapter.matches_regex(
            value,
            pattern
                .flags
                .as_ref()
                .map_or("", |flags| flags.value.as_str()),
            subject,
        ),
        ExtendedCssPatternKind::Wildcard => Ok(wildcard_matches(value, subject)),
        ExtendedCssPatternKind::Literal => Ok(if ublock {
            subject.contains(value)
        } else {
            subject == value
        }),
    }
}

pub(super) fn matches_inline_path_pattern<A: ExtendedCssDomAdapter>(
    adapter: &A,
    pattern: &str,
    subject: &str,
    ublock: bool,
) -> Result<bool, ExtendedCssRuntimeError> {
    if !ublock {
        return matches_inline_pattern(adapter, pattern, subject);
    }
    let pattern = unquote(pattern);
    let pattern = encode_non_ascii(pattern.as_ref());
    if let Some((pattern, flags)) = slash_regex_parts(&pattern) {
        adapter.matches_regex(pattern, flags, subject)
    } else {
        Ok(subject.contains(pattern.as_ref()))
    }
}

fn slash_regex_parts(pattern: &str) -> Option<(&str, &str)> {
    let rest = pattern.strip_prefix('/')?;
    let close = rest.rfind('/')?;
    if close == 0 {
        return None;
    }
    let flags = &rest[close + 1..];
    if !flags.bytes().all(|flag| matches!(flag, b'i' | b'm' | b'u')) {
        return None;
    }
    Some((&rest[..close], flags))
}

fn unquote(value: &str) -> Cow<'_, str> {
    let bytes = value.as_bytes();
    let Some((&quote, inner)) = bytes.first().zip(bytes.last()).and_then(|(first, last)| {
        if first == last && matches!(first, b'\'' | b'"') {
            Some((first, &value[1..value.len() - 1]))
        } else {
            None
        }
    }) else {
        return Cow::Borrowed(value);
    };
    if !inner
        .as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'\\' && matches!(pair[1], next if next == quote || next == b'\\'))
    {
        return Cow::Borrowed(inner);
    }
    let mut output = String::with_capacity(inner.len());
    let mut escaped = false;
    for character in inner.chars() {
        if escaped {
            if character == quote as char || character == '\\' {
                output.push(character);
            } else {
                output.push('\\');
                output.push(character);
            }
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else {
            output.push(character);
        }
    }
    if escaped {
        output.push('\\');
    }
    Cow::Owned(output)
}

fn encode_non_ascii(value: &str) -> Cow<'_, str> {
    if value.is_ascii() {
        return Cow::Borrowed(value);
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(value.len());
    let mut encoded = [0; 4];
    for character in value.chars() {
        if character.is_ascii() {
            output.push(character);
        } else {
            for byte in character.encode_utf8(&mut encoded).as_bytes() {
                output.push('%');
                output.push(HEX[(byte >> 4) as usize] as char);
                output.push(HEX[(byte & 0x0f) as usize] as char);
            }
        }
    }
    Cow::Owned(output)
}

fn wildcard_matches(pattern: &str, subject: &str) -> bool {
    let parts: Vec<_> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == subject;
    }
    let mut offset = 0;
    let anchored_start = !pattern.starts_with('*');
    let anchored_end = !pattern.ends_with('*');
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        let Some(relative) = subject[offset..].find(part) else {
            return false;
        };
        if index == 0 && anchored_start && relative != 0 {
            return false;
        }
        offset += relative + part.len();
    }
    !anchored_end
        || parts
            .last()
            .is_none_or(|part| part.is_empty() || subject.ends_with(part))
}

fn error(message: impl Into<String>, span: Option<SourceSpan>) -> ExtendedCssRuntimeError {
    let error = ExtendedCssRuntimeError::new(ExtendedCssRuntimeErrorKind::InvalidModel, message);
    span.map_or(error.clone(), |span| error.with_span(span))
}

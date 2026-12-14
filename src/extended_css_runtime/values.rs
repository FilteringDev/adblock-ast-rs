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

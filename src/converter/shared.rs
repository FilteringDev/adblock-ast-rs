use crate::errors::{ConversionError, ConversionErrorKind};
use crate::nodes::{Domain, DomainList, DomainListSeparator, Modifier, NewLine, Rule};
use crate::utils::split_by_unquoted_unescaped_non_regex;

pub(super) fn semantic_modifier(name: &str, value: Option<&str>, exception: bool) -> Modifier {
    let mut modifier = Modifier::new(name).with_exception(exception);
    if let Some(value) = value {
        modifier = modifier.with_value(value);
    }
    modifier
}

pub(super) fn append_modifier_domains(
    output: &mut DomainList,
    raw: &str,
    span: Option<crate::nodes::SourceSpan>,
) -> Result<(), ConversionError> {
    if raw.is_empty() {
        return Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            "domain modifier requires a value",
            span,
        ));
    }
    for item in split_by_unquoted_unescaped_non_regex(raw, b'|') {
        if item.is_empty() {
            return Err(error_at(
                ConversionErrorKind::IncompatibleModifier,
                "domain modifier contains an empty domain",
                span,
            ));
        }
        let (exception, value) = item
            .strip_prefix('~')
            .map_or((false, item), |value| (true, value));
        if value.is_empty() {
            return Err(error_at(
                ConversionErrorKind::IncompatibleModifier,
                "domain modifier contains an empty exception domain",
                span,
            ));
        }
        output
            .children
            .push(Domain::new(value).with_exception(exception));
    }
    output.separator = DomainListSeparator::Comma;
    Ok(())
}

pub(super) fn clone_domains(domains: &DomainList) -> DomainList {
    let mut output = domains.clone();
    output.raw = None;
    for domain in &mut output.children {
        domain.value.raw = None;
    }
    output
}

pub(super) fn expand_newlines(
    rules: &[Rule],
    output: &mut Vec<Rule>,
    source_newline: Option<NewLine>,
) {
    let count = rules.len();
    for (index, source) in rules.iter().enumerate() {
        let mut rule = source.clone();
        let newline = if index + 1 == count {
            source_newline
        } else {
            source_newline.or(Some(NewLine::Lf))
        };
        rule.metadata_mut().newline = newline;
        if let Some(raw) = &mut rule.metadata_mut().raw {
            raw.newline = newline;
        }
        output.push(rule);
    }
}

pub(super) fn error_at(
    kind: ConversionErrorKind,
    message: impl Into<String>,
    span: Option<crate::nodes::SourceSpan>,
) -> ConversionError {
    match span {
        Some(span) => ConversionError::at(kind, message, span),
        None => ConversionError::new(kind, message),
    }
}

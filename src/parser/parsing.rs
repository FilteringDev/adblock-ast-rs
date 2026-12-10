//! Convenience parsers for independently parsed modifier values and lists.

use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    App, AppList, Domain, DomainList, DomainListSeparator, Method, MethodList, Modifier,
    SourceSpan, StealthOption, StealthOptionList, Value,
};
use crate::utils::{
    find_next_unescaped, split_by_unescaped, split_by_unquoted_unescaped_non_regex,
    trim_rule_whitespace,
};

use super::ParserOptions;

/// Parses a pipe-separated cosmetic modifier domain list.
///
/// # Errors
///
/// Returns a typed error for an empty domain item or invalid source range.
pub fn parse_domain_list(input: &str) -> Result<DomainList, ParseError> {
    parse_domain_list_with_separator(input, DomainListSeparator::Pipe, &ParserOptions::default())
}

/// Parses a domain list with the selected separator and source-retention policy.
///
/// # Errors
///
/// Returns a typed error for an empty domain item or invalid source range.
pub fn parse_domain_list_with_separator(
    input: &str,
    separator: DomainListSeparator,
    options: &ParserOptions,
) -> Result<DomainList, ParseError> {
    let mut children = Vec::new();
    let mut offset = 0;
    for raw_item in split_by_unquoted_unescaped_non_regex(input, separator.as_str().as_bytes()[0]) {
        let item = parse_negatable_value(raw_item, input, &mut offset, options)?;
        children.push(Domain {
            value: item.value,
            exception: item.exception,
        });
    }
    Ok(finish_list(
        DomainList::new(separator, children),
        input,
        options,
    ))
}

/// Parses an independent network/cosmetic modifier.
///
/// # Errors
///
/// Returns a typed error for a missing modifier name.
pub fn parse_modifier(input: &str) -> Result<Modifier, ParseError> {
    parse_modifier_with_options(input, &ParserOptions::default())
}

/// Parses an independent modifier with explicit source-retention policy.
///
/// # Errors
///
/// Returns a typed error for a missing modifier name.
pub fn parse_modifier_with_options(
    input: &str,
    options: &ParserOptions,
) -> Result<Modifier, ParseError> {
    let trimmed = trim_rule_whitespace(input);
    let leading = input.len() - input.trim_start_matches([' ', '\t']).len();
    let (exception, body) = trimmed
        .strip_prefix('~')
        .map_or((false, trimmed), |body| (true, body));
    let exception_offset = usize::from(exception);
    let name_end = find_next_unescaped(body, b'=', 0).unwrap_or(body.len());
    let name = trim_rule_whitespace(&body[..name_end]);
    if name.is_empty() {
        return Err(ParseError::at(
            ParseErrorKind::ExpectedToken,
            "modifier name is missing",
            span(leading + exception_offset, leading + exception_offset)?,
        ));
    }
    let mut modifier = Modifier::new(name).with_exception(exception);
    modifier.name = retained_value(
        name,
        &input[leading + exception_offset..leading + exception_offset + name_end],
        leading + exception_offset,
        options,
    )?;
    if name_end < body.len() {
        let value_start = leading + exception_offset + name_end + 1;
        let value_raw = trim_rule_whitespace(&body[name_end + 1..]);
        let prefix = body[name_end + 1..]
            .len()
            .saturating_sub(body[name_end + 1..].trim_start_matches([' ', '\t']).len());
        modifier.value = Some(retained_value(
            value_raw,
            &input[value_start + prefix..value_start + prefix + value_raw.len()],
            value_start + prefix,
            options,
        )?);
    }
    if options.include_raw {
        modifier.raw = Some(input.to_owned());
    }
    if options.include_locations {
        modifier.span = Some(span(0, input.len())?);
    }
    Ok(modifier)
}

/// Parses a pipe-separated application list.
///
/// # Errors
///
/// Returns a typed error for an empty list item.
pub fn parse_app_list(input: &str) -> Result<AppList, ParseError> {
    parse_app_list_with_options(input, &ParserOptions::default())
}

/// Parses an application list with explicit source-retention policy.
///
/// # Errors
///
/// Returns a typed error for an empty list item.
pub fn parse_app_list_with_options(
    input: &str,
    options: &ParserOptions,
) -> Result<AppList, ParseError> {
    let mut offset = 0;
    let children = split_by_unescaped(input, b'|')
        .into_iter()
        .map(|raw| {
            let parsed = parse_negatable_value(raw, input, &mut offset, options)?;
            Ok(App {
                value: parsed.value,
                exception: parsed.exception,
            })
        })
        .collect::<Result<Vec<_>, ParseError>>()?;
    Ok(finish_list(AppList::new(children), input, options))
}

/// Parses a pipe-separated HTTP method list.
///
/// # Errors
///
/// Returns a typed error for an empty list item.
pub fn parse_method_list(input: &str) -> Result<MethodList, ParseError> {
    parse_method_list_with_options(input, &ParserOptions::default())
}

/// Parses an HTTP method list with explicit source-retention policy.
///
/// # Errors
///
/// Returns a typed error for an empty list item.
pub fn parse_method_list_with_options(
    input: &str,
    options: &ParserOptions,
) -> Result<MethodList, ParseError> {
    let mut offset = 0;
    let children = split_by_unescaped(input, b'|')
        .into_iter()
        .map(|raw| {
            let parsed = parse_negatable_value(raw, input, &mut offset, options)?;
            Ok(Method {
                value: parsed.value,
                exception: parsed.exception,
            })
        })
        .collect::<Result<Vec<_>, ParseError>>()?;
    Ok(finish_list(MethodList::new(children), input, options))
}

/// Parses a pipe-separated AdGuard stealth-option list.
///
/// # Errors
///
/// Returns a typed error for an empty list item.
pub fn parse_stealth_option_list(input: &str) -> Result<StealthOptionList, ParseError> {
    parse_stealth_option_list_with_options(input, &ParserOptions::default())
}

/// Parses a stealth-option list with explicit source-retention policy.
///
/// # Errors
///
/// Returns a typed error for an empty list item.
pub fn parse_stealth_option_list_with_options(
    input: &str,
    options: &ParserOptions,
) -> Result<StealthOptionList, ParseError> {
    let mut offset = 0;
    let children = split_by_unescaped(input, b'|')
        .into_iter()
        .map(|raw| {
            let parsed = parse_negatable_value(raw, input, &mut offset, options)?;
            Ok(StealthOption {
                value: parsed.value,
                exception: parsed.exception,
            })
        })
        .collect::<Result<Vec<_>, ParseError>>()?;
    Ok(finish_list(
        StealthOptionList::new(children),
        input,
        options,
    ))
}

#[derive(Debug)]
struct NegatableItem {
    value: Value<String>,
    exception: bool,
}

fn parse_negatable_value(
    raw_item: &str,
    source: &str,
    offset: &mut usize,
    options: &ParserOptions,
) -> Result<NegatableItem, ParseError> {
    let item_start = source[*offset..]
        .find(raw_item)
        .ok_or_else(|| ParseError::new(ParseErrorKind::InvalidSyntax, "invalid list offset"))?
        + *offset;
    *offset = item_start + raw_item.len() + 1;
    let leading = raw_item.len() - raw_item.trim_start_matches([' ', '\t']).len();
    let trimmed = trim_rule_whitespace(raw_item);
    let (exception, semantic) = trimmed
        .strip_prefix('~')
        .map_or((false, trimmed), |semantic| (true, semantic));
    if semantic.is_empty() {
        return Err(ParseError::at(
            ParseErrorKind::ExpectedToken,
            "list item is missing",
            span(item_start, item_start + raw_item.len())?,
        ));
    }
    let semantic_start = item_start + leading + usize::from(exception);
    Ok(NegatableItem {
        value: retained_value(semantic, raw_item, semantic_start, options)?,
        exception,
    })
}

fn retained_value(
    semantic: &str,
    raw: &str,
    start: usize,
    options: &ParserOptions,
) -> Result<Value<String>, ParseError> {
    let mut value = Value::new(semantic);
    if options.include_raw {
        value.raw = Some(raw.to_owned());
    }
    if options.include_locations {
        value.span = Some(span(start, start + semantic.len())?);
    }
    Ok(value)
}

fn finish_list<T: ParsedList>(mut list: T, input: &str, options: &ParserOptions) -> T {
    if options.include_locations {
        list.set_span(SourceSpan::new(0, input.len()).ok());
    }
    if options.include_raw {
        list.set_raw(Some(input.to_owned()));
    }
    list
}

trait ParsedList {
    fn set_span(&mut self, span: Option<SourceSpan>);
    fn set_raw(&mut self, raw: Option<String>);
}

macro_rules! impl_parsed_list {
    ($ty:ty) => {
        impl ParsedList for $ty {
            fn set_span(&mut self, span: Option<SourceSpan>) {
                self.span = span;
            }

            fn set_raw(&mut self, raw: Option<String>) {
                self.raw = raw;
            }
        }
    };
}

impl_parsed_list!(DomainList);
impl_parsed_list!(AppList);
impl_parsed_list!(MethodList);
impl_parsed_list!(StealthOptionList);

fn span(start: usize, end: usize) -> Result<SourceSpan, ParseError> {
    SourceSpan::new(start, end).map_err(|_| {
        ParseError::new(
            ParseErrorKind::InvalidConfiguration,
            "parser produced an invalid source range",
        )
    })
}

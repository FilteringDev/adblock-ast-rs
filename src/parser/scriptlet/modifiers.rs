use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{Modifier, ModifierList, Value};
use crate::utils::find_next_unquoted_unescaped_non_regex_byte;

use super::super::ParserOptions;
use super::Offsetter;
use super::calls::separator_positions;
use super::syntax::{is_space_or_tab, trimmed_range};

pub(super) fn parse_modifiers(
    input: &str,
    open: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ModifierList, ParseError> {
    let inner_start = open + 2;
    let inner_end = end - 1;
    if trimmed_range(input, inner_start, inner_end).0 == inner_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "cosmetic modifier list cannot be empty",
            inner_start,
            inner_end,
        ));
    }

    let delimiters = separator_positions(input, b',', inner_start, inner_end, false);
    let mut children = Vec::new();
    let mut piece_start = inner_start;
    for separator in delimiters.into_iter().chain(std::iter::once(inner_end)) {
        let (modifier_start, modifier_end) = trimmed_range(input, piece_start, separator);
        if modifier_start == modifier_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "cosmetic modifier list contains an empty modifier",
                piece_start,
                separator,
            ));
        }
        children.push(parse_modifier(
            input,
            modifier_start,
            modifier_end,
            options,
            offsetter,
        )?);
        piece_start = separator + 1;
    }

    let mut list = ModifierList::new(children);
    if options.include_locations {
        list = list.with_span(offsetter.span(open, end)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[open..end]);
    }
    Ok(list)
}

pub(super) fn parse_modifier(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Modifier, ParseError> {
    let (exception, mut name_start) = if input.as_bytes()[start] == b'~' {
        (true, start + 1)
    } else {
        (false, start)
    };
    if name_start >= end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "cosmetic modifier is missing its name",
            start,
            end,
        ));
    }
    if input.as_bytes()[name_start] == b'~' {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "cosmetic modifier cannot start with two negation markers",
            name_start,
            name_start + 1,
        ));
    }
    if is_space_or_tab(input.as_bytes()[name_start]) {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "whitespace is not allowed after a modifier negation marker",
            start,
            name_start + 1,
        ));
    }

    let equals = find_next_unquoted_unescaped_non_regex_byte(input, b'=', name_start)
        .filter(|position| *position < end);
    let name_end = equals.unwrap_or(end);
    while name_start < name_end && is_space_or_tab(input.as_bytes()[name_start]) {
        name_start += 1;
    }
    if name_start == name_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "cosmetic modifier is missing its name",
            start,
            end,
        ));
    }
    if input[name_start..name_end].bytes().any(is_space_or_tab) {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "whitespace is not allowed in a cosmetic modifier name",
            name_start,
            name_end,
        ));
    }

    let mut name = Value::new(&input[name_start..name_end]);
    if options.include_raw {
        name = name.with_raw(&input[name_start..name_end]);
    }
    if options.include_locations {
        name = name.with_span(offsetter.span(name_start, name_end)?);
    }

    let mut modifier = Modifier {
        name,
        value: None,
        exception,
        span: None,
        raw: None,
    };
    if let Some(equals) = equals {
        let value_start = equals + 1;
        if value_start >= end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "cosmetic modifier is missing its value",
                value_start,
                end,
            ));
        }
        if is_space_or_tab(input.as_bytes()[value_start]) {
            return Err(offsetter.error(
                ParseErrorKind::UnexpectedToken,
                "whitespace is not allowed at the start of a modifier value",
                equals,
                value_start + 1,
            ));
        }
        let mut value = Value::new(&input[value_start..end]);
        if options.include_raw {
            value = value.with_raw(&input[value_start..end]);
        }
        if options.include_locations {
            value = value.with_span(offsetter.span(value_start, end)?);
        }
        modifier.value = Some(value);
    }
    if options.include_locations {
        modifier.span = Some(offsetter.span(start, end)?);
    }
    if options.include_raw {
        modifier.raw = Some(input[start..end].to_owned());
    }
    Ok(modifier)
}

pub(super) fn misplaced_modifier_start(input: &str, start: usize, end: usize) -> Option<usize> {
    let mut cursor = start;
    while let Some(position) = find_next_unquoted_unescaped_non_regex_byte(input, b'[', cursor)
        .filter(|index| *index < end)
    {
        if input.as_bytes().get(position + 1) == Some(&b'$') {
            return Some(position);
        }
        cursor = position + 1;
    }
    None
}

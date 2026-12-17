use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    Parameter, ParameterList, QuoteKind, ScriptletArgument, ScriptletInjectionRuleBody,
};
use crate::utils::{
    find_next_unquoted_unescaped_non_regex_byte, is_escaped_at, unescape_single_escaped_occurrences,
};

use super::super::ParserOptions;
use super::Offsetter;

pub(super) fn parse_abp_call(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ParameterList, ParseError> {
    let mut children = Vec::new();
    let mut token_start = None;
    let mut quote_start = None;
    let mut escaped = false;
    let mut index = start;

    while index < end {
        let character = input[index..]
            .chars()
            .next()
            .expect("index is a UTF-8 boundary");
        let next = index + character.len_utf8();
        if escaped {
            escaped = false;
            index = next;
            continue;
        }
        if character == '\\' {
            token_start.get_or_insert(index);
            escaped = true;
            index = next;
            continue;
        }
        if character == '\'' {
            token_start.get_or_insert(index);
            if quote_start.is_some() {
                quote_start = None;
            } else {
                quote_start = Some(index);
            }
            index += 1;
            continue;
        }
        if character.is_whitespace() && quote_start.is_none() {
            if let Some(parameter_start) = token_start.take() {
                children.push(Parameter::Value(parse_abp_argument(
                    input,
                    parameter_start,
                    index,
                    options,
                    offsetter,
                )?));
            }
        } else {
            token_start.get_or_insert(index);
        }
        index = next;
    }
    if escaped {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "Adblock Plus snippet escape is incomplete",
            end.saturating_sub(1),
            end,
        ));
    }
    if let Some(open_at) = quote_start {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "Adblock Plus snippet quote is not closed",
            open_at,
            open_at + 1,
        ));
    }
    if let Some(parameter_start) = token_start {
        children.push(Parameter::Value(parse_abp_argument(
            input,
            parameter_start,
            end,
            options,
            offsetter,
        )?));
    }

    let mut list = ParameterList::new(children);
    if options.include_locations {
        list = list.with_span(offsetter.span(start, end)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[start..end]);
    }
    Ok(list)
}

pub(super) fn parse_abp_argument(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletArgument, ParseError> {
    let raw = &input[start..end];
    let value = decode_abp_argument(raw, start, offsetter)?;
    let quote = if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        QuoteKind::Single
    } else {
        QuoteKind::Unquoted
    };
    let mut argument = ScriptletArgument::new(value, quote);
    if options.include_raw {
        argument = argument.with_raw(raw);
    }
    if options.include_locations {
        argument = argument.with_span(offsetter.span(start, end)?);
    }
    Ok(argument)
}

fn decode_abp_argument(
    input: &str,
    base_offset: usize,
    offsetter: Offsetter,
) -> Result<String, ParseError> {
    let mut output = String::with_capacity(input.len());
    let mut pending_surrogate = None;
    let mut index = 0;
    while index < input.len() {
        let character = input[index..]
            .chars()
            .next()
            .expect("index is a UTF-8 boundary");
        let next = index + character.len_utf8();
        if character == '\'' {
            index = next;
            continue;
        }
        if character != '\\' {
            push_abp_character(
                &mut output,
                character,
                &mut pending_surrogate,
                index,
                base_offset,
                offsetter,
            )?;
            index = next;
            continue;
        }
        if next >= input.len() {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "Adblock Plus snippet escape is incomplete",
                base_offset + index,
                base_offset + next,
            ));
        }
        let escaped = input[next..]
            .chars()
            .next()
            .expect("escape suffix begins at a UTF-8 boundary");
        let escaped_end = next + escaped.len_utf8();
        if escaped == 'u' {
            let digits_start = escaped_end;
            let digits_end = digits_start + 4;
            let digits = input.get(digits_start..digits_end).ok_or_else(|| {
                offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "Adblock Plus Unicode escape must contain four hexadecimal digits",
                    base_offset + index,
                    base_offset + input.len(),
                )
            })?;
            let code_unit = u16::from_str_radix(digits, 16).map_err(|_| {
                offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "Adblock Plus Unicode escape must contain four hexadecimal digits",
                    base_offset + digits_start,
                    base_offset + digits_end,
                )
            })?;
            push_abp_code_unit(
                &mut output,
                code_unit,
                &mut pending_surrogate,
                index,
                base_offset,
                offsetter,
            )?;
            index = digits_end;
        } else {
            let decoded = match escaped {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            };
            push_abp_character(
                &mut output,
                decoded,
                &mut pending_surrogate,
                index,
                base_offset,
                offsetter,
            )?;
            index = escaped_end;
        }
    }
    if let Some((_, position)) = pending_surrogate {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "Adblock Plus Unicode surrogate escape is not paired",
            base_offset + position,
            base_offset + input.len(),
        ));
    }
    Ok(output)
}

fn push_abp_character(
    output: &mut String,
    character: char,
    pending_surrogate: &mut Option<(u16, usize)>,
    position: usize,
    base_offset: usize,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if pending_surrogate.is_some() {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "Adblock Plus Unicode surrogate escape is not paired",
            base_offset + pending_surrogate.expect("checked above").1,
            base_offset + position,
        ));
    }
    output.push(character);
    Ok(())
}

fn push_abp_code_unit(
    output: &mut String,
    code_unit: u16,
    pending_surrogate: &mut Option<(u16, usize)>,
    position: usize,
    base_offset: usize,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if let Some((high, high_position)) = pending_surrogate.take() {
        if !(0xdc00..=0xdfff).contains(&code_unit) {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "Adblock Plus Unicode surrogate escape is not paired",
                base_offset + high_position,
                base_offset + position + 6,
            ));
        }
        let scalar =
            0x1_0000 + ((u32::from(high) - 0xd800) << 10) + (u32::from(code_unit) - 0xdc00);
        output.push(
            char::from_u32(scalar).expect("paired UTF-16 surrogates produce a Unicode scalar"),
        );
    } else if (0xd800..=0xdbff).contains(&code_unit) {
        *pending_surrogate = Some((code_unit, position));
    } else if (0xdc00..=0xdfff).contains(&code_unit) {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "Adblock Plus Unicode low surrogate escape is not preceded by a high surrogate",
            base_offset + position,
            base_offset + position + 6,
        ));
    } else {
        output.push(char::from_u32(u32::from(code_unit)).expect("u16 is a Unicode scalar"));
    }
    Ok(())
}

pub(super) fn parse_quoted_argument(
    input: &str,
    start: usize,
    end: usize,
    require_quotes: bool,
    decode_escaped: Option<char>,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletArgument, ParseError> {
    let raw = &input[start..end];
    let first_quote = raw.as_bytes().first().copied();
    let quote = match first_quote {
        Some(b'\'') => QuoteKind::Single,
        Some(b'"') => QuoteKind::Double,
        Some(b'`') if !require_quotes => QuoteKind::Backtick,
        _ => QuoteKind::Unquoted,
    };
    if require_quotes && quote == QuoteKind::Unquoted {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "AdGuard scriptlet parameter must be single- or double-quoted",
            start,
            end,
        ));
    }
    let value = if quote == QuoteKind::Unquoted {
        decode_escaped.map_or_else(
            || raw.to_owned(),
            |character| unescape_single_escaped_occurrences(raw, character).into_owned(),
        )
    } else {
        if end - start < 2 || raw.as_bytes()[end - start - 1] != raw.as_bytes()[0] {
            return Err(offsetter.error(
                ParseErrorKind::UnbalancedDelimiter,
                "scriptlet parameter quote is not closed",
                start,
                start + 1,
            ));
        }
        let closing = raw.len() - 1;
        if (1..closing)
            .any(|index| raw.as_bytes()[index] == raw.as_bytes()[0] && !is_escaped_at(raw, index))
        {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "scriptlet parameter closes its quote before the end of the parameter",
                start,
                end,
            ));
        }
        let inner = &raw[1..closing];
        match decode_escaped {
            Some(character) => decode_quoted(
                &unescape_single_escaped_occurrences(inner, character),
                raw.as_bytes()[0],
            ),
            None => decode_quoted(inner, raw.as_bytes()[0]),
        }
    };

    let mut argument = ScriptletArgument::new(value, quote);
    if options.include_raw {
        argument = argument.with_raw(raw);
    }
    if options.include_locations {
        argument = argument.with_span(offsetter.span(start, end)?);
    }
    Ok(argument)
}

pub(super) fn decode_quoted(input: &str, quote: u8) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' && index + 1 < bytes.len() && bytes[index + 1] == quote {
            output.push(char::from(bytes[index + 1]));
            index += 2;
            continue;
        }
        let character = input[index..]
            .chars()
            .next()
            .expect("index is a UTF-8 boundary in a byte scan");
        output.push(character);
        index += character.len_utf8();
    }
    output
}

pub(super) fn final_closing_parenthesis(
    input: &str,
    open: usize,
    body_end: usize,
    syntax: &str,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    if body_end <= open + 1 {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            format!("{syntax} scriptlet call is missing ')'"),
            open,
            open + 1,
        ));
    }

    let close = body_end - 1;
    if input.as_bytes()[close] != b')' || is_escaped_at(input, close) {
        let prior_close = crate::utils::find_next_unquoted_unescaped_byte(input, b')', open + 1);
        if let Some(position) = prior_close.filter(|position| *position < close) {
            return Err(offsetter.error(
                ParseErrorKind::UnexpectedToken,
                format!("unexpected suffix after {syntax} scriptlet call"),
                position + 1,
                body_end,
            ));
        }
        validate_call_inner_delimiters(input, open + 1, body_end, offsetter)?;
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            format!("{syntax} scriptlet call is missing an unescaped final ')'"),
            close,
            close + 1,
        ));
    }
    Ok(close)
}

pub(super) fn validate_call_inner_delimiters(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    let mut quote = None;
    for (index, byte) in input
        .as_bytes()
        .iter()
        .copied()
        .enumerate()
        .take(end)
        .skip(start)
    {
        if is_escaped_at(input, index) {
            continue;
        }
        match (quote, byte) {
            (Some((current, _)), candidate) if candidate == current => quote = None,
            (Some(_), _) => {}
            (None, b'\'' | b'"' | b'`') => quote = Some((byte, index)),
            (None, _) => {}
        }
    }
    if let Some((_, index)) = quote {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "scriptlet parameter quote is not closed",
            index,
            index + 1,
        ));
    }
    Ok(())
}

pub(super) fn parameter_list(
    input: &str,
    inside_start: usize,
    close: usize,
    children: Vec<Parameter>,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Option<ParameterList>, ParseError> {
    if children.is_empty() {
        return Ok(None);
    }
    let mut list = ParameterList::new(children);
    if options.include_locations {
        list = list.with_span(offsetter.span(inside_start, close)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[inside_start..close]);
    }
    Ok(Some(list))
}

pub(super) fn separator_positions(
    input: &str,
    separator: u8,
    start: usize,
    end: usize,
    honor_quote_only: bool,
) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut cursor = start;
    while let Some(position) = if honor_quote_only {
        crate::utils::find_next_unquoted_unescaped_byte(input, separator, cursor)
    } else {
        find_next_unquoted_unescaped_non_regex_byte(input, separator, cursor)
    } {
        if position >= end {
            break;
        }
        positions.push(position);
        cursor = position + 1;
    }
    positions
}

pub(super) fn abp_semicolon_positions(input: &str, start: usize, end: usize) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut quote = false;
    for (index, byte) in input
        .as_bytes()
        .iter()
        .copied()
        .enumerate()
        .take(end)
        .skip(start)
    {
        if is_escaped_at(input, index) {
            continue;
        }
        match byte {
            b'\'' => quote = !quote,
            b';' if !quote => positions.push(index),
            _ => {}
        }
    }
    positions
}

pub(super) fn make_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    children: Vec<ParameterList>,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletInjectionRuleBody, ParseError> {
    let mut body = ScriptletInjectionRuleBody::new(children);
    if options.include_locations {
        body = body.with_span(offsetter.span(body_start, body_end)?);
    }
    if options.include_raw {
        body = body.with_raw(&input[body_start..body_end]);
    }
    Ok(body)
}

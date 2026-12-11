use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{Parameter, ParameterList, QuoteKind, ScriptletArgument};
use crate::utils::{quote_kind, strip_matching_quotes, unescape_single_escaped_occurrences};

use super::super::ParserOptions;
use super::common::{Offsetter, is_escaped_at, trimmed_range};

pub(super) fn parse_parameter_list(
    input: &str,
    content_start: usize,
    content_end: usize,
    list_start: usize,
    list_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ParameterList, ParseError> {
    validate_balanced(input, content_start, content_end, true, offsetter)?;
    let (trimmed_start, trimmed_end) = trimmed_range(input, content_start, content_end);
    let separators = comma_positions(input, content_start, content_end, offsetter)?;
    let mut children = Vec::new();
    if trimmed_start != trimmed_end {
        let parameter_count = separators.len() + 1;
        let mut piece_start = content_start;
        for (index, separator) in separators
            .into_iter()
            .chain(std::iter::once(content_end))
            .enumerate()
        {
            let (start, end) = trimmed_range(input, piece_start, separator);
            if start == end {
                children.push(Parameter::empty(
                    options
                        .include_locations
                        .then(|| offsetter.span(start, start))
                        .transpose()?,
                    index + 1 == parameter_count,
                ));
            } else {
                children.push(Parameter::Value(parse_argument(
                    input, start, end, options, offsetter,
                )?));
            }
            piece_start = separator + 1;
        }
    }

    let mut list = ParameterList::new(children);
    if options.include_locations {
        list = list.with_span(offsetter.span(list_start, list_end)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[list_start..list_end]);
    }
    Ok(list)
}

pub(super) fn parse_argument(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletArgument, ParseError> {
    let raw = &input[start..end];
    let selected_quote = quote_kind(raw);
    let semantic = if selected_quote == QuoteKind::Unquoted {
        unescape_single_escaped_occurrences(raw, ',').into_owned()
    } else {
        let inner = strip_matching_quotes(raw);
        let quote = match selected_quote {
            QuoteKind::Single => '\'',
            QuoteKind::Double => '"',
            QuoteKind::Backtick => '`',
            QuoteKind::Unquoted => unreachable!(),
        };
        decode_quoted(inner, quote)
    };
    let mut argument = ScriptletArgument::new(semantic, selected_quote);
    if options.include_raw {
        argument = argument.with_raw(raw);
    }
    if options.include_locations {
        argument = argument.with_span(offsetter.span(start, end)?);
    }
    Ok(argument)
}

pub(super) fn decode_quoted(input: &str, quote: char) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if bytes[index] == b'\\' && bytes.get(index + 1) == Some(&(quote as u8)) {
            output.push(quote);
            index += 2;
            continue;
        }
        let character = input[index..]
            .chars()
            .next()
            .expect("scanner index is a UTF-8 boundary");
        output.push(character);
        index += character.len_utf8();
    }
    output
}

pub(super) fn validate_balanced(
    input: &str,
    start: usize,
    end: usize,
    reject_nesting: bool,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    let mut quote: Option<(u8, usize)> = None;
    let mut depth = 0;
    for index in start..end {
        let byte = input.as_bytes()[index];
        if is_escaped_at(input, index) {
            continue;
        }
        if let Some((current, _)) = quote {
            if byte == current {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some((byte, index)),
            b'(' => {
                depth += 1;
                if reject_nesting && depth > 1 {
                    return Err(offsetter.error(
                        ParseErrorKind::UnexpectedToken,
                        "nested parentheses are not supported in comment parameters",
                        index,
                        index + 1,
                    ));
                }
            }
            b')' => {
                if depth == 0 {
                    return Err(offsetter.error(
                        ParseErrorKind::UnbalancedDelimiter,
                        "comment parameters have an unmatched ')'",
                        index,
                        index + 1,
                    ));
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    if let Some((_, index)) = quote {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "comment parameter quote is not closed",
            index,
            index + 1,
        ));
    }
    if depth != 0 {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "comment parameters have an unclosed parenthesis",
            end.saturating_sub(1),
            end,
        ));
    }
    Ok(())
}

pub(super) fn comma_positions(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<Vec<usize>, ParseError> {
    let mut separators = Vec::new();
    let mut quote = None;
    let mut depth = 0;
    for index in start..end {
        let byte = input.as_bytes()[index];
        if is_escaped_at(input, index) {
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => separators.push(index),
            _ => {}
        }
    }
    if quote.is_some() || depth != 0 {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "comment parameter list is unbalanced",
            start,
            end,
        ));
    }
    Ok(separators)
}

pub(super) fn matching_closing_parenthesis(
    input: &str,
    open: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<Option<usize>, ParseError> {
    let mut quote = None;
    let mut depth = 0;
    for index in open..end {
        let byte = input.as_bytes()[index];
        if is_escaped_at(input, index) {
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Err(offsetter.error(
                        ParseErrorKind::UnbalancedDelimiter,
                        "comment parameters contain an unmatched ')'",
                        index,
                        index + 1,
                    ));
                }
                depth -= 1;
                if depth == 0 {
                    return Ok(Some(index));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

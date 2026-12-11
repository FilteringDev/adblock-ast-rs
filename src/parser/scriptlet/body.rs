use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{Parameter, ScriptletInjectionRuleBody};

use super::super::ParserOptions;
use super::Offsetter;
use super::calls::{
    self as calls, final_closing_parenthesis, make_body, parameter_list, parse_quoted_argument,
    separator_positions, validate_call_inner_delimiters,
};
use super::syntax::trimmed_range;

pub(super) fn parse_adguard_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletInjectionRuleBody, ParseError> {
    const PREFIX: &str = "//scriptlet(";
    if !input[body_start..body_end].starts_with(PREFIX) {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "AdGuard scriptlet body must start with //scriptlet(",
            body_start,
            body_start.min(input.len()),
        ));
    }
    let open = body_start + PREFIX.len() - 1;
    let close = final_closing_parenthesis(input, open, body_end, "AdGuard", offsetter)?;
    validate_call_inner_delimiters(input, open + 1, close, offsetter)?;

    let inside_start = open + 1;
    let separators = separator_positions(input, b',', inside_start, close, true);
    let mut children = Vec::new();
    let (content_start, content_end) = trimmed_range(input, inside_start, close);
    let mut expected_quote = None;
    if content_start != content_end {
        let mut piece_start = inside_start;
        for separator in separators.into_iter().chain(std::iter::once(close)) {
            let (start, end) = trimmed_range(input, piece_start, separator);
            if start == end {
                return Err(offsetter.error(
                    ParseErrorKind::ExpectedToken,
                    "AdGuard scriptlet parameters must all be quoted",
                    piece_start,
                    separator,
                ));
            }
            let argument =
                parse_quoted_argument(input, start, end, true, None, options, offsetter)?;
            if let Some(quote) = expected_quote
                && quote != argument.quote
            {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "AdGuard scriptlet parameters must use one quote kind",
                    start,
                    end,
                ));
            }
            expected_quote = Some(argument.quote);
            children.push(Parameter::Value(argument));
            piece_start = separator + 1;
        }
    }

    let calls = parameter_list(input, open + 1, close, children, options, offsetter)?
        .into_iter()
        .collect();
    make_body(input, body_start, body_end, calls, options, offsetter)
}

pub(super) fn parse_ubo_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletInjectionRuleBody, ParseError> {
    let prefix = if input[body_start..body_end].starts_with("+js(") {
        "+js("
    } else if input[body_start..body_end].starts_with("script:inject(") {
        "script:inject("
    } else {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "uBlock scriptlet body must use +js(...) or script:inject(...)",
            body_start,
            input.len(),
        ));
    };
    let open = body_start + prefix.len() - 1;
    let close = final_closing_parenthesis(input, open, body_end, "uBlock", offsetter)?;
    validate_call_inner_delimiters(input, open + 1, close, offsetter)?;

    let inside_start = open + 1;
    let mut children = Vec::new();
    let (content_start, content_end) = trimmed_range(input, inside_start, close);
    if content_start != content_end {
        let separators = separator_positions(input, b',', inside_start, close, true);
        let parameter_count = separators.len() + 1;
        let mut piece_start = inside_start;
        for (index, separator) in separators
            .into_iter()
            .chain(std::iter::once(close))
            .enumerate()
        {
            let (start, end) = trimmed_range(input, piece_start, separator);
            if start == end {
                if index == 0 {
                    return Err(offsetter.error(
                        ParseErrorKind::ExpectedToken,
                        "a nonempty uBlock scriptlet list requires a first name",
                        piece_start,
                        separator,
                    ));
                }
                children.push(Parameter::empty(
                    options
                        .include_locations
                        .then(|| offsetter.span(start, start))
                        .transpose()?,
                    index + 1 == parameter_count,
                ));
            } else {
                let argument =
                    parse_quoted_argument(input, start, end, false, Some(','), options, offsetter)?;
                children.push(Parameter::Value(argument));
            }
            piece_start = separator + 1;
        }
    }

    let calls = parameter_list(input, open + 1, close, children, options, offsetter)?
        .into_iter()
        .collect();
    make_body(input, body_start, body_end, calls, options, offsetter)
}

pub(super) fn parse_abp_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletInjectionRuleBody, ParseError> {
    if body_start == body_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "Adblock Plus snippet body cannot be empty",
            body_start,
            body_end,
        ));
    }

    let semicolons = separator_positions(input, b';', body_start, body_end, false);
    let mut ranges = Vec::new();
    let mut call_start = body_start;
    for semicolon in semicolons {
        ranges.push((call_start, semicolon));
        call_start = semicolon + 1;
    }
    ranges.push((call_start, body_end));

    if ranges
        .last()
        .is_some_and(|(start, end)| trimmed_range(input, *start, *end).0 == *end)
    {
        ranges.pop();
    }

    let mut calls = Vec::new();
    for (start, end) in ranges {
        let (call_start, call_end) = trimmed_range(input, start, end);
        if call_start == call_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "Adblock Plus snippet body contains an empty call",
                start,
                end,
            ));
        }
        calls.push(calls::parse_abp_call(
            input, call_start, call_end, options, offsetter,
        )?);
    }
    if calls.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "Adblock Plus snippet body cannot contain only a trailing semicolon",
            body_start,
            body_end,
        ));
    }

    make_body(input, body_start, body_end, calls, options, offsetter)
}

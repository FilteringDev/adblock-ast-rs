use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{FilterList, NewLine};
use crate::tokenizer::{LineEnding, lines};

use super::ParserOptions;
use super::rule::parse_rule_line;

/// Parses a filter list line by line.
///
/// CRLF, LF, and CR are recognized independently. The tokenizer's final empty
/// line is retained, including for an input ending in a line break.
///
/// # Errors
///
/// Returns the first rule error in strict mode or a source-offset error.
pub fn parse_filter_list(input: &str, options: &ParserOptions) -> Result<FilterList, ParseError> {
    parse_filter_list_at(input, options, 0)
}

/// Parses a filter list using `base_offset` for all retained source spans.
///
/// # Errors
///
/// Returns the first rule error in strict mode or a source-offset error.
pub fn parse_filter_list_at(
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
) -> Result<FilterList, ParseError> {
    let end = base_offset.checked_add(input.len()).ok_or_else(|| {
        ParseError::new(
            ParseErrorKind::InvalidConfiguration,
            "source offset overflow",
        )
    })?;
    let mut rules = Vec::new();
    for line in lines(input) {
        let line_base = base_offset
            .checked_add(line.content_span.start())
            .ok_or_else(|| {
                ParseError::new(
                    ParseErrorKind::InvalidConfiguration,
                    "source offset overflow",
                )
            })?;
        let newline = line.ending.map(newline);
        rules.push(parse_rule_line(
            line.text,
            options,
            line_base,
            Some(line.lexeme),
            newline,
        )?);
    }

    let mut list = FilterList::new(rules);
    if options.include_locations {
        let span = crate::nodes::SourceSpan::new(base_offset, end).map_err(|_| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "parser produced an invalid source range",
            )
        })?;
        list = list.with_span(span);
    }
    if options.include_raw {
        list = list.with_raw(input);
    }
    Ok(list)
}

const fn newline(ending: LineEnding) -> NewLine {
    match ending {
        LineEnding::CrLf => NewLine::CrLf,
        LineEnding::Lf => NewLine::Lf,
        LineEnding::Cr => NewLine::Cr,
    }
}

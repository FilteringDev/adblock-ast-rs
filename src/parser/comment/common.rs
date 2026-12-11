use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{AdblockSyntax, CommentMarker, RawSource, RuleMetadata, SourceSpan, Value};
use crate::utils::is_rule_whitespace;

use super::super::ParserOptions;

pub(super) const COSMETIC_SEPARATORS: &[&str] = &[
    "#@$?#", "#@$#", "#@%#", "#@?#", "#$?#", "#%#", "#@#", "#$#", "#?#", "##", "$@$", "$$",
];

#[derive(Copy, Clone)]
pub(super) struct Offsetter {
    base: usize,
    length: usize,
}

impl Offsetter {
    pub(super) fn new(base: usize, input: &str) -> Result<Self, ParseError> {
        base.checked_add(input.len()).ok_or_else(|| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "source offset overflow",
            )
        })?;
        Ok(Self {
            base,
            length: input.len(),
        })
    }

    pub(super) fn span(self, start: usize, end: usize) -> Result<SourceSpan, ParseError> {
        if start > end || end > self.length {
            return Err(ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "parser produced an invalid source range",
            ));
        }
        let absolute_start = self.base.checked_add(start).ok_or_else(|| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "source offset overflow",
            )
        })?;
        let absolute_end = self.base.checked_add(end).ok_or_else(|| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "source offset overflow",
            )
        })?;
        SourceSpan::new(absolute_start, absolute_end).map_err(|_| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "parser produced an invalid source range",
            )
        })
    }

    pub(super) fn error(
        self,
        kind: ParseErrorKind,
        message: impl Into<String>,
        start: usize,
        end: usize,
    ) -> ParseError {
        match self.span(start, end) {
            Ok(span) => ParseError::at(kind, message, span),
            Err(error) => error,
        }
    }
}

pub(super) fn metadata(
    syntax: AdblockSyntax,
    input: &str,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<RuleMetadata, ParseError> {
    let mut metadata = RuleMetadata::new(syntax);
    if options.include_locations {
        metadata = metadata.with_span(offsetter.span(0, input.len())?);
    }
    if options.include_raw {
        metadata = metadata.with_raw(RawSource::new(input));
    }
    Ok(metadata)
}

pub(super) fn value(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Value<String>, ParseError> {
    lexeme(
        &input[start..end],
        &input[start..end],
        start,
        end,
        options,
        offsetter,
    )
}

pub(super) fn lexeme<T>(
    semantic: impl Into<T>,
    raw: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Value<T>, ParseError> {
    let mut item = Value::new(semantic);
    if options.include_raw {
        item = item.with_raw(raw);
    }
    if options.include_locations {
        item = item.with_span(offsetter.span(start, end)?);
    }
    Ok(item)
}

pub(super) fn comment_marker(
    marker: u8,
    offsetter: Offsetter,
    at: usize,
) -> Result<CommentMarker, ParseError> {
    match marker {
        b'!' => Ok(CommentMarker::Regular),
        b'#' => Ok(CommentMarker::Hashmark),
        _ => Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "invalid comment marker",
            at,
            at + 1,
        )),
    }
}

pub(super) fn find_first_cosmetic_separator(input: &str) -> Option<(usize, usize)> {
    COSMETIC_SEPARATORS
        .iter()
        .filter_map(|separator| {
            input
                .find(separator)
                .map(|start| (start, start + separator.len()))
        })
        .min_by_key(|(start, end)| (*start, *end))
}

pub(super) fn contains_cosmetic_separator(input: &str) -> bool {
    COSMETIC_SEPARATORS
        .iter()
        .any(|separator| input.contains(separator))
}

pub(super) fn reject_line_break(input: &str, offsetter: Offsetter) -> Result<(), ParseError> {
    if let Some(index) = input
        .as_bytes()
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n' | b'\x0c'))
    {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "a comment rule cannot contain a line ending",
            index,
            index + 1,
        ));
    }
    Ok(())
}

pub(super) fn trimmed_range(input: &str, start: usize, end: usize) -> (usize, usize) {
    let trimmed_start = input.as_bytes()[start..end]
        .iter()
        .position(|byte| !is_rule_whitespace(*byte))
        .map_or(end, |index| start + index);
    let trimmed_end = input.as_bytes()[start..end]
        .iter()
        .rposition(|byte| !is_rule_whitespace(*byte))
        .map_or(trimmed_start, |index| start + index + 1);
    (trimmed_start, trimmed_end)
}

pub(super) fn skip_whitespace(input: &str, start: usize, end: usize) -> usize {
    input.as_bytes()[start..end]
        .iter()
        .position(|byte| !is_rule_whitespace(*byte))
        .map_or(end, |index| start + index)
}

pub(super) fn trim_rule_whitespace_range(input: &str, start: usize) -> &str {
    let offset = skip_whitespace(input, start, input.len());
    &input[offset..]
}

pub(super) fn is_directive_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

pub(super) fn is_escaped_at(input: &str, byte_index: usize) -> bool {
    crate::utils::is_escaped_at(input, byte_index)
}

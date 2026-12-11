use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{AdblockSyntax, CommentRule, Hint, HintCommentRule};
use crate::utils::is_rule_whitespace;

use super::super::ParserOptions;
use super::common::{Offsetter, is_escaped_at, metadata, skip_whitespace, value};
use super::parameters::parse_parameter_list;

pub(super) fn parse_hints(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<CommentRule, ParseError> {
    let content_start = skip_whitespace(input, start + 2, end);
    if content_start == end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "hint comment requires at least one hint",
            start + 2,
            end,
        ));
    }
    let ranges = hint_ranges(input, content_start, end, offsetter)?;
    let mut hints = Vec::with_capacity(ranges.len());
    for (hint_start, hint_end) in ranges {
        let open = (hint_start..hint_end).find(|index| input.as_bytes()[*index] == b'(');
        let name_end = open.unwrap_or(hint_end);
        if name_end == hint_start
            || !input[hint_start..name_end]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "hint names may contain only ASCII alphanumerics and underscores",
                hint_start,
                name_end,
            ));
        }
        if let Some(open) = open {
            if open == hint_start {
                return Err(offsetter.error(
                    ParseErrorKind::ExpectedToken,
                    "hint name cannot be empty",
                    hint_start,
                    open,
                ));
            }
            if input.as_bytes()[hint_end - 1] != b')' {
                return Err(offsetter.error(
                    ParseErrorKind::UnexpectedToken,
                    "hint parameters must end with ')'",
                    open,
                    hint_end,
                ));
            }
            let params = parse_parameter_list(
                input,
                open + 1,
                hint_end - 1,
                open + 1,
                hint_end - 1,
                options,
                offsetter,
            )?;
            hints.push(Hint {
                name: value(input, hint_start, open, options, offsetter)?,
                params: Some(params),
            });
        } else {
            hints.push(Hint {
                name: value(input, hint_start, hint_end, options, offsetter)?,
                params: None,
            });
        }
    }

    Ok(CommentRule::Hint(HintCommentRule {
        metadata: metadata(AdblockSyntax::AdGuard, input, options, offsetter)?,
        hints,
    }))
}

pub(super) fn hint_ranges(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<Vec<(usize, usize)>, ParseError> {
    let bytes = input.as_bytes();
    let mut ranges = Vec::new();
    let mut range_start = None;
    let mut quote = None;
    let mut depth = 0;
    for (index, byte) in bytes.iter().copied().enumerate().take(end).skip(start) {
        if is_escaped_at(input, index) {
            range_start.get_or_insert(index);
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
            }
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            range_start.get_or_insert(index);
            quote = Some(byte);
        } else if byte == b'(' {
            range_start.get_or_insert(index);
            depth += 1;
            if depth > 1 {
                return Err(offsetter.error(
                    ParseErrorKind::UnexpectedToken,
                    "nested parentheses are not supported in hint comments",
                    index,
                    index + 1,
                ));
            }
        } else if byte == b')' {
            if depth == 0 {
                return Err(offsetter.error(
                    ParseErrorKind::UnbalancedDelimiter,
                    "hint comment has an unmatched ')'",
                    index,
                    index + 1,
                ));
            }
            depth -= 1;
        } else if is_rule_whitespace(byte) && depth == 0 {
            if let Some(hint_start) = range_start.take() {
                ranges.push((hint_start, index));
            }
        } else {
            range_start.get_or_insert(index);
        }
    }
    if let Some(current) = quote {
        let quote_position = input.as_bytes()[start..end]
            .iter()
            .rposition(|byte| *byte == current)
            .map_or(start, |position| start + position);
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "hint parameter quote is not closed",
            quote_position,
            quote_position + 1,
        ));
    }
    if depth != 0 {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "hint comment has an unclosed parenthesis",
            end.saturating_sub(1),
            end,
        ));
    }
    if let Some(hint_start) = range_start {
        ranges.push((hint_start, end));
    }
    Ok(ranges)
}

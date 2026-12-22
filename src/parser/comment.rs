mod agent;
mod common;
mod config;
mod hint;
mod parameters;

use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{AdblockSyntax, CommentRule, SimpleCommentRule};
use crate::utils::is_rule_whitespace;

use super::ParserOptions;
use common::{
    Offsetter, comment_marker, contains_cosmetic_separator, find_first_cosmetic_separator,
    is_directive_name_byte, lexeme, metadata, reject_line_break, trim_rule_whitespace_range,
    trimmed_range, value,
};

/// Parses one supported comment rule.
///
/// Comment parsing is always strict, independently of the rule parser's
/// tolerance setting. The input must exclude its line ending.
///
/// # Errors
///
/// Returns a typed parse error when the input is not a recognized comment or
/// contains malformed supported comment syntax.
pub fn parse_comment_rule(input: &str, options: &ParserOptions) -> Result<CommentRule, ParseError> {
    parse_comment_rule_at(input, options, 0)
}

pub(crate) fn parse_comment_rule_at(
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
) -> Result<CommentRule, ParseError> {
    let offsetter = Offsetter::new(base_offset, input)?;
    reject_line_break(input, offsetter)?;
    let (start, end) = trimmed_range(input, 0, input.len());

    if start != end
        && input.as_bytes()[start] == b'['
        && input.as_bytes()[end - 1] == b']'
        && !contains_cosmetic_separator(&input[start + 1..end - 1])
    {
        return agent::parse_agent(input, start, end, options, offsetter);
    }

    if input[start..end].starts_with("!+") {
        return hint::parse_hints(input, start, end, options, offsetter);
    }
    if input[start..end].starts_with("!#") && !input[start..end].starts_with("!##") {
        return config::parse_preprocessor(input, start, end, options, offsetter);
    }
    if config::is_metadata_candidate(input, start, end) {
        return config::parse_metadata(input, start, end, options, offsetter);
    }
    if config::is_config_candidate(input, start, end) {
        return config::parse_config(input, start, end, options, offsetter);
    }
    if is_comment_rule(input) {
        return parse_simple(input, start, input.len(), options, offsetter);
    }

    Err(offsetter.error(
        ParseErrorKind::UnsupportedSyntax,
        "comment marker not found",
        start,
        end,
    ))
}

pub(crate) fn is_comment_rule(input: &str) -> bool {
    let (start, end) = trimmed_range(input, 0, input.len());
    if start == end {
        return false;
    }
    let marker = input.as_bytes()[start];
    if marker == b'!' {
        return true;
    }
    if marker == b'#' {
        let Some(separator_end) = find_first_cosmetic_separator(&input[start..end])
            .map(|(_, separator_end)| start + separator_end)
        else {
            return true;
        };
        return separator_end == end
            || input
                .as_bytes()
                .get(separator_end)
                .is_some_and(|byte| is_rule_whitespace(*byte))
            || input[separator_end..end].starts_with("##");
    }
    marker == b'['
        && input.as_bytes()[end - 1] == b']'
        && !contains_cosmetic_separator(&input[start + 1..end - 1])
}

pub(crate) fn syntax_hint(input: &str) -> AdblockSyntax {
    let trimmed = &input[trimmed_range(input, 0, input.len()).0..];
    if trimmed.starts_with("!+") {
        return AdblockSyntax::AdGuard;
    }
    if trimmed.starts_with("!#") {
        let rest = trim_rule_whitespace_range(trimmed, 2);
        let name_end = rest
            .bytes()
            .position(|byte| !is_directive_name_byte(byte))
            .unwrap_or(rest.len());
        if rest[..name_end].eq_ignore_ascii_case("safari_cb_affinity")
            || &rest[..name_end] == "safari_advanced"
        {
            return AdblockSyntax::AdGuard;
        }
    }
    AdblockSyntax::Common
}

fn parse_simple(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<CommentRule, ParseError> {
    let marker_kind = comment_marker(input.as_bytes()[start], offsetter, start)?;
    let marker = lexeme(
        marker_kind,
        marker_kind.as_str(),
        start,
        start + 1,
        options,
        offsetter,
    )?;
    let text = value(input, start + 1, end, options, offsetter)?;
    let metadata = metadata(AdblockSyntax::Common, input, options, offsetter)?;
    Ok(CommentRule::Simple(SimpleCommentRule {
        metadata,
        marker,
        text,
    }))
}

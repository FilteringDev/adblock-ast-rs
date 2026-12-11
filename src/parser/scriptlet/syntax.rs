use crate::errors::{ParseError, ParseErrorKind};
use crate::tokenizer::{TokenKind, tokenize};
use crate::utils::{find_next_unquoted_unescaped_non_regex_byte, is_escaped_at};

use super::Offsetter;

pub(in crate::parser) fn reject_line_break(
    input: &str,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if let Some(index) = input
        .as_bytes()
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n' | b'\x0c'))
    {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "a scriptlet rule cannot contain a line ending",
            index,
            index + 1,
        ));
    }
    Ok(())
}

pub(in crate::parser) fn reject_comment(
    input: &str,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if is_comment_rule(input) {
        let start = input
            .as_bytes()
            .iter()
            .position(|byte| !is_space_or_tab(*byte))
            .unwrap_or(input.len());
        return Err(offsetter.error(
            ParseErrorKind::UnsupportedSyntax,
            "comments are outside the scriptlet parser's supported syntax",
            start,
            (start + 1).min(input.len()),
        ));
    }
    Ok(())
}

pub(in crate::parser) fn is_comment_rule(input: &str) -> bool {
    let start = input
        .as_bytes()
        .iter()
        .position(|byte| !is_space_or_tab(*byte))
        .unwrap_or(input.len());
    if input.as_bytes().get(start) == Some(&b'!') {
        return true;
    }
    if input.as_bytes().get(start) != Some(&b'#') {
        return false;
    }
    const COSMETIC_PREFIXES: &[&str] = &[
        "#@$?#", "#@$#", "#@%#", "#@?#", "#@#", "#$?#", "#%#", "#$#", "#?#", "##", "$@$", "$$",
    ];
    !COSMETIC_PREFIXES
        .iter()
        .any(|prefix| input[start..].starts_with(prefix))
}

pub(in crate::parser) fn find_cosmetic_separator(input: &str) -> Option<(usize, usize, &str)> {
    let mut search_start = 0;
    while search_start < input.len() {
        let token = tokenize(&input[search_start..]).find(|token| {
            matches!(
                token.kind,
                TokenKind::CosmeticSeparator | TokenKind::AllowlistCosmeticSeparator
            )
        })?;
        let start = search_start + token.span.start();
        let end = search_start + token.span.end();
        let marker = input.as_bytes()[start];
        if find_next_unquoted_unescaped_non_regex_byte(input, marker, start) == Some(start) {
            return Some((start, end, &input[start..end]));
        }

        search_start = end;
    }
    None
}

pub(crate) fn is_cosmetic_rule(input: &str) -> bool {
    find_cosmetic_separator(input).is_some()
}

pub(in crate::parser) fn trimmed_range(input: &str, start: usize, end: usize) -> (usize, usize) {
    let trimmed_start = input.as_bytes()[start..end]
        .iter()
        .position(|byte| !is_space_or_tab(*byte))
        .map_or(end, |index| start + index);
    let trimmed_end = input.as_bytes()[start..end]
        .iter()
        .rposition(|byte| !is_space_or_tab(*byte))
        .map_or(trimmed_start, |index| start + index + 1);
    (trimmed_start, trimmed_end)
}

pub(in crate::parser) fn is_space_or_tab(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

pub(in crate::parser) fn looks_like_ubo_scriptlet(body: &str) -> bool {
    body.starts_with("+js")
        || body.starts_with("script:inject")
        || body.starts_with("script:inject(")
}

pub(in crate::parser) fn looks_like_css_injection(body: &str) -> bool {
    let body = body.trim_matches(|character: char| matches!(character, ' ' | '\t'));
    let bytes = body.as_bytes();
    let mut quote = None;
    let mut nested = Vec::new();
    let mut outer_open = None;
    for (index, byte) in body.as_bytes().iter().copied().enumerate() {
        if is_escaped_at(body, index) {
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
            }
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            continue;
        }
        match byte {
            b'(' | b'[' | b'{' => {
                if byte == b'{' && nested.is_empty() {
                    outer_open = Some(index);
                }
                nested.push(byte);
            }
            b')' => {
                if nested.pop() != Some(b'(') {
                    return false;
                }
            }
            b']' => {
                if nested.pop() != Some(b'[') {
                    return false;
                }
            }
            b'}' => {
                if nested.pop() != Some(b'{') {
                    return false;
                }
                if nested.is_empty()
                    && outer_open.is_some()
                    && bytes[index + 1..]
                        .iter()
                        .all(|remaining| matches!(remaining, b' ' | b'\t'))
                {
                    return quote.is_none();
                }
            }
            _ => {}
        }
    }
    false
}

use crate::errors::{ParseError, ParseErrorKind};
use crate::utils::{has_committed_regex_close, is_escaped_at};

use super::super::scriptlet::{Offsetter, trimmed_range};

pub(super) fn looks_like_ubo_css(input: &str) -> bool {
    find_any_top_level_pseudo(input)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum PseudoKind {
    Media,
    Style,
    Remove,
}

#[derive(Copy, Clone, Debug)]
pub(super) struct Pseudo {
    pub(super) kind: PseudoKind,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) argument_start: usize,
    pub(super) argument_end: usize,
}

pub(super) const UBO_PSEUDO_NAMES: &[(&[u8], PseudoKind)] = &[
    (b":matches-media", PseudoKind::Media),
    (b":style", PseudoKind::Style),
    (b":remove", PseudoKind::Remove),
];

pub(super) fn find_any_top_level_pseudo(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut quote = None;
    let mut stack = Vec::new();
    let mut regex = false;
    let mut regex_class = false;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if is_escaped_at(input, index) {
            index += 1;
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
            }
            index += 1;
            continue;
        }
        if regex {
            advance_regex(byte, &mut regex, &mut regex_class);
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if byte == b'/' && can_start_regex(input, index, 0, input.len()) {
            regex = true;
            regex_class = false;
            index += 1;
            continue;
        }
        if stack.is_empty()
            && UBO_PSEUDO_NAMES
                .iter()
                .any(|(name, _)| bytes[index..].starts_with(name))
        {
            return true;
        }
        match byte {
            b'(' | b'[' | b'{' => stack.push(byte),
            b')' => {
                if stack.last() != Some(&b'(') {
                    return false;
                }
                stack.pop();
            }
            b']' => {
                if stack.last() != Some(&b'[') {
                    return false;
                }
                stack.pop();
            }
            b'}' => {
                if stack.last() != Some(&b'{') {
                    return false;
                }
                stack.pop();
            }
            _ => {}
        }
        index += 1;
    }
    false
}

pub(super) fn top_level_pseudos(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<Vec<Pseudo>, ParseError> {
    let bytes = input.as_bytes();
    let mut pseudos = Vec::new();
    let mut stack = Vec::new();
    let mut quote = None;
    let mut quote_start = None;
    let mut regex = false;
    let mut regex_class = false;
    let mut index = start;
    while index < end {
        let byte = bytes[index];
        if is_escaped_at(input, index) {
            index += 1;
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
                quote_start = None;
            }
            index += 1;
            continue;
        }
        if regex {
            advance_regex(byte, &mut regex, &mut regex_class);
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            quote_start = Some(index);
            index += 1;
            continue;
        }
        if byte == b'/' && can_start_regex(input, index, start, end) {
            regex = true;
            regex_class = false;
            index += 1;
            continue;
        }
        if stack.is_empty() {
            let recognized = UBO_PSEUDO_NAMES
                .iter()
                .copied()
                .find(|(name, _)| bytes[index..end].starts_with(name));
            if let Some((name, kind)) = recognized
                && bytes.get(index + name.len()) == Some(&b'(')
            {
                let open = index + name.len();
                let close = matching_pair(input, open, end, offsetter)?;
                pseudos.push(Pseudo {
                    kind,
                    start: index,
                    end: close + 1,
                    argument_start: open + 1,
                    argument_end: close,
                });
                index = close + 1;
                continue;
            }
        }
        match byte {
            b'(' | b'[' | b'{' => stack.push((byte, index)),
            b')' => close_nested(b')', b'(', index, &mut stack, offsetter)?,
            b']' => close_nested(b']', b'[', index, &mut stack, offsetter)?,
            b'}' => close_nested(b'}', b'{', index, &mut stack, offsetter)?,
            _ => {}
        }
        index += 1;
    }
    if let Some(quote_start) = quote_start {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "uBlock Origin cosmetic quote is not closed",
            quote_start,
            quote_start + 1,
        ));
    }
    if let Some((_, open)) = stack.last().copied() {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "uBlock Origin cosmetic delimiter is not closed",
            open,
            open + 1,
        ));
    }
    Ok(pseudos)
}

pub(super) fn close_nested(
    close: u8,
    expected_open: u8,
    index: usize,
    stack: &mut Vec<(u8, usize)>,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if stack.last().is_some_and(|(open, _)| *open == expected_open) {
        stack.pop();
        Ok(())
    } else {
        Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            format!("unmatched '{}'", char::from(close)),
            index,
            index + 1,
        ))
    }
}

pub(super) fn find_first_top_level_open_brace(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    let bytes = input.as_bytes();
    let mut stack = Vec::new();
    let mut quote = None;
    let mut quote_start = None;
    let mut regex = false;
    let mut regex_class = false;
    for (index, byte) in bytes.iter().copied().enumerate().take(end).skip(start) {
        if is_escaped_at(input, index) {
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
                quote_start = None;
            }
            continue;
        }
        if regex {
            advance_regex(byte, &mut regex, &mut regex_class);
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            quote_start = Some(index);
            continue;
        }
        if byte == b'/' && can_start_regex(input, index, start, end) {
            regex = true;
            regex_class = false;
            continue;
        }
        match byte {
            b'{' if stack.is_empty() => return Ok(index),
            b'(' | b'[' => stack.push((byte, index)),
            b')' => close_nested(b')', b'(', index, &mut stack, offsetter)?,
            b']' => close_nested(b']', b'[', index, &mut stack, offsetter)?,
            b'}' => {
                return Err(offsetter.error(
                    ParseErrorKind::UnbalancedDelimiter,
                    "unmatched '}'",
                    index,
                    index + 1,
                ));
            }
            _ => {}
        }
    }
    if let Some(quote_start) = quote_start {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "CSS quote is not closed",
            quote_start,
            quote_start + 1,
        ));
    }
    if let Some((_, open)) = stack.last() {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "CSS selector delimiter is not closed",
            *open,
            *open + 1,
        ));
    }
    Err(offsetter.error(
        ParseErrorKind::InvalidSyntax,
        "CSS injection body is missing '{'",
        start,
        end,
    ))
}

pub(super) fn matching_pair(
    input: &str,
    open: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    let expected = match input.as_bytes().get(open) {
        Some(b'(') => b')',
        Some(b'[') => b']',
        Some(b'{') => b'}',
        _ => {
            return Err(offsetter.error(
                ParseErrorKind::InvalidConfiguration,
                "delimiter matcher requires an opening delimiter",
                open,
                open + 1,
            ));
        }
    };
    let mut stack = vec![(input.as_bytes()[open], open)];
    let mut quote = None;
    let mut quote_start = None;
    let mut regex = false;
    let mut regex_class = false;
    for index in open + 1..end {
        if is_escaped_at(input, index) {
            continue;
        }
        let byte = input.as_bytes()[index];
        if let Some(current) = quote {
            if byte == current {
                quote = None;
                quote_start = None;
            }
            continue;
        }
        if regex {
            advance_regex(byte, &mut regex, &mut regex_class);
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            quote_start = Some(index);
            continue;
        }
        if byte == b'/' && can_start_regex(input, index, open + 1, end) {
            regex = true;
            regex_class = false;
            continue;
        }
        match byte {
            b'(' | b'[' | b'{' => stack.push((byte, index)),
            b')' => close_nested(b')', b'(', index, &mut stack, offsetter)?,
            b']' => close_nested(b']', b'[', index, &mut stack, offsetter)?,
            b'}' => close_nested(b'}', b'{', index, &mut stack, offsetter)?,
            _ => {}
        }
        if stack.is_empty() {
            if expected == byte {
                return Ok(index);
            }
            return Err(offsetter.error(
                ParseErrorKind::UnbalancedDelimiter,
                "cosmetic delimiters are mismatched",
                index,
                index + 1,
            ));
        }
    }
    if let Some(quote_start) = quote_start {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "cosmetic quote is not closed",
            quote_start,
            quote_start + 1,
        ));
    }
    Err(offsetter.error(
        ParseErrorKind::UnbalancedDelimiter,
        format!("'{}' is not closed", char::from(expected)),
        open,
        open + 1,
    ))
}

pub(super) fn can_start_regex(input: &str, index: usize, floor: usize, end: usize) -> bool {
    input.as_bytes()[floor..index]
        .iter()
        .rfind(|byte| !byte.is_ascii_whitespace())
        .is_none_or(|byte| matches!(*byte, b'(' | b',' | b'=' | b':'))
        && has_committed_regex_close(input, index + 1, end)
}

pub(super) fn advance_regex(byte: u8, regex: &mut bool, in_class: &mut bool) {
    match (*in_class, byte) {
        (false, b'[') => *in_class = true,
        (true, b']') => *in_class = false,
        (false, b'/') => *regex = false,
        _ => {}
    }
}

pub(super) fn require_only_whitespace(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if trimmed_range(input, start, end).0 != end {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "unexpected CSS content after closing block",
            start,
            end,
        ));
    }
    Ok(())
}

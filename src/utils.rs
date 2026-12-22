//! Shared lexical helpers for filter-list and rule parsing.
//!
//! The functions in this module operate on UTF-8 byte indices. They never
//! require or split around a non-ASCII byte inside an unknown character.

use std::borrow::Cow;

use crate::nodes::QuoteKind;

/// Returns whether `byte` is rule whitespace (space or horizontal tab).
#[must_use]
pub const fn is_rule_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// Returns `input` without leading spaces and horizontal tabs.
#[must_use]
pub fn skip_rule_whitespace(input: &str) -> &str {
    let offset = input
        .bytes()
        .position(|byte| !is_rule_whitespace(byte))
        .unwrap_or(input.len());
    &input[offset..]
}

/// Skips spaces and horizontal tabs beginning at `byte_index`.
///
/// Invalid UTF-8 boundaries are advanced to the next byte boundary, while an
/// index beyond the input is clamped to `input.len()`.
#[must_use]
pub fn skip_rule_whitespace_at(input: &str, byte_index: usize) -> usize {
    let mut offset = byte_index.min(input.len());
    while !input.is_char_boundary(offset) {
        offset += 1;
    }
    while input
        .as_bytes()
        .get(offset)
        .is_some_and(|byte| is_rule_whitespace(*byte))
    {
        offset += 1;
    }
    offset
}

/// Returns `input` without leading or trailing spaces and horizontal tabs.
#[must_use]
pub fn trim_rule_whitespace(input: &str) -> &str {
    let start = input.len() - skip_rule_whitespace(input).len();
    let end = input
        .as_bytes()
        .iter()
        .rposition(|byte| !is_rule_whitespace(*byte));
    &input[start..end.map_or(start, |index| index + 1)]
}

/// Returns the first extra hostname range in an IP-led hosts-file line.
#[must_use]
pub(crate) fn host_rule_extra_hostname_range(input: &str) -> Option<(usize, usize)> {
    let end = input
        .char_indices()
        .find_map(|(index, character)| matches!(character, '#' | '\r' | '\n').then_some(index))
        .unwrap_or(input.len());
    let mut fields = whitespace_fields(&input[..end]);
    let (address, _, _) = fields.next()?;
    if address.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    fields.next()?;
    fields.next().map(|(_, start, end)| (start, end))
}

fn whitespace_fields(input: &str) -> impl Iterator<Item = (&str, usize, usize)> {
    let mut cursor = 0;
    std::iter::from_fn(move || {
        let tail = &input[cursor..];
        let leading = tail
            .char_indices()
            .find_map(|(index, character)| (!character.is_whitespace()).then_some(index))
            .unwrap_or(tail.len());
        let start = cursor + leading;
        if start == input.len() {
            return None;
        }
        let token_tail = &input[start..];
        let len = token_tail
            .char_indices()
            .find_map(|(index, character)| character.is_whitespace().then_some(index))
            .unwrap_or(token_tail.len());
        let end = start + len;
        cursor = end;
        Some((&input[start..end], start, end))
    })
}

/// Returns whether `byte` begins or completes a filter-list line ending.
///
/// Formfeed is a tokenizer line break, but it is not a filter-list boundary.
#[must_use]
pub const fn is_line_break_byte(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n')
}

/// Determines whether the byte at `byte_index` is escaped.
///
/// A position is escaped when an odd number of consecutive backslashes
/// immediately precede it. Indices outside the input are never escaped.
#[must_use]
pub fn is_escaped_at(input: &str, byte_index: usize) -> bool {
    if byte_index > input.len() {
        return false;
    }
    let bytes = input.as_bytes();
    let mut cursor = byte_index;
    let mut count = 0;
    while cursor > 0 && bytes[cursor - 1] == b'\\' {
        cursor -= 1;
        count += 1;
    }
    count % 2 == 1
}

/// Finds the next byte equal to `needle` that is not escaped.
///
/// `start` is inclusive and is clamped to `input.len()`. A byte with an odd
/// run of immediately preceding backslashes is skipped.
#[must_use]
pub fn find_next_unescaped_byte(input: &str, needle: u8, start: usize) -> Option<usize> {
    (start.min(input.len())..input.len()).find(|index| {
        input.as_bytes()[*index] == needle
            && input.is_char_boundary(*index)
            && !is_escaped_at(input, *index)
    })
}

/// Finds the previous byte equal to `needle` that is not escaped.
///
/// `before` is exclusive and is clamped to `input.len()`.
#[must_use]
pub fn find_previous_unescaped_byte(input: &str, needle: u8, before: usize) -> Option<usize> {
    (0..before.min(input.len())).rev().find(|index| {
        input.as_bytes()[*index] == needle
            && input.is_char_boundary(*index)
            && !is_escaped_at(input, *index)
    })
}

/// Alias for [`find_next_unescaped_byte`].
#[must_use]
pub fn find_next_unescaped(input: &str, needle: u8, start: usize) -> Option<usize> {
    find_next_unescaped_byte(input, needle, start)
}

/// Alias for [`find_previous_unescaped_byte`].
#[must_use]
pub fn find_previous_unescaped(input: &str, needle: u8, before: usize) -> Option<usize> {
    find_previous_unescaped_byte(input, needle, before)
}

#[derive(Copy, Clone)]
enum OpenDelimiter {
    Quote(u8),
    Regex { in_class: bool },
}

pub(crate) fn has_committed_regex_close(input: &str, start: usize, end: usize) -> bool {
    let mut in_class = false;
    for index in start..end.min(input.len()) {
        if is_escaped_at(input, index) {
            continue;
        }
        match (in_class, input.as_bytes()[index]) {
            (false, b'[') => in_class = true,
            (true, b']') => in_class = false,
            (false, b'/') => return true,
            _ => {}
        }
    }
    false
}

fn transition_delimiter(
    input: &str,
    index: usize,
    open: &mut Option<OpenDelimiter>,
    recognize_regex: bool,
) {
    let byte = input.as_bytes()[index];
    if is_escaped_at(input, index) {
        return;
    }
    match (*open, byte) {
        (Some(OpenDelimiter::Quote(quote)), byte) if byte == quote => *open = None,
        (Some(OpenDelimiter::Regex { in_class: false }), b'[') => {
            *open = Some(OpenDelimiter::Regex { in_class: true });
        }
        (Some(OpenDelimiter::Regex { in_class: true }), b']') => {
            *open = Some(OpenDelimiter::Regex { in_class: false });
        }
        (Some(OpenDelimiter::Regex { in_class: false }), b'/') => *open = None,
        (Some(_), _) => {}
        (None, b'\'' | b'"' | b'`') => *open = Some(OpenDelimiter::Quote(byte)),
        (None, b'/') if recognize_regex => {
            *open = Some(OpenDelimiter::Regex { in_class: false });
        }
        (None, _) => {}
    }
}

fn is_delimiter_byte(input: &str, index: usize, recognize_regex: bool) -> bool {
    if is_escaped_at(input, index) {
        return false;
    }
    matches!(input.as_bytes()[index], b'\'' | b'"' | b'`')
        || (recognize_regex && input.as_bytes()[index] == b'/')
}

fn find_next_aware(input: &str, needle: u8, start: usize, recognize_regex: bool) -> Option<usize> {
    let mut open = None;
    for index in 0..input.len() {
        if open.is_none()
            && !is_delimiter_byte(input, index, recognize_regex)
            && index >= start.min(input.len())
            && input.as_bytes()[index] == needle
            && input.is_char_boundary(index)
            && !is_escaped_at(input, index)
        {
            return Some(index);
        }
        transition_delimiter(input, index, &mut open, recognize_regex);
    }
    None
}

fn find_previous_aware(
    input: &str,
    needle: u8,
    before: usize,
    recognize_regex: bool,
) -> Option<usize> {
    let mut open = None;
    let mut found = None;
    for index in 0..before.min(input.len()) {
        if open.is_none()
            && !is_delimiter_byte(input, index, recognize_regex)
            && input.as_bytes()[index] == needle
            && input.is_char_boundary(index)
            && !is_escaped_at(input, index)
        {
            found = Some(index);
        }
        transition_delimiter(input, index, &mut open, recognize_regex);
    }
    found
}

/// Finds an unescaped byte outside single, double, and backtick quotes.
///
/// Quote state is determined from the beginning of `input`, even when `start`
/// is later in the string. Backslash parity, not only the immediately previous
/// byte, controls whether a quote or separator is escaped.
#[must_use]
pub fn find_next_unquoted_unescaped_byte(input: &str, needle: u8, start: usize) -> Option<usize> {
    find_next_aware(input, needle, start, false)
}

/// Alias for [`find_next_unquoted_unescaped_byte`].
#[must_use]
pub fn find_next_unquoted_unescaped(input: &str, needle: u8, start: usize) -> Option<usize> {
    find_next_unquoted_unescaped_byte(input, needle, start)
}

/// Finds the previous unescaped byte outside supported quotes.
#[must_use]
pub fn find_previous_unquoted_unescaped_byte(
    input: &str,
    needle: u8,
    before: usize,
) -> Option<usize> {
    find_previous_aware(input, needle, before, false)
}

/// Alias for [`find_previous_unquoted_unescaped_byte`].
#[must_use]
pub fn find_previous_unquoted_unescaped(input: &str, needle: u8, before: usize) -> Option<usize> {
    find_previous_unquoted_unescaped_byte(input, needle, before)
}

/// Finds an unescaped byte outside quotes and slash-delimited regex mode.
///
/// Regex mode is intentionally lexical and narrow: any unescaped `/` outside
/// a quote opens or closes it. A closing slash is ignored while inside an
/// unescaped `[...]` character class. This does not attempt JavaScript
/// regex-context disambiguation or regexp flag parsing.
#[must_use]
pub fn find_next_unquoted_unescaped_non_regex_byte(
    input: &str,
    needle: u8,
    start: usize,
) -> Option<usize> {
    find_next_aware(input, needle, start, true)
}

/// Alias for [`find_next_unquoted_unescaped_non_regex_byte`].
#[must_use]
pub fn find_next_unquoted_unescaped_non_regex(
    input: &str,
    needle: u8,
    start: usize,
) -> Option<usize> {
    find_next_unquoted_unescaped_non_regex_byte(input, needle, start)
}

/// Finds the previous unescaped byte outside quotes and slash-delimited regex
/// mode.
///
/// Regex handling follows the narrow rule documented on
/// [`find_next_unquoted_unescaped_non_regex_byte`].
#[must_use]
pub fn find_previous_unquoted_unescaped_non_regex_byte(
    input: &str,
    needle: u8,
    before: usize,
) -> Option<usize> {
    find_previous_aware(input, needle, before, true)
}

/// Alias for [`find_previous_unquoted_unescaped_non_regex_byte`].
#[must_use]
pub fn find_previous_unquoted_unescaped_non_regex(
    input: &str,
    needle: u8,
    before: usize,
) -> Option<usize> {
    find_previous_unquoted_unescaped_non_regex_byte(input, needle, before)
}

/// Alias for [`find_next_unquoted_unescaped_non_regex_byte`] using AGTree's
/// "outside strings and regexes" terminology.
#[must_use]
pub fn find_unescaped_non_string_non_regex(input: &str, needle: u8, start: usize) -> Option<usize> {
    find_next_unquoted_unescaped_non_regex_byte(input, needle, start)
}

/// Splits at every unescaped ASCII `separator`, retaining all empty pieces.
///
/// A non-ASCII byte is not a complete UTF-8 separator; such input returns the
/// original string as one piece without splitting inside a code point.
#[must_use]
pub fn split_by_unescaped_byte(input: &str, separator: u8) -> Vec<&str> {
    if !separator.is_ascii() {
        return vec![input];
    }
    split_with(input, |start| {
        find_next_unescaped_byte(input, separator, start)
    })
}

/// Splits at every unescaped ASCII `separator` outside quotes.
#[must_use]
pub fn split_by_unquoted_unescaped_byte(input: &str, separator: u8) -> Vec<&str> {
    if !separator.is_ascii() {
        return vec![input];
    }
    split_with(input, |start| {
        find_next_unquoted_unescaped_byte(input, separator, start)
    })
}

/// Splits at separators outside quotes and slash-delimited regex mode.
#[must_use]
pub fn split_by_unquoted_unescaped_non_regex_byte(input: &str, separator: u8) -> Vec<&str> {
    if !separator.is_ascii() {
        return vec![input];
    }
    split_with(input, |start| {
        find_next_unquoted_unescaped_non_regex_byte(input, separator, start)
    })
}

fn split_with(input: &str, mut next: impl FnMut(usize) -> Option<usize>) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut piece_start = 0;
    while let Some(separator) = next(piece_start) {
        pieces.push(&input[piece_start..separator]);
        piece_start = separator + 1;
    }
    pieces.push(&input[piece_start..]);
    pieces
}

/// Returns the matching outer quote kind, including backticks.
///
/// One-character strings are unquoted, even when they contain one quote byte.
#[must_use]
pub fn quote_kind(input: &str) -> QuoteKind {
    if input.len() <= 1 {
        return QuoteKind::Unquoted;
    }

    let bytes = input.as_bytes();
    let kind = match bytes[0] {
        b'\'' => QuoteKind::Single,
        b'"' => QuoteKind::Double,
        b'`' => QuoteKind::Backtick,
        _ => return QuoteKind::Unquoted,
    };
    let quote = bytes[0];
    let first_closing =
        (1..input.len()).find(|index| bytes[*index] == quote && !is_escaped_at(input, *index));

    if first_closing == Some(input.len() - 1) {
        kind
    } else {
        QuoteKind::Unquoted
    }
}

/// Returns the input without matching outer single, double, or backtick quotes.
#[must_use]
pub fn strip_matching_quotes(input: &str) -> &str {
    if quote_kind(input) == QuoteKind::Unquoted {
        input
    } else {
        &input[1..input.len() - 1]
    }
}

/// Prefixes every occurrence of `character` having even backslash parity.
///
/// Returns the original borrowed slice when no change is necessary.
#[must_use]
pub fn escape_unescaped_occurrences<'a>(input: &'a str, character: char) -> Cow<'a, str> {
    let Some(first) = input.char_indices().find_map(|(index, current)| {
        (current == character && !is_escaped_at(input, index)).then_some(index)
    }) else {
        return Cow::Borrowed(input);
    };

    let mut output = String::with_capacity(input.len() + 1);
    output.push_str(&input[..first]);
    for (index, current) in input[first..].char_indices() {
        let original_index = first + index;
        if current == character && !is_escaped_at(input, original_index) {
            output.push('\\');
        }
        output.push(current);
    }
    Cow::Owned(output)
}

/// Removes one backslash from every occurrence of `character` having odd
/// backslash parity.
///
/// Returns the original borrowed slice when no change is necessary.
#[must_use]
pub fn unescape_single_escaped_occurrences<'a>(input: &'a str, character: char) -> Cow<'a, str> {
    let Some(first) = input.char_indices().find_map(|(index, current)| {
        (current == character && is_escaped_at(input, index)).then_some(index)
    }) else {
        return Cow::Borrowed(input);
    };

    let mut output = String::with_capacity(input.len());
    output.push_str(&input[..first]);
    for (index, current) in input[first..].char_indices() {
        let original_index = first + index;
        if current == character && is_escaped_at(input, original_index) {
            let _ = output.pop();
        }
        output.push(current);
    }
    Cow::Owned(output)
}

/// Alias for [`split_by_unescaped_byte`].
#[must_use]
pub fn split_by_unescaped(input: &str, separator: u8) -> Vec<&str> {
    split_by_unescaped_byte(input, separator)
}

/// Alias for [`split_by_unquoted_unescaped_byte`].
#[must_use]
pub fn split_by_unquoted_unescaped(input: &str, separator: u8) -> Vec<&str> {
    split_by_unquoted_unescaped_byte(input, separator)
}

/// Alias for [`split_by_unquoted_unescaped_non_regex_byte`].
#[must_use]
pub fn split_by_unquoted_unescaped_non_regex(input: &str, separator: u8) -> Vec<&str> {
    split_by_unquoted_unescaped_non_regex_byte(input, separator)
}

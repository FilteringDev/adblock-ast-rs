use super::shared::{char_width, is_escaped_byte, span};
use super::{RegexContext, RegexDialect, RegexLiteral, RegexLiteralKind};

/// A regex-capable argument found in an explicitly admitted procedural pseudo.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProceduralRegexArgument {
    start: usize,
    end: usize,
}

impl ProceduralRegexArgument {
    pub(crate) const fn start(self) -> usize {
        self.start
    }

    pub(crate) const fn end(self) -> usize {
        self.end
    }
}

/// A final procedural action argument found in a raw cosmetic selector.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProceduralActionArgument<'a> {
    name: &'a str,
    start: usize,
    end: usize,
}

impl<'a> ProceduralActionArgument<'a> {
    pub(crate) const fn name(self) -> &'a str {
        self.name
    }

    pub(crate) const fn start(self) -> usize {
        self.start
    }

    pub(crate) const fn end(self) -> usize {
        self.end
    }
}

/// Extracts balanced arguments from recognized final procedural actions.
#[must_use]
pub(crate) fn procedural_action_arguments(input: &str) -> Vec<ProceduralActionArgument<'_>> {
    const NAMES: &[&str] = &["remove-attr", "remove-class", "style"];

    let bytes = input.as_bytes();
    let mut result = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index = (index + 2).min(bytes.len());
            continue;
        }
        if matches!(bytes[index], b'\'' | b'"') {
            index = skip_quoted_selector(input, index);
            continue;
        }
        if bytes[index] != b':' {
            index += char_width(input, index);
            continue;
        }
        let name_start = index + 1;
        let mut name_end = name_start;
        while bytes
            .get(name_end)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            name_end += 1;
        }
        let name = &input[name_start..name_end];
        if !NAMES.contains(&name) || bytes.get(name_end) != Some(&b'(') {
            index = name_end;
            continue;
        }
        let Some(argument_end) = matching_selector_parenthesis(input, name_end) else {
            break;
        };
        result.push(ProceduralActionArgument {
            name,
            start: name_end + 1,
            end: argument_end,
        });
        index = argument_end + 1;
    }
    result
}

/// Extracts slash-literal arguments only from audited regex-capable pseudos.
///
/// Unknown pseudo-classes remain opaque plain selector text. Slash characters
/// in quotes, nested unrelated arguments, URLs, and ordinary selector values
/// are not globally classified as expressions.
#[must_use]
pub(crate) fn procedural_regex_arguments(input: &str) -> Vec<ProceduralRegexArgument> {
    const NAMES: &[&str] = &[
        "has-text",
        "matches-attr",
        "matches-css",
        "matches-css-before",
        "matches-css-after",
        "matches-path",
        "matches-prop",
        "matches-property",
        "-abp-properties",
        "remove-attr",
        "remove-class",
    ];

    let bytes = input.as_bytes();
    let mut result = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index = (index + 2).min(bytes.len());
            continue;
        }
        if matches!(bytes[index], b'\'' | b'"') {
            index = skip_quoted_selector(input, index);
            continue;
        }
        if bytes[index] != b':' {
            index += char_width(input, index);
            continue;
        }
        let name_start = index + 1;
        let mut name_end = name_start;
        while bytes
            .get(name_end)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            name_end += 1;
        }
        if name_end == name_start || bytes.get(name_end) != Some(&b'(') {
            index = name_end;
            continue;
        }
        let argument_start = name_end + 1;
        let admitted = NAMES.contains(&&input[name_start..name_end]);
        let Some(argument_end) = matching_selector_parenthesis(input, name_end) else {
            return result;
        };
        if admitted {
            extract_procedural_arguments(input, argument_start, argument_end, &mut result);
        }
        index = argument_start;
    }
    result.sort_by_key(|argument| (argument.start, argument.end));
    result.dedup();
    result
}

fn matching_selector_parenthesis(input: &str, opening: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut depth = 1_usize;
    let mut index = opening + 1;
    let mut quote = None;
    let mut in_class = false;
    let mut regex = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
            index += 1;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
            index += 1;
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
            index += char_width(input, index);
            continue;
        }
        if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if regex {
            if byte == b'[' {
                in_class = true;
            } else if byte == b']' {
                in_class = false;
            } else if byte == b'/' && !in_class {
                regex = false;
            }
            index += char_width(input, index);
            continue;
        }
        match byte {
            b'/' if previous_procedural_token(bytes, opening + 1, index) => regex = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += char_width(input, index);
    }
    None
}

fn extract_procedural_arguments(
    input: &str,
    start: usize,
    end: usize,
    output: &mut Vec<ProceduralRegexArgument>,
) {
    let bytes = input.as_bytes();
    let mut index = start;
    let mut depth = 0_usize;
    while index < end {
        match bytes[index] {
            b'\\' => index = (index + 2).min(end),
            b'\'' | b'"' => index = skip_quoted_selector(input, index).min(end),
            b'(' => {
                depth += 1;
                index += 1;
            }
            b')' if depth > 0 => {
                depth -= 1;
                index += 1;
            }
            b'/' if depth == 0 && previous_procedural_token(bytes, start, index) => {
                let mut close = index + 1;
                let mut escaped = false;
                let mut in_class = false;
                let mut complete = false;
                while close < end {
                    let byte = bytes[close];
                    if escaped {
                        escaped = false;
                    } else if byte == b'\\' {
                        escaped = true;
                    } else if byte == b'[' {
                        in_class = true;
                    } else if byte == b']' {
                        in_class = false;
                    } else if byte == b'/' && !in_class {
                        close += 1;
                        while close < end && bytes[close].is_ascii_alphabetic() {
                            close += 1;
                        }
                        output.push(ProceduralRegexArgument {
                            start: index,
                            end: close,
                        });
                        index = close;
                        complete = true;
                        break;
                    }
                    close += 1;
                }
                if !complete {
                    index = end;
                }
            }
            _ => index += char_width(input, index),
        }
    }
}

fn previous_procedural_token(bytes: &[u8], start: usize, at: usize) -> bool {
    bytes[start..at]
        .iter()
        .copied()
        .rev()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_none_or(|byte| matches!(byte, b',' | b'='))
}

fn skip_quoted_selector(input: &str, opening: usize) -> usize {
    let bytes = input.as_bytes();
    let quote = bytes[opening];
    let mut index = opening + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2.min(bytes.len() - index);
        } else if bytes[index] == quote {
            return index + 1;
        } else {
            index += char_width(input, index);
        }
    }
    bytes.len()
}

pub(super) fn extract_literal(
    input: &str,
    context: RegexContext,
    dialect: RegexDialect,
) -> Option<RegexLiteral> {
    match context {
        RegexContext::NetworkPattern
        | RegexContext::DomainItem
        | RegexContext::CosmeticDomainItem => {
            if let Some(committed) = committed_slash_literal(input) {
                return Some(committed);
            }
            let literal = slash_literal_at(input, 0, FlagBoundary::End, dialect)?;
            if literal.flags_span().slice(input).is_some_and(|flags| {
                !flags.is_empty() && !flags.bytes().all(|byte| byte.is_ascii_alphabetic())
            }) {
                None
            } else {
                Some(literal)
            }
        }
        RegexContext::HeaderValue => {
            let colon = input.find(':')?;
            slash_literal_at(input, colon + 1, FlagBoundary::End, dialect)
        }
        RegexContext::HlsValue | RegexContext::RemoveParamValue => {
            slash_literal_at(input, 0, FlagBoundary::End, dialect)
        }
        RegexContext::MatchesPath => {
            slash_literal_at(input, 0, FlagBoundary::End, dialect).filter(RegexLiteral::is_complete)
        }
        RegexContext::ReplaceValue | RegexContext::UrlTransformValue => {
            substitution_literal(input, dialect)
        }
        RegexContext::JsonPathInline => {
            let start = json_path_inline_start(input)?;
            slash_literal_at(input, start, FlagBoundary::JsonPathInline, dialect)
        }
        RegexContext::ScriptletArgument => {
            let opening = usize::from(input.starts_with('!'));
            scriptlet_slash_literal(input, opening)
        }
        RegexContext::JsonPathNeedle | RegexContext::ProceduralSelector => {
            slash_literal_at(input, 0, FlagBoundary::End, dialect).filter(RegexLiteral::is_complete)
        }
    }
}

fn scriptlet_slash_literal(input: &str, opening: usize) -> Option<RegexLiteral> {
    if input.as_bytes().get(opening) != Some(&b'/') {
        return None;
    }
    let closing = (opening + 1..input.len()).rev().find(|index| {
        input.as_bytes()[*index] == b'/'
            && !is_escaped_byte(input, *index)
            && (index + 1..input.len()).all(|flag| {
                matches!(
                    input.as_bytes()[flag],
                    b'd' | b'g' | b'i' | b'm' | b's' | b'u' | b'v' | b'y'
                )
            })
    })?;
    Some(RegexLiteral {
        kind: RegexLiteralKind::Pattern,
        envelope: span(opening, input.len()),
        opening: span(opening, opening + 1),
        pattern: span(opening + 1, closing),
        pattern_closing: Some(span(closing, closing + 1)),
        replacement: None,
        closing: Some(span(closing, closing + 1)),
        flags: span(closing + 1, input.len()),
        complete: true,
    })
}

fn committed_slash_literal(input: &str) -> Option<RegexLiteral> {
    if input.len() < 2
        || !input.starts_with('/')
        || !input.ends_with('/')
        || is_escaped_byte(input, input.len() - 1)
    {
        return None;
    }
    let closing = input.len() - 1;
    Some(RegexLiteral {
        kind: RegexLiteralKind::Pattern,
        envelope: span(0, input.len()),
        opening: span(0, 1),
        pattern: span(1, closing),
        pattern_closing: Some(span(closing, closing + 1)),
        replacement: None,
        closing: Some(span(closing, closing + 1)),
        flags: span(input.len(), input.len()),
        complete: true,
    })
}

#[derive(Copy, Clone)]
enum FlagBoundary {
    End,
    JsonPathInline,
}

fn slash_literal_at(
    input: &str,
    opening: usize,
    flag_boundary: FlagBoundary,
    dialect: RegexDialect,
) -> Option<RegexLiteral> {
    if input.as_bytes().get(opening) != Some(&b'/') {
        return None;
    }
    let closing = find_pattern_closing_slash(input, opening + 1, dialect);
    let (pattern_end, pattern_closing, flags_start, complete) = match closing {
        Some(close) => (close, Some(span(close, close + 1)), close + 1, true),
        None => (input.len(), None, input.len(), false),
    };
    let flags_end = if complete {
        match flag_boundary {
            FlagBoundary::End => input.len(),
            FlagBoundary::JsonPathInline => consume_ascii_flags(input, flags_start),
        }
    } else {
        input.len()
    };
    Some(RegexLiteral {
        kind: RegexLiteralKind::Pattern,
        envelope: span(opening, flags_end),
        opening: span(opening, opening + 1),
        pattern: span(opening + 1, pattern_end),
        pattern_closing,
        replacement: None,
        closing: pattern_closing,
        flags: span(flags_start, flags_end),
        complete,
    })
}

fn substitution_literal(input: &str, dialect: RegexDialect) -> Option<RegexLiteral> {
    if !input.starts_with('/') {
        return None;
    }
    let Some(pattern_close) = find_pattern_closing_slash(input, 1, dialect) else {
        return Some(RegexLiteral {
            kind: RegexLiteralKind::Substitution,
            envelope: span(0, input.len()),
            opening: span(0, 1),
            pattern: span(1, input.len()),
            pattern_closing: None,
            replacement: None,
            closing: None,
            flags: span(input.len(), input.len()),
            complete: false,
        });
    };
    let Some(replacement_close) = find_escaped_delimiter(input, pattern_close + 1, b'/') else {
        return Some(RegexLiteral {
            kind: RegexLiteralKind::Substitution,
            envelope: span(0, input.len()),
            opening: span(0, 1),
            pattern: span(1, pattern_close),
            pattern_closing: Some(span(pattern_close, pattern_close + 1)),
            replacement: Some(span(pattern_close + 1, input.len())),
            closing: None,
            flags: span(input.len(), input.len()),
            complete: false,
        });
    };
    Some(RegexLiteral {
        kind: RegexLiteralKind::Substitution,
        envelope: span(0, input.len()),
        opening: span(0, 1),
        pattern: span(1, pattern_close),
        pattern_closing: Some(span(pattern_close, pattern_close + 1)),
        replacement: Some(span(pattern_close + 1, replacement_close)),
        closing: Some(span(replacement_close, replacement_close + 1)),
        flags: span(replacement_close + 1, input.len()),
        complete: true,
    })
}

fn find_pattern_closing_slash(input: &str, index: usize, dialect: RegexDialect) -> Option<usize> {
    let legacy = find_pattern_closing_slash_with_classes(input, index, false);
    if !dialect.uses_ecmascript_literal_semantics() && dialect != RegexDialect::Opaque {
        return legacy;
    }

    let nested = find_pattern_closing_slash_with_classes(input, index, true);
    if legacy == nested {
        return legacy;
    }

    let candidate_has_v = legacy.is_some_and(|close| has_v_flag_after(input, close))
        || nested.is_some_and(|close| has_v_flag_after(input, close))
        || has_trailing_v_flag(input);
    if candidate_has_v { nested } else { legacy }
}

fn find_pattern_closing_slash_with_classes(
    input: &str,
    mut index: usize,
    nested_classes: bool,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut class_depth = 0_usize;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index < bytes.len() {
                    index += char_width(input, index);
                }
            }
            b'[' if class_depth == 0 => {
                class_depth = 1;
                index += 1;
            }
            b'[' if nested_classes => {
                class_depth += 1;
                index += 1;
            }
            b']' if class_depth > 0 => {
                class_depth -= 1;
                index += 1;
            }
            b'/' if class_depth == 0 => return Some(index),
            _ => index += char_width(input, index),
        }
    }
    None
}

fn has_v_flag_after(input: &str, close: usize) -> bool {
    input
        .as_bytes()
        .get(close + 1..)
        .into_iter()
        .flatten()
        .take_while(|byte| byte.is_ascii_alphabetic())
        .any(|byte| *byte == b'v')
}

fn has_trailing_v_flag(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut index = 0_usize;
    let mut last_slash = None;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index < bytes.len() {
                    index += char_width(input, index);
                }
            }
            b'/' => {
                last_slash = Some(index);
                index += 1;
            }
            _ => index += char_width(input, index),
        }
    }
    last_slash.is_some_and(|close| {
        let flags = &bytes[close + 1..];
        !flags.is_empty() && flags.iter().all(u8::is_ascii_alphabetic) && flags.contains(&b'v')
    })
}

fn find_escaped_delimiter(input: &str, mut index: usize, delimiter: u8) -> Option<usize> {
    let bytes = input.as_bytes();
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index < bytes.len() {
                    index += char_width(input, index);
                }
            }
            byte if byte == delimiter => return Some(index),
            _ => index += char_width(input, index),
        }
    }
    None
}

fn consume_ascii_flags(input: &str, mut index: usize) -> usize {
    while input
        .as_bytes()
        .get(index)
        .is_some_and(u8::is_ascii_alphabetic)
    {
        index += 1;
    }
    index
}

fn json_path_inline_start(input: &str) -> Option<usize> {
    let trimmed = input.trim_start();
    let offset = input.len() - trimmed.len();
    if starts_with_url_like_scheme(trimmed) {
        return None;
    }
    if !(trimmed.starts_with('$')
        || trimmed.starts_with('@')
        || trimmed.starts_with('.')
        || trimmed.starts_with("[?"))
    {
        return None;
    }
    let bytes = input.as_bytes();
    let mut index = offset;
    let mut quote = None;
    let mut escaped = false;
    let mut bracket_depth = 0_usize;
    let mut parenthesis_depth = 0_usize;
    let mut brace_depth = 0_usize;
    while index < bytes.len() {
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if bytes[index] == b'\\' {
                escaped = true;
            } else if bytes[index] == delimiter {
                quote = None;
            }
            index += char_width(input, index);
            continue;
        }
        match bytes[index] {
            b'\'' | b'"' => quote = Some(bytes[index]),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'(' => parenthesis_depth += 1,
            b')' => parenthesis_depth = parenthesis_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'/' if index > 0
                && bytes[index - 1] == b'.'
                && bracket_depth == 0
                && parenthesis_depth == 0
                && brace_depth == 0
                && !is_escaped_byte(input, index) =>
            {
                return Some(index);
            }
            _ => {}
        }
        index += char_width(input, index);
    }
    None
}

fn starts_with_url_like_scheme(input: &str) -> bool {
    let bytes = input.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes
        .iter()
        .skip(1)
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        .count()
        .checked_add(1)
        .and_then(|end| (bytes.get(end) == Some(&b':')).then_some(()))
        .is_some()
}

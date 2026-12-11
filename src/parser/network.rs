use std::net::IpAddr;

use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, BasicNetworkRule, HostRule, HostnameList, Modifier, ModifierList, RawSource,
    RuleMetadata, SourceSpan, Value,
};
use crate::utils::{
    find_next_unquoted_unescaped_non_regex_byte, is_escaped_at, is_rule_whitespace,
};

use super::ParserOptions;

const NULL_IP: &str = "0.0.0.0";

#[derive(Copy, Clone)]
struct Offsetter {
    base: usize,
    length: usize,
}

impl Offsetter {
    fn new(base: usize, input: &str) -> Result<Self, ParseError> {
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

    fn span(self, start: usize, end: usize) -> Result<SourceSpan, ParseError> {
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

    fn error(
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

/// Parses one basic network rule.
///
/// This direct entry point is always strict, regardless of the selected
/// [`crate::parser::ParseMode`]. Input must contain exactly one rule without a
/// line ending. Surrounding spaces and horizontal tabs are ignored.
///
/// # Errors
///
/// Returns a typed error for an empty rule, an empty modifier list, malformed
/// modifiers, line endings, or source-offset overflow.
pub fn parse_network_rule(
    input: &str,
    options: &ParserOptions,
) -> Result<BasicNetworkRule, ParseError> {
    parse_network_rule_at(input, options, 0)
}

pub(crate) fn parse_network_rule_at(
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
) -> Result<BasicNetworkRule, ParseError> {
    let offsetter = Offsetter::new(base_offset, input)?;
    reject_line_break(input, offsetter)?;
    let (start, end) = trim_range(input, 0, input.len());
    if start == end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "network rule pattern and modifiers cannot both be empty",
            start,
            end,
        ));
    }

    let exception = input[start..end].starts_with("@@");
    let content_start = start + if exception { 2 } else { 0 };
    let content_end = end;
    let separator = find_modifier_separator(input, content_start, content_end);
    let pattern_end = trim_range(input, content_start, separator.unwrap_or(content_end)).1;
    let pattern_text = &input[content_start..pattern_end];

    let modifiers = match separator {
        Some(separator) => Some(parse_modifiers(
            input,
            separator + 1,
            content_end,
            options,
            offsetter,
        )?),
        None => None,
    };

    if pattern_text.is_empty() && modifiers.is_none() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "network rule pattern and modifiers cannot both be empty",
            content_start,
            pattern_end,
        ));
    }

    let mut pattern = Value::new(pattern_text);
    if options.include_locations {
        pattern = pattern.with_span(offsetter.span(content_start, pattern_end)?);
    }
    if options.include_raw {
        pattern = pattern.with_raw(pattern_text);
    }

    let metadata = rule_metadata(input, options, offsetter)?;
    Ok(BasicNetworkRule {
        metadata,
        exception,
        pattern,
        modifiers,
    })
}

/// Parses one hosts-file-style network rule.
///
/// A one-token rule is treated as a domain mapped to `0.0.0.0`. Rules with
/// multiple tokens require an IP address followed by one or more hostnames.
/// The direct entry point is strict and does not include a line ending.
///
/// # Errors
///
/// Returns a typed error for line endings, invalid IP/domain values, empty
/// hostname lists, or source-offset overflow.
pub fn parse_host_rule(input: &str, options: &ParserOptions) -> Result<HostRule, ParseError> {
    parse_host_rule_at(input, options, 0)
}

pub(crate) fn parse_host_rule_at(
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
) -> Result<HostRule, ParseError> {
    let offsetter = Offsetter::new(base_offset, input)?;
    reject_line_break(input, offsetter)?;
    let (start, end) = trim_range(input, 0, input.len());
    let comment_marker = input.as_bytes()[start..end]
        .iter()
        .position(|byte| *byte == b'#')
        .map(|position| start + position);
    let host_end = comment_marker
        .map(|marker| trim_range(input, start, marker).1)
        .unwrap_or(end);
    let parts = whitespace_parts(input, start, host_end);
    if parts.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "host rule requires an IP address or domain",
            start,
            host_end,
        ));
    }

    let (ip, hostname_parts) = if parts.len() == 1 {
        (Value::new(NULL_IP), std::slice::from_ref(&parts[0]))
    } else {
        let ip_range = parts[0];
        if input[ip_range.0..ip_range.1].parse::<IpAddr>().is_err() {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "host rule address is not a valid IP address",
                ip_range.0,
                ip_range.1,
            ));
        }
        (
            value(input, ip_range.0, ip_range.1, options, offsetter)?,
            &parts[1..],
        )
    };

    if parts.len() == 1 && !is_valid_domain(&input[parts[0].0..parts[0].1]) {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "host rule domain is invalid",
            parts[0].0,
            parts[0].1,
        ));
    }

    let mut hostnames = Vec::with_capacity(hostname_parts.len());
    for range in hostname_parts {
        let hostname = &input[range.0..range.1];
        if parts.len() > 1 && !is_valid_hostname(hostname) {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "host rule contains an invalid hostname",
                range.0,
                range.1,
            ));
        }
        hostnames.push(value(input, range.0, range.1, options, offsetter)?);
    }

    let list_start = hostname_parts
        .first()
        .expect("host parser requires at least one hostname")
        .0;
    let list_end = hostname_parts
        .last()
        .expect("host parser requires at least one hostname")
        .1;
    let mut hostname_list = HostnameList::new(hostnames);
    if options.include_locations {
        hostname_list = hostname_list.with_span(offsetter.span(list_start, list_end)?);
    }
    if options.include_raw {
        hostname_list = hostname_list.with_raw(&input[list_start..list_end]);
    }

    let comment = comment_marker
        .map(|marker| {
            let comment_start = skip_whitespace(input, marker + 1, end);
            value(input, comment_start, end, options, offsetter)
        })
        .transpose()?;

    Ok(HostRule {
        metadata: rule_metadata(input, options, offsetter)?,
        ip,
        hostnames: hostname_list,
        comment,
    })
}

fn parse_modifiers(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ModifierList, ParseError> {
    if start == end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "network modifier list cannot be empty",
            start,
            end,
        ));
    }

    let list_text = &input[start..end];
    let mut children = Vec::new();
    let mut piece_start = 0;
    for piece in split_modifiers(list_text) {
        let piece_end = piece_start + piece.len();
        let (trimmed_start, trimmed_end) = trim_range(list_text, piece_start, piece_end);
        let absolute_start = start + trimmed_start;
        let absolute_end = start + trimmed_end;
        if absolute_start == absolute_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "network modifier name cannot be empty",
                absolute_start,
                absolute_end,
            ));
        }

        let exception = list_text.as_bytes()[trimmed_start] == b'~';
        let name_start = trimmed_start + usize::from(exception);
        let name_limit = trimmed_end;
        let equals = find_next_unquoted_unescaped_non_regex_byte(
            &list_text[name_start..name_limit],
            b'=',
            0,
        )
        .map(|position| name_start + position);
        let name_end = equals
            .map(|position| trim_range(list_text, name_start, position).1)
            .unwrap_or_else(|| trim_range(list_text, name_start, name_limit).1);
        let canonical_name_start = trim_range(list_text, name_start, name_end).0;
        if canonical_name_start == name_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "network modifier name cannot be empty",
                name_start,
                name_end,
            ));
        }

        let name = value(
            input,
            start + canonical_name_start,
            start + name_end,
            options,
            offsetter,
        )?;
        let modifier_value = if let Some(equals) = equals {
            let (value_start, value_end) = trim_range(list_text, equals + 1, trimmed_end);
            if value_start == value_end {
                return Err(offsetter.error(
                    ParseErrorKind::ExpectedToken,
                    "network modifier value cannot be empty",
                    start + equals + 1,
                    start + trimmed_end,
                ));
            }
            Some(value(
                input,
                start + value_start,
                start + value_end,
                options,
                offsetter,
            )?)
        } else {
            None
        };

        let mut modifier = Modifier {
            name,
            value: modifier_value,
            exception,
            span: None,
            raw: None,
        };
        if options.include_locations {
            modifier =
                modifier.with_span(offsetter.span(start + trimmed_start, start + trimmed_end)?);
        }
        if options.include_raw {
            modifier = modifier.with_raw(&list_text[trimmed_start..trimmed_end]);
        }
        children.push(modifier);
        piece_start = piece_end + 1;
    }

    let mut modifiers = ModifierList::new(children);
    if options.include_locations {
        modifiers = modifiers.with_span(offsetter.span(start, end)?);
    }
    if options.include_raw {
        modifiers = modifiers.with_raw(list_text);
    }
    Ok(modifiers)
}

fn split_modifiers(input: &str) -> Vec<&str> {
    #[derive(Copy, Clone)]
    enum State {
        Normal,
        Quote(u8),
        Regex { in_class: bool },
    }

    let bytes = input.as_bytes();
    let mut state = State::Normal;
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut can_start_regex = false;
    let mut saw_equals = false;

    for (index, byte) in bytes.iter().copied().enumerate() {
        if is_escaped_at(input, index) {
            if matches!(state, State::Normal) && can_start_regex {
                can_start_regex = false;
            }
            continue;
        }

        match (state, byte) {
            (State::Quote(quote), current) if quote == current => state = State::Normal,
            (State::Quote(_), _) => {}
            (State::Regex { in_class: false }, b'[') => {
                state = State::Regex { in_class: true };
            }
            (State::Regex { in_class: true }, b']') => {
                state = State::Regex { in_class: false };
            }
            (State::Regex { in_class: false }, b'/') => {
                state = State::Normal;
            }
            (State::Regex { .. }, _) => {}
            (State::Normal, b'\'' | b'"' | b'`') => {
                state = State::Quote(byte);
                can_start_regex = false;
            }
            (State::Normal, b'/') if can_start_regex => {
                state = State::Regex { in_class: false };
                can_start_regex = false;
            }
            (State::Normal, b'=') if !saw_equals => {
                saw_equals = true;
                can_start_regex = true;
            }
            (State::Normal, b',') => {
                pieces.push(&input[start..index]);
                start = index + 1;
                can_start_regex = false;
                saw_equals = false;
            }
            (State::Normal, _) if can_start_regex && !is_rule_whitespace(byte) => {
                can_start_regex = false;
            }
            (State::Normal, _) => {}
        }
    }
    pieces.push(&input[start..]);
    pieces
}

fn find_modifier_separator(input: &str, start: usize, end: usize) -> Option<usize> {
    #[derive(Copy, Clone)]
    enum State {
        Normal,
        Quote(u8),
        Regex { in_class: bool },
    }

    let bytes = input.as_bytes();
    let mut state = State::Normal;
    let mut separator = None;
    let mut position = start;
    while position < end {
        let byte = bytes[position];
        if is_escaped_at(input, position) {
            position += 1;
            continue;
        }

        state = match (state, byte) {
            (State::Quote(quote), current) if quote == current => State::Normal,
            (State::Quote(_), _) => state,
            (State::Regex { in_class: false }, b'[') => State::Regex { in_class: true },
            (State::Regex { in_class: true }, b']') => State::Regex { in_class: false },
            (State::Regex { in_class: false }, b'/') => State::Normal,
            (State::Regex { .. }, _) => state,
            (State::Normal, b'\'' | b'"' | b'`') => State::Quote(byte),
            (State::Normal, b'/') if is_regex_start(input, start, position, end) => {
                State::Regex { in_class: false }
            }
            (State::Normal, b'$') if bytes.get(position + 1) != Some(&b'/') => {
                separator = Some(position);
                return separator;
            }
            (State::Normal, _) => State::Normal,
        };
        position += 1;
    }
    separator
}

fn is_regex_start(input: &str, rule_start: usize, slash: usize, end: usize) -> bool {
    let before = input.as_bytes()[rule_start..slash]
        .iter()
        .rfind(|byte| !is_rule_whitespace(**byte));
    let expected_start = before.is_none() || before == Some(&b'=') || slash == rule_start;
    expected_start && has_closing_regex_slash(input, slash + 1, end)
}

fn has_closing_regex_slash(input: &str, start: usize, end: usize) -> bool {
    let mut in_class = false;
    for position in start..end {
        if is_escaped_at(input, position) {
            continue;
        }
        match input.as_bytes()[position] {
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'/' if !in_class => return true,
            _ => {}
        }
    }
    false
}

fn value(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Value<String>, ParseError> {
    let mut value = Value::new(&input[start..end]);
    if options.include_locations {
        value = value.with_span(offsetter.span(start, end)?);
    }
    if options.include_raw {
        value = value.with_raw(&input[start..end]);
    }
    Ok(value)
}

fn rule_metadata(
    input: &str,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<RuleMetadata, ParseError> {
    let mut metadata = RuleMetadata::new(AdblockSyntax::Common);
    if options.include_locations {
        metadata = metadata.with_span(offsetter.span(0, input.len())?);
    }
    if options.include_raw {
        metadata = metadata.with_raw(RawSource::new(input));
    }
    Ok(metadata)
}

fn reject_line_break(input: &str, offsetter: Offsetter) -> Result<(), ParseError> {
    if let Some(index) = input
        .as_bytes()
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n' | b'\x0c'))
    {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "a network rule cannot contain a line ending",
            index,
            index + 1,
        ));
    }
    Ok(())
}

fn trim_range(input: &str, start: usize, end: usize) -> (usize, usize) {
    let trimmed_start = input.as_bytes()[start..end]
        .iter()
        .position(|byte| !is_rule_whitespace(*byte))
        .map_or(end, |position| start + position);
    let trimmed_end = input.as_bytes()[start..end]
        .iter()
        .rposition(|byte| !is_rule_whitespace(*byte))
        .map_or(trimmed_start, |position| start + position + 1);
    (trimmed_start, trimmed_end)
}

fn skip_whitespace(input: &str, start: usize, end: usize) -> usize {
    input.as_bytes()[start..end]
        .iter()
        .position(|byte| !is_rule_whitespace(*byte))
        .map_or(end, |position| start + position)
}

fn whitespace_parts(input: &str, start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut parts = Vec::new();
    let mut cursor = start;
    while cursor < end {
        cursor = skip_whitespace(input, cursor, end);
        if cursor == end {
            break;
        }
        let part_end = input.as_bytes()[cursor..end]
            .iter()
            .position(|byte| is_rule_whitespace(*byte))
            .map_or(end, |position| cursor + position);
        parts.push((cursor, part_end));
        cursor = part_end;
    }
    parts
}

fn is_valid_hostname(hostname: &str) -> bool {
    hostname.parse::<IpAddr>().is_ok()
        || if hostname.contains('.') {
            is_valid_domain(hostname)
        } else {
            is_valid_hostname_label(hostname)
        }
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    let mut labels = domain.split('.');
    let mut count = 0;
    for label in &mut labels {
        count += 1;
        if !is_valid_domain_label(label) {
            return false;
        }
    }
    count >= 2
}

fn is_valid_hostname_label(hostname: &str) -> bool {
    !hostname.is_empty()
        && hostname.len() <= 63
        && hostname
            .chars()
            .all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
        && hostname.chars().next().is_some_and(char::is_alphanumeric)
        && hostname
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric)
}

fn is_valid_domain_label(label: &str) -> bool {
    is_valid_hostname_label(label)
}

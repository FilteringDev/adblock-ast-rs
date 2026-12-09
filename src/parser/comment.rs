use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, Agent, AgentCommentRule, CommentMarker, CommentRule, ConfigCommentParams,
    ConfigCommentRule, ConfigNode, ConfigValue, ConfigValueKind, Hint, HintCommentRule,
    MetadataCommentRule, Parameter, ParameterList, PreProcessorCommentParams,
    PreProcessorCommentRule, QuoteKind, RawSource, RuleMetadata, ScriptletArgument,
    SimpleCommentRule, SourceSpan, Value,
};
use crate::utils::{
    is_rule_whitespace, quote_kind, strip_matching_quotes, unescape_single_escaped_occurrences,
};

use super::ParserOptions;

const COSMETIC_SEPARATORS: &[&str] = &[
    "#@$?#", "#@$#", "#@%#", "#@?#", "#$?#", "#%#", "#@#", "#$#", "#?#", "##", "$@$", "$$",
];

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
        return parse_agent(input, start, end, options, offsetter);
    }

    if input[start..end].starts_with("!+") {
        return parse_hints(input, start, end, options, offsetter);
    }
    if input[start..end].starts_with("!#") && !input[start..end].starts_with("!##") {
        return parse_preprocessor(input, start, end, options, offsetter);
    }
    if is_metadata_candidate(input, start, end) {
        return parse_metadata(input, start, end, options, offsetter);
    }
    if is_config_candidate(input, start, end) {
        return parse_config(input, start, end, options, offsetter);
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
        if rest[..name_end].eq_ignore_ascii_case("safari_cb_affinity") {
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

fn parse_metadata(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<CommentRule, ParseError> {
    let marker_kind = comment_marker(input.as_bytes()[start], offsetter, start)?;
    let content_start = skip_whitespace(input, start + 1, end);
    let Some(colon) = input.as_bytes()[content_start..end]
        .iter()
        .position(|byte| *byte == b':')
        .map(|index| content_start + index)
    else {
        let candidate_end = trimmed_range(input, content_start, end).1;
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "metadata comment is missing ':'",
            content_start,
            candidate_end,
        ));
    };
    let (header_start, header_end) = trimmed_range(input, content_start, colon);
    let header_spelling = &input[header_start..header_end];
    canonical_metadata_header(header_spelling).ok_or_else(|| {
        offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "metadata comment header is not supported",
            header_start,
            header_end,
        )
    })?;
    let (value_start, value_end) = trimmed_range(input, colon + 1, end);
    if value_start == value_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "metadata comment value cannot be empty",
            colon + 1,
            end,
        ));
    }

    let marker = lexeme(
        marker_kind,
        marker_kind.as_str(),
        start,
        start + 1,
        options,
        offsetter,
    )?;
    let header = lexeme(
        header_spelling,
        &input[header_start..header_end],
        header_start,
        header_end,
        options,
        offsetter,
    )?;
    let value = value(input, value_start, value_end, options, offsetter)?;
    Ok(CommentRule::Metadata(MetadataCommentRule {
        metadata: metadata(AdblockSyntax::Common, input, options, offsetter)?,
        marker,
        header,
        value,
    }))
}

fn parse_preprocessor(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<CommentRule, ParseError> {
    let name_start = start + 2;
    let mut name_end = name_start;
    while name_end < end && is_directive_name_byte(input.as_bytes()[name_end]) {
        name_end += 1;
    }
    if name_start == name_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "preprocessor directive name cannot be empty",
            name_start,
            name_start.min(end),
        ));
    }
    let (params_start, params_end) = trimmed_range(input, name_end, end);
    let directive = &input[name_start..name_end];
    let safari = directive == "safari_cb_affinity";
    validate_balanced(input, params_start, params_end, false, offsetter)?;

    if safari
        && (name_end == end
            || params_start != name_end
            || input.as_bytes().get(name_end) != Some(&b'(')
            || input.as_bytes().get(end - 1) != Some(&b')')
            || matching_closing_parenthesis(input, name_end, end, offsetter)? != Some(end - 1))
    {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "safari_cb_affinity requires adjacent parenthesized parameters",
            name_end,
            end,
        ));
    }

    let params = if params_start == params_end {
        None
    } else if safari {
        Some(PreProcessorCommentParams::ParameterList(
            parse_parameter_list(
                input,
                params_start + 1,
                params_end - 1,
                params_start + 1,
                params_end - 1,
                options,
                offsetter,
            )?,
        ))
    } else {
        Some(PreProcessorCommentParams::Value(value(
            input,
            params_start,
            params_end,
            options,
            offsetter,
        )?))
    };

    if params.is_none()
        && (directive.eq_ignore_ascii_case("if") || directive.eq_ignore_ascii_case("include"))
    {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            format!("preprocessor directive '{directive}' requires parameters"),
            name_end,
            end,
        ));
    }
    let syntax = if safari {
        AdblockSyntax::AdGuard
    } else {
        AdblockSyntax::Common
    };
    Ok(CommentRule::PreProcessor(PreProcessorCommentRule {
        metadata: metadata(syntax, input, options, offsetter)?,
        name: value(input, name_start, name_end, options, offsetter)?,
        params,
    }))
}

fn parse_config(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<CommentRule, ParseError> {
    let marker_kind = comment_marker(input.as_bytes()[start], offsetter, start)?;
    let command_start = skip_whitespace(input, start + 1, end);
    let command_end = (command_start..end)
        .find(|index| is_rule_whitespace(input.as_bytes()[*index]))
        .unwrap_or(end);
    let command = &input[command_start..command_end];
    if !command.to_ascii_lowercase().starts_with("aglint") {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "AGLint command is not recognized",
            command_start,
            command_end,
        ));
    }

    let rest_start = skip_whitespace(input, command_end, end);
    let comment_at = find_trailing_comment(input, rest_start, end);
    let (raw_params_end, comment) = match comment_at {
        Some(position) => {
            let (params_start, params_end) = trimmed_range(input, rest_start, position);
            let (_, comment_end) = trimmed_range(input, position, end);
            (
                (params_start, params_end),
                Some(value(input, position, comment_end, options, offsetter)?),
            )
        }
        None => (trimmed_range(input, rest_start, end), None),
    };
    let (params_start, params_end) = raw_params_end;
    let params = if params_start == params_end {
        if command.eq_ignore_ascii_case("aglint") {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "the 'aglint' command requires raw configuration",
                command_end,
                end,
            ));
        }
        None
    } else if command.eq_ignore_ascii_case("aglint") {
        Some(ConfigCommentParams::Config(parse_config_object_body(
            input,
            params_start,
            params_end,
            options,
            offsetter,
        )?))
    } else {
        Some(ConfigCommentParams::ParameterList(parse_parameter_list(
            input,
            params_start,
            params_end,
            params_start,
            params_end,
            options,
            offsetter,
        )?))
    };

    Ok(CommentRule::Config(ConfigCommentRule {
        metadata: metadata(AdblockSyntax::Common, input, options, offsetter)?,
        marker: lexeme(
            marker_kind,
            marker_kind.as_str(),
            start,
            start + 1,
            options,
            offsetter,
        )?,
        command: value(input, command_start, command_end, options, offsetter)?,
        params,
        comment,
    }))
}

fn parse_config_object_body(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ConfigValue, ParseError> {
    if start == end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "AGLint configuration cannot be empty",
            start,
            end,
        ));
    }
    let mut cursor = start;
    let children = parse_config_properties(input, &mut cursor, end, None, options, offsetter)?;
    if cursor != end {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "AGLint configuration has unexpected trailing content",
            cursor,
            end,
        ));
    }
    let mut value = ConfigValue::new(ConfigValueKind::Object(children));
    if options.include_locations {
        value = value.with_span(offsetter.span(start, end)?);
    }
    if options.include_raw {
        value = value.with_raw(&input[start..end]);
    }
    Ok(value)
}

fn parse_config_properties(
    input: &str,
    cursor: &mut usize,
    end: usize,
    closing: Option<u8>,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Vec<ConfigNode>, ParseError> {
    let mut properties = Vec::new();
    skip_config_whitespace(input, cursor, end);
    if closing.is_some_and(|closing| input.as_bytes().get(*cursor) == Some(&closing)) {
        *cursor += 1;
        return Ok(properties);
    }
    while *cursor < end {
        let property_start = *cursor;
        let key = parse_config_key(input, cursor, end, options, offsetter)?;
        skip_config_whitespace(input, cursor, end);
        if input.as_bytes().get(*cursor) != Some(&b':') {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "AGLint configuration property is missing ':'",
                *cursor,
                (*cursor + 1).min(end),
            ));
        }
        *cursor += 1;
        skip_config_whitespace(input, cursor, end);
        let property_value = parse_config_value(input, cursor, end, options, offsetter)?;
        let property_end = *cursor;
        let mut property = ConfigNode::new(String::new(), property_value);
        property.key = key;
        if options.include_locations {
            property = property.with_span(offsetter.span(property_start, property_end)?);
        }
        if options.include_raw {
            property = property.with_raw(&input[property_start..property_end]);
        }
        properties.push(property);

        skip_config_whitespace(input, cursor, end);
        if *cursor >= end && closing.is_none() {
            return Ok(properties);
        }
        if closing.is_some_and(|closing| input.as_bytes().get(*cursor) == Some(&closing)) {
            *cursor += 1;
            return Ok(properties);
        }
        if input.as_bytes().get(*cursor) != Some(&b',') {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "AGLint configuration properties require ',' separators",
                *cursor,
                (*cursor + 1).min(end),
            ));
        }
        *cursor += 1;
        skip_config_whitespace(input, cursor, end);
        if closing.is_some_and(|closing| input.as_bytes().get(*cursor) == Some(&closing)) {
            *cursor += 1;
            return Ok(properties);
        }
        if *cursor >= end {
            if closing.is_none() {
                break;
            }
            return Err(offsetter.error(
                ParseErrorKind::UnbalancedDelimiter,
                "AGLint configuration object is missing '}'",
                end.saturating_sub(1),
                end,
            ));
        }
    }
    if let Some(closing) = closing {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            format!(
                "AGLint configuration object is missing '{}'",
                char::from(closing)
            ),
            end.saturating_sub(1),
            end,
        ));
    }
    Ok(properties)
}

fn parse_config_key(
    input: &str,
    cursor: &mut usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Value<String>, ParseError> {
    skip_config_whitespace(input, cursor, end);
    let key_start = *cursor;
    let key = if input
        .as_bytes()
        .get(*cursor)
        .is_some_and(|byte| matches!(byte, b'\'' | b'"'))
    {
        parse_config_string(input, cursor, end, offsetter)?
    } else {
        let start = *cursor;
        if !input
            .as_bytes()
            .get(*cursor)
            .is_some_and(|byte| is_config_identifier_start(*byte))
        {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "AGLint configuration key is invalid",
                *cursor,
                (*cursor + 1).min(end),
            ));
        }
        *cursor += 1;
        while input
            .as_bytes()
            .get(*cursor)
            .is_some_and(|byte| is_config_identifier_continue(*byte))
        {
            *cursor += 1;
        }
        input[start..*cursor].to_owned()
    };
    let mut key_value = Value::new(key);
    if options.include_raw {
        key_value = key_value.with_raw(&input[key_start..*cursor]);
    }
    if options.include_locations {
        key_value = key_value.with_span(offsetter.span(key_start, *cursor)?);
    }
    Ok(key_value)
}

fn parse_config_value(
    input: &str,
    cursor: &mut usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ConfigValue, ParseError> {
    skip_config_whitespace(input, cursor, end);
    let start = *cursor;
    if start >= end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "AGLint configuration value is missing",
            start,
            end,
        ));
    }
    let kind = match input.as_bytes()[start] {
        b'\'' | b'"' => {
            ConfigValueKind::String(parse_config_string(input, cursor, end, offsetter)?)
        }
        b'{' => {
            *cursor += 1;
            ConfigValueKind::Object(parse_config_properties(
                input,
                cursor,
                end,
                Some(b'}'),
                options,
                offsetter,
            )?)
        }
        b'[' => {
            *cursor += 1;
            ConfigValueKind::Array(parse_config_array(input, cursor, end, options, offsetter)?)
        }
        _ => {
            let literal_end = scan_config_literal_end(input, *cursor, end);
            let literal = &input[*cursor..literal_end];
            *cursor = literal_end;
            match literal {
                "true" => ConfigValueKind::Boolean(true),
                "false" => ConfigValueKind::Boolean(false),
                "null" => ConfigValueKind::Null,
                number if is_config_number(number) => ConfigValueKind::Number(
                    normalize_config_number(number).expect("validated AGLint configuration number"),
                ),
                _ => {
                    return Err(offsetter.error(
                        ParseErrorKind::InvalidSyntax,
                        "unsupported AGLint configuration value",
                        start,
                        literal_end.max(start + 1).min(end),
                    ));
                }
            }
        }
    };
    let mut value = ConfigValue::new(kind);
    if options.include_locations {
        value = value.with_span(offsetter.span(start, *cursor)?);
    }
    if options.include_raw {
        value = value.with_raw(&input[start..*cursor]);
    }
    Ok(value)
}

fn parse_config_array(
    input: &str,
    cursor: &mut usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Vec<ConfigValue>, ParseError> {
    let mut values = Vec::new();
    skip_config_whitespace(input, cursor, end);
    if input.as_bytes().get(*cursor) == Some(&b']') {
        *cursor += 1;
        return Ok(values);
    }
    loop {
        values.push(parse_config_value(input, cursor, end, options, offsetter)?);
        skip_config_whitespace(input, cursor, end);
        match input.as_bytes().get(*cursor) {
            Some(b']') => {
                *cursor += 1;
                return Ok(values);
            }
            Some(b',') => {
                *cursor += 1;
                skip_config_whitespace(input, cursor, end);
                if input.as_bytes().get(*cursor) == Some(&b']') {
                    *cursor += 1;
                    return Ok(values);
                }
            }
            _ => {
                return Err(offsetter.error(
                    ParseErrorKind::ExpectedToken,
                    "AGLint configuration array is missing ',' or ']'",
                    *cursor,
                    (*cursor + 1).min(end),
                ));
            }
        }
    }
}

fn parse_config_string(
    input: &str,
    cursor: &mut usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<String, ParseError> {
    let start = *cursor;
    let quote = input.as_bytes()[start];
    *cursor += 1;
    let mut output = String::new();
    while *cursor < end {
        let byte = input.as_bytes()[*cursor];
        if byte == quote {
            *cursor += 1;
            return Ok(output);
        }
        if byte != b'\\' {
            if byte < 0x20 {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "control character in AGLint configuration string",
                    *cursor,
                    *cursor + 1,
                ));
            }
            let character = input[*cursor..]
                .chars()
                .next()
                .expect("config string cursor is a UTF-8 boundary");
            output.push(character);
            *cursor += character.len_utf8();
            continue;
        }
        let escape_start = *cursor;
        *cursor += 1;
        let Some(escaped) = input.as_bytes().get(*cursor).copied() else {
            return Err(offsetter.error(
                ParseErrorKind::UnbalancedDelimiter,
                "AGLint configuration string ends in an escape",
                escape_start,
                end,
            ));
        };
        *cursor += 1;
        match escaped {
            b'\'' => output.push('\''),
            b'"' => output.push('"'),
            b'\\' => output.push('\\'),
            b'/' => output.push('/'),
            b'b' => output.push('\u{0008}'),
            b'f' => output.push('\u{000c}'),
            b'n' => output.push('\n'),
            b'r' => output.push('\r'),
            b't' => output.push('\t'),
            b'v' => output.push('\u{000b}'),
            b'0' => output.push('\0'),
            _ => {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "unsupported AGLint configuration string escape",
                    escape_start,
                    *cursor,
                ));
            }
        }
    }
    Err(offsetter.error(
        ParseErrorKind::UnbalancedDelimiter,
        "AGLint configuration string is not closed",
        start,
        end,
    ))
}

fn skip_config_whitespace(input: &str, cursor: &mut usize, end: usize) {
    while *cursor < end && is_rule_whitespace(input.as_bytes()[*cursor]) {
        *cursor += 1;
    }
}

fn scan_config_literal_end(input: &str, start: usize, end: usize) -> usize {
    (start..end)
        .find(|index| {
            is_rule_whitespace(input.as_bytes()[*index])
                || matches!(input.as_bytes()[*index], b',' | b']' | b'}')
        })
        .unwrap_or(end)
}

fn is_config_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$')
}

fn is_config_identifier_continue(byte: u8) -> bool {
    is_config_identifier_start(byte) || byte.is_ascii_digit()
}

fn is_config_number(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut index = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let integer_start = index;
    while bytes.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    let integer_digits = index - integer_start;
    if integer_digits > 1 && bytes[integer_start] == b'0' {
        return false;
    }
    let mut fraction_digits = 0;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let fraction_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        fraction_digits = index - fraction_start;
    }
    if integer_digits == 0 && fraction_digits == 0 {
        return false;
    }
    if matches!(bytes.get(index), Some(b'e' | b'E')) {
        index += 1;
        if matches!(bytes.get(index), Some(b'+' | b'-')) {
            index += 1;
        }
        let exponent_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if exponent_start == index {
            return false;
        }
    }
    index == bytes.len()
}

fn normalize_config_number(value: &str) -> Option<String> {
    if !is_config_number(value) {
        return None;
    }
    let (negative, unsigned) = if let Some(rest) = value.strip_prefix('-') {
        (true, rest)
    } else {
        (false, value.strip_prefix('+').unwrap_or(value))
    };
    let (mantissa, exponent) = unsigned.find(['e', 'E']).map_or((unsigned, ""), |index| {
        (&unsigned[..index], &unsigned[index..])
    });
    let mut normalized = String::new();
    if negative {
        normalized.push('-');
    }
    if let Some(rest) = mantissa.strip_prefix('.') {
        normalized.push_str("0.");
        normalized.push_str(rest);
    } else if mantissa.ends_with('.') {
        normalized.push_str(mantissa);
        normalized.push('0');
    } else {
        normalized.push_str(mantissa);
    }
    normalized.push_str(exponent);
    Some(normalized)
}

fn parse_hints(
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

fn parse_agent(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<CommentRule, ParseError> {
    let mut agents = Vec::new();
    let mut entry_start = start + 1;
    let mut index = entry_start;
    while index < end - 1 {
        let byte = input.as_bytes()[index];
        if byte == b';' {
            agents.push(parse_agent_entry(
                input,
                entry_start,
                index,
                options,
                offsetter,
            )?);
            entry_start = index + 1;
        }
        index += 1;
    }
    agents.push(parse_agent_entry(
        input,
        entry_start,
        end - 1,
        options,
        offsetter,
    )?);
    if agents.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "agent comment requires at least one entry",
            start + 1,
            end - 1,
        ));
    }

    Ok(CommentRule::Agent(AgentCommentRule {
        metadata: metadata(AdblockSyntax::Common, input, options, offsetter)?,
        agents,
    }))
}

fn parse_agent_entry(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Agent, ParseError> {
    let (entry_start, entry_end) = trimmed_range(input, start, end);
    if entry_start == entry_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "agent comment contains an empty entry",
            start,
            end,
        ));
    }

    let tokens = whitespace_token_ranges(input, entry_start, entry_end);
    let mut version_start = None;
    for (token_start, token_end) in &tokens {
        let token = &input[*token_start..*token_end];
        if is_agent_version(token) {
            if version_start.is_some() {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "agent comment entry contains duplicate versions",
                    *token_start,
                    *token_end,
                ));
            }
            if *token_end != entry_end {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "agent version must be the final token",
                    *token_start,
                    *token_end,
                ));
            }
            version_start = Some(*token_start);
        } else if token.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "agent version is invalid",
                *token_start,
                *token_end,
            ));
        }
    }
    let (adblock_end, version) = if let Some(version_start) = version_start {
        let (name_start, name_end) = trimmed_range(input, entry_start, version_start);
        if name_start == name_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "agent comment entry is missing its product name",
                entry_start,
                entry_end,
            ));
        }
        (
            name_end,
            Some(value(input, version_start, entry_end, options, offsetter)?),
        )
    } else {
        (entry_end, None)
    };
    let adblock = value(input, entry_start, adblock_end, options, offsetter)?;
    let product = agent_product(&adblock.value);
    Ok(Agent {
        adblock,
        version,
        product,
    })
}

fn parse_parameter_list(
    input: &str,
    content_start: usize,
    content_end: usize,
    list_start: usize,
    list_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ParameterList, ParseError> {
    validate_balanced(input, content_start, content_end, true, offsetter)?;
    let (trimmed_start, trimmed_end) = trimmed_range(input, content_start, content_end);
    let separators = comma_positions(input, content_start, content_end, offsetter)?;
    let mut children = Vec::new();
    if trimmed_start != trimmed_end {
        let parameter_count = separators.len() + 1;
        let mut piece_start = content_start;
        for (index, separator) in separators
            .into_iter()
            .chain(std::iter::once(content_end))
            .enumerate()
        {
            let (start, end) = trimmed_range(input, piece_start, separator);
            if start == end {
                children.push(Parameter::empty(
                    options
                        .include_locations
                        .then(|| offsetter.span(start, start))
                        .transpose()?,
                    index + 1 == parameter_count,
                ));
            } else {
                children.push(Parameter::Value(parse_argument(
                    input, start, end, options, offsetter,
                )?));
            }
            piece_start = separator + 1;
        }
    }

    let mut list = ParameterList::new(children);
    if options.include_locations {
        list = list.with_span(offsetter.span(list_start, list_end)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[list_start..list_end]);
    }
    Ok(list)
}

fn parse_argument(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletArgument, ParseError> {
    let raw = &input[start..end];
    let selected_quote = quote_kind(raw);
    let semantic = if selected_quote == QuoteKind::Unquoted {
        unescape_single_escaped_occurrences(raw, ',').into_owned()
    } else {
        let inner = strip_matching_quotes(raw);
        let quote = match selected_quote {
            QuoteKind::Single => '\'',
            QuoteKind::Double => '"',
            QuoteKind::Backtick => '`',
            QuoteKind::Unquoted => unreachable!(),
        };
        decode_quoted(inner, quote)
    };
    let mut argument = ScriptletArgument::new(semantic, selected_quote);
    if options.include_raw {
        argument = argument.with_raw(raw);
    }
    if options.include_locations {
        argument = argument.with_span(offsetter.span(start, end)?);
    }
    Ok(argument)
}

fn decode_quoted(input: &str, quote: char) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if bytes[index] == b'\\' && bytes.get(index + 1) == Some(&(quote as u8)) {
            output.push(quote);
            index += 2;
            continue;
        }
        let character = input[index..]
            .chars()
            .next()
            .expect("scanner index is a UTF-8 boundary");
        output.push(character);
        index += character.len_utf8();
    }
    output
}

fn hint_ranges(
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

fn validate_balanced(
    input: &str,
    start: usize,
    end: usize,
    reject_nesting: bool,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    let mut quote: Option<(u8, usize)> = None;
    let mut depth = 0;
    for index in start..end {
        let byte = input.as_bytes()[index];
        if is_escaped_at(input, index) {
            continue;
        }
        if let Some((current, _)) = quote {
            if byte == current {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some((byte, index)),
            b'(' => {
                depth += 1;
                if reject_nesting && depth > 1 {
                    return Err(offsetter.error(
                        ParseErrorKind::UnexpectedToken,
                        "nested parentheses are not supported in comment parameters",
                        index,
                        index + 1,
                    ));
                }
            }
            b')' => {
                if depth == 0 {
                    return Err(offsetter.error(
                        ParseErrorKind::UnbalancedDelimiter,
                        "comment parameters have an unmatched ')'",
                        index,
                        index + 1,
                    ));
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    if let Some((_, index)) = quote {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "comment parameter quote is not closed",
            index,
            index + 1,
        ));
    }
    if depth != 0 {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "comment parameters have an unclosed parenthesis",
            end.saturating_sub(1),
            end,
        ));
    }
    Ok(())
}

fn comma_positions(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<Vec<usize>, ParseError> {
    let mut separators = Vec::new();
    let mut quote = None;
    let mut depth = 0;
    for index in start..end {
        let byte = input.as_bytes()[index];
        if is_escaped_at(input, index) {
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => separators.push(index),
            _ => {}
        }
    }
    if quote.is_some() || depth != 0 {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "comment parameter list is unbalanced",
            start,
            end,
        ));
    }
    Ok(separators)
}

fn matching_closing_parenthesis(
    input: &str,
    open: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<Option<usize>, ParseError> {
    let mut quote = None;
    let mut depth = 0;
    for index in open..end {
        let byte = input.as_bytes()[index];
        if is_escaped_at(input, index) {
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Err(offsetter.error(
                        ParseErrorKind::UnbalancedDelimiter,
                        "comment parameters contain an unmatched ')'",
                        index,
                        index + 1,
                    ));
                }
                depth -= 1;
                if depth == 0 {
                    return Ok(Some(index));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

fn find_trailing_comment(input: &str, start: usize, end: usize) -> Option<usize> {
    let mut quote = None;
    let mut depths = [0_usize; 3];
    let bytes = input.as_bytes();
    let mut index = start;
    while index + 1 < end {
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
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'(' => depths[0] += 1,
            b')' => depths[0] = depths[0].saturating_sub(1),
            b'[' => depths[1] += 1,
            b']' => depths[1] = depths[1].saturating_sub(1),
            b'{' => depths[2] += 1,
            b'}' => depths[2] = depths[2].saturating_sub(1),
            b'-' if bytes[index + 1] == b'-' && depths == [0, 0, 0] => {
                return Some(index);
            }
            _ => {}
        }
        index += 1;
    }
    None
}

fn is_metadata_candidate(input: &str, start: usize, end: usize) -> bool {
    if start == end || !matches!(input.as_bytes()[start], b'!' | b'#') {
        return false;
    }
    let content_start = skip_whitespace(input, start + 1, end);
    let Some(colon) = input.as_bytes()[content_start..end]
        .iter()
        .position(|byte| *byte == b':')
        .map(|index| content_start + index)
    else {
        return false;
    };
    let (header_start, header_end) = trimmed_range(input, content_start, colon);
    canonical_metadata_header(&input[header_start..header_end]).is_some()
        && trimmed_range(input, colon + 1, end).0 < end
}

fn canonical_metadata_header(header: &str) -> Option<&'static str> {
    [
        ("Checksum", "Checksum"),
        ("Description", "Description"),
        ("Expires", "Expires"),
        ("Homepage", "Homepage"),
        ("Last Modified", "Last Modified"),
        ("LastModified", "Last Modified"),
        ("Licence", "Licence"),
        ("License", "License"),
        ("Time Updated", "Time Updated"),
        ("TimeUpdated", "Time Updated"),
        ("Version", "Version"),
        ("Title", "Title"),
    ]
    .into_iter()
    .find_map(|(candidate, canonical)| header.eq_ignore_ascii_case(candidate).then_some(canonical))
}

fn is_config_candidate(input: &str, start: usize, end: usize) -> bool {
    if start == end || !matches!(input.as_bytes()[start], b'!' | b'#') {
        return false;
    }
    let command_start = skip_whitespace(input, start + 1, end);
    let command_end = (command_start..end)
        .find(|index| is_rule_whitespace(input.as_bytes()[*index]))
        .unwrap_or(end);
    input[command_start..command_end]
        .to_ascii_lowercase()
        .starts_with("aglint")
}

fn metadata(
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

fn value(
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

fn lexeme<T>(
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

fn comment_marker(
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

fn agent_product(name: &str) -> AdblockSyntax {
    if name.eq_ignore_ascii_case("adguard") || name.eq_ignore_ascii_case("adg") {
        AdblockSyntax::AdGuard
    } else if ["ublock", "ublock origin", "ubo"]
        .iter()
        .any(|alias| name.eq_ignore_ascii_case(alias))
    {
        AdblockSyntax::UBlockOrigin
    } else if ["adblock", "adblock plus", "adblockplus", "abp"]
        .iter()
        .any(|alias| name.eq_ignore_ascii_case(alias))
    {
        AdblockSyntax::AdblockPlus
    } else {
        AdblockSyntax::Common
    }
}

fn whitespace_token_ranges(input: &str, start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut token_start = None;
    for (index, byte) in input
        .as_bytes()
        .iter()
        .copied()
        .enumerate()
        .take(end)
        .skip(start)
    {
        if is_rule_whitespace(byte) {
            if let Some(token_start) = token_start.take() {
                ranges.push((token_start, index));
            }
        } else {
            token_start.get_or_insert(index);
        }
    }
    if let Some(token_start) = token_start {
        ranges.push((token_start, end));
    }
    ranges
}

fn is_agent_version(value: &str) -> bool {
    let mut parts = value.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    is_digits(major) && is_digits(minor) && parts.all(is_digits)
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn find_first_cosmetic_separator(input: &str) -> Option<(usize, usize)> {
    COSMETIC_SEPARATORS
        .iter()
        .filter_map(|separator| {
            input
                .find(separator)
                .map(|start| (start, start + separator.len()))
        })
        .min_by_key(|(start, end)| (*start, *end))
}

fn contains_cosmetic_separator(input: &str) -> bool {
    COSMETIC_SEPARATORS
        .iter()
        .any(|separator| input.contains(separator))
}

fn reject_line_break(input: &str, offsetter: Offsetter) -> Result<(), ParseError> {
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

fn trimmed_range(input: &str, start: usize, end: usize) -> (usize, usize) {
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

fn skip_whitespace(input: &str, start: usize, end: usize) -> usize {
    input.as_bytes()[start..end]
        .iter()
        .position(|byte| !is_rule_whitespace(*byte))
        .map_or(end, |index| start + index)
}

fn trim_rule_whitespace_range(input: &str, start: usize) -> &str {
    let offset = skip_whitespace(input, start, input.len());
    &input[offset..]
}

fn is_directive_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn is_escaped_at(input: &str, byte_index: usize) -> bool {
    crate::utils::is_escaped_at(input, byte_index)
}

use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, CommentRule, ConfigCommentParams, ConfigCommentRule, ConfigNode, ConfigValue,
    ConfigValueKind, MetadataCommentRule, PreProcessorCommentParams, PreProcessorCommentRule,
    Value,
};
use crate::utils::is_rule_whitespace;

use super::super::ParserOptions;
use super::common::{
    Offsetter, comment_marker, is_directive_name_byte, is_escaped_at, lexeme, metadata,
    skip_whitespace, trimmed_range, value,
};
use super::parameters::{matching_closing_parenthesis, parse_parameter_list, validate_balanced};

pub(super) fn parse_metadata(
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

pub(super) fn parse_preprocessor(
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
    let safari_affinity = directive == "safari_cb_affinity";
    let safari_advanced = directive == "safari_advanced";
    let safari = safari_affinity || safari_advanced;
    validate_balanced(input, params_start, params_end, false, offsetter)?;

    if safari
        && params_start != params_end
        && (params_start != name_end
            || input.as_bytes().get(name_end) != Some(&b'(')
            || input.as_bytes().get(params_end - 1) != Some(&b')')
            || matching_closing_parenthesis(input, name_end, params_end, offsetter)?
                != Some(params_end - 1))
    {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            format!("{directive} requires adjacent parenthesized parameters"),
            name_end,
            end,
        ));
    }

    let params = if params_start == params_end {
        None
    } else if safari_affinity {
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
    } else if safari_advanced {
        Some(parse_safari_advanced_parameter(
            input,
            params_start + 1,
            params_end - 1,
            options,
            offsetter,
        )?)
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

fn parse_safari_advanced_parameter(
    input: &str,
    content_start: usize,
    content_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<PreProcessorCommentParams, ParseError> {
    let (start, end) = trimmed_range(input, content_start, content_end);
    if start == end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "safari_advanced requires 'true' or 'false' inside parentheses",
            content_start,
            content_end,
        ));
    }
    let parameter = &input[start..end];
    let semantic = match parameter {
        "true" => true,
        "false" => false,
        _ if parameter.bytes().all(is_directive_name_byte) => {
            return Err(offsetter.error(
                ParseErrorKind::UnsupportedSyntax,
                "safari_advanced parameter is not a supported boolean",
                start,
                end,
            ));
        }
        _ => {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "safari_advanced parameter must be 'true' or 'false'",
                start,
                end,
            ));
        }
    };
    Ok(PreProcessorCommentParams::Boolean(lexeme(
        semantic, parameter, start, end, options, offsetter,
    )?))
}

pub(super) fn parse_config(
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

pub(super) fn parse_config_object_body(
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

pub(super) fn parse_config_properties(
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

pub(super) fn parse_config_key(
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

pub(super) fn parse_config_value(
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

pub(super) fn parse_config_array(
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

pub(super) fn parse_config_string(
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

pub(super) fn skip_config_whitespace(input: &str, cursor: &mut usize, end: usize) {
    while *cursor < end && is_rule_whitespace(input.as_bytes()[*cursor]) {
        *cursor += 1;
    }
}

pub(super) fn scan_config_literal_end(input: &str, start: usize, end: usize) -> usize {
    (start..end)
        .find(|index| {
            is_rule_whitespace(input.as_bytes()[*index])
                || matches!(input.as_bytes()[*index], b',' | b']' | b'}')
        })
        .unwrap_or(end)
}

pub(super) fn is_config_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$')
}

pub(super) fn is_config_identifier_continue(byte: u8) -> bool {
    is_config_identifier_start(byte) || byte.is_ascii_digit()
}

pub(super) fn is_config_number(value: &str) -> bool {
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

pub(super) fn normalize_config_number(value: &str) -> Option<String> {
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

pub(super) fn find_trailing_comment(input: &str, start: usize, end: usize) -> Option<usize> {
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

pub(super) fn is_metadata_candidate(input: &str, start: usize, end: usize) -> bool {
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

pub(super) fn canonical_metadata_header(header: &str) -> Option<&'static str> {
    [
        ("Checksum", "Checksum"),
        ("Description", "Description"),
        ("Diff-Path", "Diff-Path"),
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

pub(super) fn is_config_candidate(input: &str, start: usize, end: usize) -> bool {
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

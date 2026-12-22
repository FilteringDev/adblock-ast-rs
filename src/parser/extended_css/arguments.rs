use crate::errors::ParseError;
use crate::nodes::{
    ExtendedCssArgument, ExtendedCssArgumentValue, ExtendedCssPattern, ExtendedCssPatternKind,
    QuoteKind, Value,
};

use super::ParseContext;
use super::scanner::{PseudoRole, parse_nested_selector_list};

pub(super) fn parse_argument(
    role: PseudoRole,
    input: &str,
    start: usize,
    end: usize,
    base_offset: usize,
    context: &mut ParseContext<'_>,
) -> Result<ExtendedCssArgument, ParseError> {
    let lexical_start = start;
    let lexical_end = end;
    let (start, end) = trim_range(input, start, end);
    context.count_nodes(1)?;
    let value = match role {
        PseudoRole::Operator(Some(kind)) => match kind {
            crate::nodes::ExtendedCssOperatorKind::Has
            | crate::nodes::ExtendedCssOperatorKind::Is
            | crate::nodes::ExtendedCssOperatorKind::Not
            | crate::nodes::ExtendedCssOperatorKind::If
            | crate::nodes::ExtendedCssOperatorKind::IfNot
            | crate::nodes::ExtendedCssOperatorKind::Content
            | crate::nodes::ExtendedCssOperatorKind::Shadow => {
                ExtendedCssArgumentValue::Selector(Box::new(parse_nested_selector_list(
                    &input[start..end],
                    base_offset + start,
                    context,
                )?))
            }
            crate::nodes::ExtendedCssOperatorKind::Upward => {
                if input[start..end].bytes().all(|byte| byte.is_ascii_digit()) {
                    ExtendedCssArgumentValue::Integer(parse_unsigned_integer(
                        input,
                        start,
                        end,
                        base_offset,
                        &context.options().parser,
                        "upward distance is outside the supported integer range",
                    )?)
                } else {
                    ExtendedCssArgumentValue::Selector(Box::new(parse_nested_selector_list(
                        &input[start..end],
                        base_offset + start,
                        context,
                    )?))
                }
            }
            crate::nodes::ExtendedCssOperatorKind::MinTextLength => {
                ExtendedCssArgumentValue::Integer(parse_unsigned_integer(
                    input,
                    start,
                    end,
                    base_offset,
                    &context.options().parser,
                    "minimum text length must be an unsigned integer",
                )?)
            }
            crate::nodes::ExtendedCssOperatorKind::MatchesAttribute
            | crate::nodes::ExtendedCssOperatorKind::MatchesProperty => parse_name_value_argument(
                input,
                start,
                end,
                base_offset,
                &context.options().parser,
            )?,
            crate::nodes::ExtendedCssOperatorKind::MatchesCss
            | crate::nodes::ExtendedCssOperatorKind::MatchesCssBefore
            | crate::nodes::ExtendedCssOperatorKind::MatchesCssAfter => {
                parse_css_property_argument(
                    input,
                    start,
                    end,
                    base_offset,
                    &context.options().parser,
                )?
            }
            crate::nodes::ExtendedCssOperatorKind::Contains
            | crate::nodes::ExtendedCssOperatorKind::MatchesPath => {
                ExtendedCssArgumentValue::Pattern(parse_pattern(
                    input,
                    start,
                    end,
                    base_offset,
                    &context.options().parser,
                )?)
            }
            crate::nodes::ExtendedCssOperatorKind::Properties => {
                ExtendedCssArgumentValue::Pattern(parse_stylesheet_pattern(
                    input,
                    start,
                    end,
                    base_offset,
                    &context.options().parser,
                )?)
            }
            _ => ExtendedCssArgumentValue::Raw(retained_value(
                &input[start..end],
                start,
                end,
                base_offset,
                &context.options().parser,
            )?),
        },
        PseudoRole::Operator(None) => ExtendedCssArgumentValue::Raw(retained_value(
            &input[start..end],
            start,
            end,
            base_offset,
            &context.options().parser,
        )?),
        PseudoRole::Action(kind) => match kind {
            crate::nodes::ExtendedCssActionKind::RemoveAttribute
            | crate::nodes::ExtendedCssActionKind::RemoveClass => {
                ExtendedCssArgumentValue::Pattern(parse_pattern(
                    input,
                    start,
                    end,
                    base_offset,
                    &context.options().parser,
                )?)
            }
            _ => ExtendedCssArgumentValue::Raw(retained_value(
                &input[start..end],
                start,
                end,
                base_offset,
                &context.options().parser,
            )?),
        },
    };

    let mut argument = ExtendedCssArgument::new(value);
    if context.options().parser.include_locations {
        argument.span = Some(source_span(base_offset, start, end)?);
    }
    if context.options().parser.include_raw {
        argument.raw = Some(input[lexical_start..lexical_end].to_owned());
    }
    Ok(argument)
}

fn parse_name_value_argument(
    input: &str,
    start: usize,
    end: usize,
    base_offset: usize,
    options: &crate::parser::ParserOptions,
) -> Result<ExtendedCssArgumentValue, ParseError> {
    let separator = top_level_separator(input, start, end, b'=');
    let Some(separator) = separator else {
        return Ok(ExtendedCssArgumentValue::NameValue {
            name: retained_value(&input[start..end], start, end, base_offset, options)?,
            value: None,
        });
    };
    let (name_start, name_end) = trim_range(input, start, separator);
    let (value_start, value_end) = trim_range(input, separator + 1, end);
    let value = if value_start < value_end {
        let mut argument = ExtendedCssArgument::new(ExtendedCssArgumentValue::Pattern(
            parse_pattern(input, value_start, value_end, base_offset, options)?,
        ));
        if options.include_locations {
            argument.span = Some(source_span(base_offset, value_start, value_end)?);
        }
        if options.include_raw {
            argument.raw = Some(input[value_start..value_end].to_owned());
        }
        Some(Box::new(argument))
    } else {
        None
    };
    Ok(ExtendedCssArgumentValue::NameValue {
        name: retained_value(
            &input[name_start..name_end],
            name_start,
            name_end,
            base_offset,
            options,
        )?,
        value,
    })
}

fn parse_css_property_argument(
    input: &str,
    start: usize,
    end: usize,
    base_offset: usize,
    options: &crate::parser::ParserOptions,
) -> Result<ExtendedCssArgumentValue, ParseError> {
    if top_level_separator(input, start, end, b',').is_some() {
        return Ok(ExtendedCssArgumentValue::Raw(retained_value(
            &input[start..end],
            start,
            end,
            base_offset,
            options,
        )?));
    }
    let separator = top_level_separator(input, start, end, b':');
    let (property_start, property_end, pattern_start, pattern_end) =
        if let Some(separator) = separator {
            let (property_start, property_end) = trim_range(input, start, separator);
            let (pattern_start, pattern_end) = trim_range(input, separator + 1, end);
            (property_start, property_end, pattern_start, pattern_end)
        } else {
            (start, end, start, end)
        };
    Ok(ExtendedCssArgumentValue::CssProperty {
        property: retained_value(
            &input[property_start..property_end],
            property_start,
            property_end,
            base_offset,
            options,
        )?,
        pattern: parse_pattern(input, pattern_start, pattern_end, base_offset, options)?,
    })
}

fn parse_pattern(
    input: &str,
    start: usize,
    end: usize,
    base_offset: usize,
    options: &crate::parser::ParserOptions,
) -> Result<ExtendedCssPattern, ParseError> {
    let raw = &input[start..end];
    let (semantic, quote, value_start, value_end, kind) = if let Some(regex_end) = regex_end(raw) {
        (
            &raw[1..regex_end],
            QuoteKind::Unquoted,
            start + 1,
            start + regex_end,
            ExtendedCssPatternKind::Regex,
        )
    } else if raw.len() >= 2
        && matches!(
            (raw.as_bytes()[0], raw.as_bytes()[raw.len() - 1]),
            (b'\'', b'\'') | (b'"', b'"')
        )
    {
        (
            &raw[1..raw.len() - 1],
            if raw.as_bytes()[0] == b'\'' {
                QuoteKind::Single
            } else {
                QuoteKind::Double
            },
            start + 1,
            start + raw.len() - 1,
            ExtendedCssPatternKind::Literal,
        )
    } else {
        (
            raw,
            QuoteKind::Unquoted,
            start,
            end,
            ExtendedCssPatternKind::Literal,
        )
    };

    let mut pattern = ExtendedCssPattern::new(semantic, kind, quote);
    if options.include_locations {
        pattern.value.span = Some(source_span(base_offset, value_start, value_end)?);
    }
    if options.include_raw {
        pattern.value.raw = Some(input[value_start..value_end].to_owned());
    }
    if kind == ExtendedCssPatternKind::Regex {
        let regex_end = regex_end(raw).expect("regex end checked above");
        let flags_start = start + regex_end + 1;
        if flags_start < end {
            pattern.flags = Some(retained_value(
                &input[flags_start..end],
                flags_start,
                end,
                base_offset,
                options,
            )?);
        }
    }
    Ok(pattern)
}

fn parse_stylesheet_pattern(
    input: &str,
    start: usize,
    end: usize,
    base_offset: usize,
    options: &crate::parser::ParserOptions,
) -> Result<ExtendedCssPattern, ParseError> {
    let raw = &input[start..end];
    if regex_end(raw) == Some(raw.len().saturating_sub(1)) {
        return parse_pattern(input, start, end, base_offset, options);
    }
    let (semantic, quote, value_start, value_end) = if raw.len() >= 2
        && matches!(
            (raw.as_bytes()[0], raw.as_bytes()[raw.len() - 1]),
            (b'\'', b'\'') | (b'"', b'"')
        ) {
        (
            &raw[1..raw.len() - 1],
            if raw.as_bytes()[0] == b'\'' {
                QuoteKind::Single
            } else {
                QuoteKind::Double
            },
            start + 1,
            start + raw.len() - 1,
        )
    } else {
        (raw, QuoteKind::Unquoted, start, end)
    };
    let mut pattern = ExtendedCssPattern::new(
        semantic,
        crate::nodes::ExtendedCssPatternKind::Literal,
        quote,
    );
    if options.include_locations {
        pattern.value.span = Some(source_span(base_offset, value_start, value_end)?);
    }
    if options.include_raw {
        pattern.value.raw = Some(input[value_start..value_end].to_owned());
    }
    Ok(pattern)
}

fn regex_end(input: &str) -> Option<usize> {
    if input.as_bytes().first() != Some(&b'/') {
        return None;
    }
    let mut index = 1;
    let mut in_class = false;
    while index < input.len() {
        let byte = input.as_bytes()[index];
        if is_escaped(input, index) {
            index += 1;
            continue;
        }
        if byte == b'/' && !in_class {
            return Some(index);
        }
        match (in_class, byte) {
            (false, b'[') => in_class = true,
            (true, b']') => in_class = false,
            _ => {}
        }
        index += 1;
    }
    None
}

fn top_level_separator(input: &str, start: usize, end: usize, needle: u8) -> Option<usize> {
    let mut quote = None;
    let mut stack = Vec::new();
    let mut regex = false;
    let mut regex_class = false;
    let bytes = input.as_bytes();
    for (index, &byte) in bytes.iter().enumerate().take(end).skip(start) {
        if is_escaped(input, index) {
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
            continue;
        }
        if regex {
            match (regex_class, byte) {
                (false, b'[') => regex_class = true,
                (true, b']') => regex_class = false,
                (false, b'/') => regex = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'/' if stack.is_empty() && regex_end(&input[index..end]).is_some() => {
                regex = true;
                regex_class = false;
            }
            b'(' | b'[' | b'{' => stack.push(byte),
            b')' | b']' | b'}' => {
                stack.pop();
            }
            value if value == needle && stack.is_empty() => return Some(index),
            _ => {}
        }
    }
    None
}

fn retained_value(
    semantic: &str,
    start: usize,
    end: usize,
    base_offset: usize,
    options: &crate::parser::ParserOptions,
) -> Result<Value<String>, ParseError> {
    let mut value = Value::new(semantic);
    if options.include_locations {
        value = value.with_span(source_span(base_offset, start, end)?);
    }
    if options.include_raw {
        value = value.with_raw(semantic);
    }
    Ok(value)
}

fn parse_unsigned_integer(
    input: &str,
    start: usize,
    end: usize,
    base_offset: usize,
    options: &crate::parser::ParserOptions,
    message: &'static str,
) -> Result<Value<u32>, ParseError> {
    let span = source_span(base_offset, start, end)?;
    let semantic = input[start..end].parse::<u32>().map_err(|_| {
        crate::errors::ParseError::at(crate::errors::ParseErrorKind::InvalidSyntax, message, span)
    })?;
    let mut value = Value::new(semantic);
    if options.include_locations {
        value = value.with_span(span);
    }
    if options.include_raw {
        value = value.with_raw(&input[start..end]);
    }
    Ok(value)
}

fn source_span(
    base_offset: usize,
    start: usize,
    end: usize,
) -> Result<crate::nodes::SourceSpan, ParseError> {
    let start = base_offset.checked_add(start).ok_or_else(|| {
        crate::errors::ParseError::new(
            crate::errors::ParseErrorKind::InvalidConfiguration,
            "source offset overflow",
        )
    })?;
    let end = base_offset.checked_add(end).ok_or_else(|| {
        crate::errors::ParseError::new(
            crate::errors::ParseErrorKind::InvalidConfiguration,
            "source offset overflow",
        )
    })?;
    crate::nodes::SourceSpan::new(start, end).map_err(|_| {
        crate::errors::ParseError::new(
            crate::errors::ParseErrorKind::InvalidConfiguration,
            "invalid parser source span",
        )
    })
}

fn is_escaped(input: &str, position: usize) -> bool {
    input.as_bytes()[..position]
        .iter()
        .rev()
        .take_while(|byte| **byte == b'\\')
        .count()
        % 2
        == 1
}

fn trim_range(input: &str, start: usize, end: usize) -> (usize, usize) {
    let leading = input[start..end]
        .bytes()
        .take_while(u8::is_ascii_whitespace)
        .count();
    let trailing = input[start..end]
        .bytes()
        .rev()
        .take_while(u8::is_ascii_whitespace)
        .count();
    (start + leading, end - trailing)
}

use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AttributeSelector, AttributeSelectorCase, AttributeSelectorOperator, AttributeSelectorValue,
    ComplexSelector, CompoundSelector, PseudoClassArgument, PseudoClassSelector, QuoteKind,
    SelectorCombinator, SelectorList, SimpleSelector, Value,
};
use crate::utils::has_committed_regex_close;

use super::ParserOptions;
use super::scriptlet::Offsetter;

pub(super) fn parse_selector_list(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<SelectorList, ParseError> {
    parse_selector_list_with_context(input, start, end, options, offsetter, false)
}

pub(super) fn parse_relative_selector_list(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<SelectorList, ParseError> {
    parse_selector_list_with_context(input, start, end, options, offsetter, true)
}

fn parse_selector_list_with_context(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
    allow_relative: bool,
) -> Result<SelectorList, ParseError> {
    let list_start = start;
    let mut index = skip_whitespace(input, start, end);
    let mut children = Vec::new();
    while index < end {
        let (selector, selector_end) =
            parse_complex_selector(input, index, end, options, offsetter, allow_relative)?;
        children.push(selector);
        index = skip_whitespace(input, selector_end, end);
        if index == end {
            break;
        }
        if input.as_bytes()[index] != b',' {
            return Err(offsetter.error(
                ParseErrorKind::UnexpectedToken,
                "expected a comma or the end of the selector list",
                index,
                index + 1,
            ));
        }
        index = skip_whitespace(input, index + 1, end);
        if index == end || input.as_bytes()[index] == b',' {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "selector list branches cannot be empty",
                index,
                index,
            ));
        }
    }
    if children.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "selector list cannot be empty",
            list_start,
            end,
        ));
    }
    let mut list = SelectorList::new(children);
    if options.include_locations {
        list = list.with_span(offsetter.span(list_start, end)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[list_start..end]);
    }
    Ok(list)
}

fn parse_complex_selector(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
    allow_relative: bool,
) -> Result<(ComplexSelector, usize), ParseError> {
    let mut compounds = Vec::new();
    let mut combinators = Vec::new();
    let mut index = start;
    let mut complex_end;
    let leading_combinator = if allow_relative
        && matches!(
            input.as_bytes().get(start),
            Some(b'>') | Some(b'+') | Some(b'~')
        ) {
        let (combinator, combinator_end) =
            parse_explicit_combinator(input, start, options, offsetter)?;
        index = skip_whitespace(input, combinator_end, end);
        Some(combinator)
    } else {
        None
    };

    loop {
        if index >= end || matches!(input.as_bytes()[index], b',' | b'>' | b'+' | b'~') {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "expected a compound selector",
                index,
                index,
            ));
        }
        let (compound, compound_end) =
            parse_compound_selector(input, index, end, options, offsetter)?;
        complex_end = compound_end;
        compounds.push(compound);
        index = compound_end;

        let whitespace_start = index;
        let after_whitespace = skip_whitespace(input, index, end);
        let has_whitespace = after_whitespace != index;
        if after_whitespace == end || input.as_bytes()[after_whitespace] == b',' {
            index = after_whitespace;
            break;
        }

        let (combinator, combinator_start, combinator_end) =
            match input.as_bytes()[after_whitespace] {
                b'>' | b'+' | b'~' => {
                    let (combinator, combinator_end) =
                        parse_explicit_combinator(input, after_whitespace, options, offsetter)?;
                    (combinator.value, after_whitespace, combinator_end)
                }
                _ if has_whitespace => (
                    SelectorCombinator::Descendant,
                    whitespace_start,
                    after_whitespace,
                ),
                _ => {
                    return Err(offsetter.error(
                        ParseErrorKind::UnexpectedToken,
                        "expected a selector combinator",
                        after_whitespace,
                        after_whitespace + 1,
                    ));
                }
            };
        let mut value = Value::new(combinator);
        if options.include_raw {
            value = value.with_raw(&input[combinator_start..combinator_end]);
        }
        if options.include_locations {
            value = value.with_span(offsetter.span(combinator_start, combinator_end)?);
        }
        combinators.push(value);

        index = skip_whitespace(input, combinator_end, end);
        if index >= end
            || matches!(
                input.as_bytes()[index],
                b',' | b'>' | b'+' | b'~' | b')' | b']'
            )
        {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "selector combinator must be followed by a compound selector",
                index,
                index,
            ));
        }
    }

    let mut selector = ComplexSelector::new(compounds, combinators);
    selector.leading_combinator = leading_combinator;
    if options.include_locations {
        selector = selector.with_span(offsetter.span(start, complex_end)?);
    }

    fn parse_explicit_combinator(
        input: &str,
        start: usize,
        options: &ParserOptions,
        offsetter: Offsetter,
    ) -> Result<(Value<SelectorCombinator>, usize), ParseError> {
        let combinator = match input.as_bytes()[start] {
            b'>' => SelectorCombinator::Child,
            b'+' => SelectorCombinator::AdjacentSibling,
            b'~' => SelectorCombinator::GeneralSibling,
            _ => {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidConfiguration,
                    "explicit selector combinator disappeared during parsing",
                    start,
                    start,
                ));
            }
        };
        let end = start + 1;
        let mut value = Value::new(combinator);
        if options.include_raw {
            value = value.with_raw(&input[start..end]);
        }
        if options.include_locations {
            value = value.with_span(offsetter.span(start, end)?);
        }
        Ok((value, end))
    }
    if options.include_raw {
        selector = selector.with_raw(&input[start..complex_end]);
    }
    Ok((selector, index))
}

fn parse_compound_selector(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<(CompoundSelector, usize), ParseError> {
    let mut children = Vec::new();
    let mut index = start;
    let mut saw_type = false;

    while index < end {
        let byte = input.as_bytes()[index];
        if is_whitespace(byte) || matches!(byte, b',' | b'>' | b'+' | b'~' | b')' | b']') {
            break;
        }
        let selector_start = index;
        let simple = match byte {
            b'*' => {
                if saw_type || !children.is_empty() {
                    return Err(offsetter.error(
                        ParseErrorKind::InvalidSyntax,
                        "a type or universal selector must start its compound",
                        index,
                        index + 1,
                    ));
                }
                saw_type = true;
                index += 1;
                SimpleSelector::Universal {
                    span: optional_span(options, offsetter, selector_start, index)?,
                    raw: optional_raw(options, input, selector_start, index),
                }
            }
            b'.' | b'#' => {
                let (name, name_end) = parse_identifier(
                    input,
                    selector_start + 1,
                    end,
                    offsetter,
                    "class or ID selector name cannot be empty",
                )?;
                index = name_end;
                let value = semantic_identifier_value(
                    name,
                    input,
                    selector_start,
                    name_end,
                    options,
                    offsetter,
                )?;
                if byte == b'.' {
                    SimpleSelector::Class(value)
                } else {
                    SimpleSelector::Id(value)
                }
            }
            b'[' => {
                let (attribute, attribute_end) =
                    parse_attribute_selector(input, selector_start, end, options, offsetter)?;
                index = attribute_end;
                SimpleSelector::Attribute(attribute)
            }
            b':' => {
                let (pseudo, pseudo_end) =
                    parse_pseudo_class(input, selector_start, end, options, offsetter)?;
                index = pseudo_end;
                SimpleSelector::PseudoClass(pseudo)
            }
            _ if is_identifier_start(input, index) => {
                if saw_type || !children.is_empty() {
                    return Err(offsetter.error(
                        ParseErrorKind::InvalidSyntax,
                        "a type selector must start its compound",
                        index,
                        index + 1,
                    ));
                }
                saw_type = true;
                let (name, name_end) = parse_identifier(
                    input,
                    selector_start,
                    end,
                    offsetter,
                    "type selector name cannot be empty",
                )?;
                index = name_end;
                SimpleSelector::Type(semantic_identifier_value(
                    name,
                    input,
                    selector_start,
                    name_end,
                    options,
                    offsetter,
                )?)
            }
            _ => {
                return Err(offsetter.error(
                    ParseErrorKind::UnexpectedToken,
                    "invalid token in compound selector",
                    index,
                    index + 1,
                ));
            }
        };
        children.push(simple);
    }
    if children.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "compound selector cannot be empty",
            start,
            start,
        ));
    }

    let mut compound = CompoundSelector::new(children);
    if options.include_locations {
        compound = compound.with_span(offsetter.span(start, index)?);
    }
    if options.include_raw {
        compound = compound.with_raw(&input[start..index]);
    }
    Ok((compound, index))
}

fn parse_attribute_selector(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<(AttributeSelector, usize), ParseError> {
    let mut index = skip_whitespace(input, start + 1, end);
    let name_start = index;
    let (name, name_end) = parse_identifier(
        input,
        index,
        end,
        offsetter,
        "attribute selector name cannot be empty",
    )?;
    index = skip_whitespace(input, name_end, end);
    if index >= end {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "attribute selector is missing its closing ']'",
            start,
            end,
        ));
    }
    let name_value =
        semantic_identifier_value(name, input, name_start, name_end, options, offsetter)?;
    let mut attribute = AttributeSelector::new(name_value.value.clone());
    attribute.name = name_value;

    if input.as_bytes()[index] == b']' {
        index += 1;
        return finish_attribute(attribute, input, start, index, options, offsetter);
    }

    let (operator, operator_end) = parse_attribute_operator(input, index, end, offsetter)?;
    let mut operator = Value::new(operator);
    if options.include_raw {
        operator = operator.with_raw(&input[index..operator_end]);
    }
    if options.include_locations {
        operator = operator.with_span(offsetter.span(index, operator_end)?);
    }
    attribute.operator = Some(operator);
    index = skip_whitespace(input, operator_end, end);
    if index >= end || input.as_bytes()[index] == b']' {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "attribute selector operator requires a value",
            index,
            index,
        ));
    }

    let (attribute_value, value_end) =
        parse_attribute_value(input, index, end, options, offsetter)?;
    attribute.value = Some(attribute_value);
    let before_space = value_end;
    index = skip_whitespace(input, value_end, end);
    if index < end && index != before_space && input.as_bytes()[index] != b']' {
        let flag_start = index;
        let (flag_name, flag_end) = parse_identifier(
            input,
            flag_start,
            end,
            offsetter,
            "attribute selector case flag cannot be empty",
        )?;
        let decoded_flag = decode_css_escapes(flag_name);
        let flag = if decoded_flag.eq_ignore_ascii_case("i") {
            AttributeSelectorCase::Insensitive
        } else if decoded_flag.eq_ignore_ascii_case("s") {
            AttributeSelectorCase::Sensitive
        } else {
            return Err(offsetter.error(
                ParseErrorKind::UnexpectedToken,
                "attribute selector has an invalid case flag",
                flag_start,
                flag_end,
            ));
        };
        index = flag_end;
        let mut case = Value::new(flag);
        if options.include_raw {
            case = case.with_raw(&input[flag_start..flag_end]);
        }
        if options.include_locations {
            case = case.with_span(offsetter.span(flag_start, flag_end)?);
        }
        attribute.case = Some(case);
        index = skip_whitespace(input, index, end);
    }
    if index >= end || input.as_bytes()[index] != b']' {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "attribute selector is missing its closing ']'",
            index.min(end),
            end,
        ));
    }
    finish_attribute(attribute, input, start, index + 1, options, offsetter)
}

fn finish_attribute(
    mut attribute: AttributeSelector,
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<(AttributeSelector, usize), ParseError> {
    if options.include_locations {
        attribute.span = Some(offsetter.span(start, end)?);
    }
    if options.include_raw {
        attribute.raw = Some(input[start..end].to_owned());
    }
    Ok((attribute, end))
}

fn parse_attribute_operator(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<(AttributeSelectorOperator, usize), ParseError> {
    let bytes = input.as_bytes();
    let (operator, length) = if bytes[start..end].starts_with(b"~=") {
        (AttributeSelectorOperator::Includes, 2)
    } else if bytes[start..end].starts_with(b"|=") {
        (AttributeSelectorOperator::DashMatch, 2)
    } else if bytes[start..end].starts_with(b"^=") {
        (AttributeSelectorOperator::Prefix, 2)
    } else if bytes[start..end].starts_with(b"$=") {
        (AttributeSelectorOperator::Suffix, 2)
    } else if bytes[start..end].starts_with(b"*=") {
        (AttributeSelectorOperator::Substring, 2)
    } else if bytes[start] == b'=' {
        (AttributeSelectorOperator::Equals, 1)
    } else {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "invalid attribute selector operator",
            start,
            (start + 1).min(end),
        ));
    };
    Ok((operator, start + length))
}

fn parse_attribute_value(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<(AttributeSelectorValue, usize), ParseError> {
    let quote_byte = input.as_bytes()[start];
    if matches!(quote_byte, b'\'' | b'"') {
        let close = matching_quote(input, start, end, quote_byte, offsetter)?;
        let mut value = Value::new(decode_css_escapes(&input[start + 1..close]));
        if options.include_raw {
            value = value.with_raw(&input[start..close + 1]);
        }
        if options.include_locations {
            value = value.with_span(offsetter.span(start, close + 1)?);
        }
        return Ok((
            AttributeSelectorValue {
                value,
                quote: if quote_byte == b'\'' {
                    QuoteKind::Single
                } else {
                    QuoteKind::Double
                },
            },
            close + 1,
        ));
    }
    let (name, name_end) = parse_identifier(
        input,
        start,
        end,
        offsetter,
        "attribute selector value cannot be empty",
    )?;
    let value = semantic_identifier_value(name, input, start, name_end, options, offsetter)?;
    Ok((
        AttributeSelectorValue {
            value,
            quote: QuoteKind::Unquoted,
        },
        name_end,
    ))
}

fn parse_pseudo_class(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<(PseudoClassSelector, usize), ParseError> {
    if input.as_bytes().get(start + 1) == Some(&b':') {
        return Err(offsetter.error(
            ParseErrorKind::UnsupportedSyntax,
            "pseudo-elements are not supported in HTML-filtering selectors",
            start,
            (start + 2).min(end),
        ));
    }
    let name_start = start + 1;
    let (name, name_end) = parse_identifier(
        input,
        name_start,
        end,
        offsetter,
        "pseudo-class name cannot be empty",
    )?;
    let name_value =
        semantic_identifier_value(name, input, name_start, name_end, options, offsetter)?;
    let mut pseudo = PseudoClassSelector::new(name_value.value.clone());
    pseudo.name = name_value;
    let selector_argument = matches!(
        pseudo.name.value.to_ascii_lowercase().as_str(),
        "not" | "has" | "is" | "where" | "matches"
    );
    let mut index = name_end;
    if index < end && input.as_bytes()[index] == b'(' {
        let close = matching_delimiter(input, index, end, offsetter)?;
        let argument_start = index + 1;
        let argument_end = close;
        if argument_start == argument_end
            || input.as_bytes()[argument_start..argument_end]
                .iter()
                .all(|byte| is_whitespace(*byte))
        {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "functional pseudo-class argument cannot be empty",
                argument_start,
                argument_end,
            ));
        }
        let argument = if selector_argument {
            PseudoClassArgument::SelectorList(Box::new(parse_selector_list_with_context(
                input,
                argument_start,
                argument_end,
                options,
                offsetter,
                pseudo.name.value.eq_ignore_ascii_case("has"),
            )?))
        } else {
            PseudoClassArgument::Raw(semantic_value(
                &input[argument_start..argument_end],
                input,
                argument_start,
                argument_end,
                options,
                offsetter,
            )?)
        };
        pseudo.argument = Some(argument);
        index = close + 1;
    } else if selector_argument {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "selector-taking pseudo-class requires an argument",
            name_end,
            name_end,
        ));
    }
    if options.include_locations {
        pseudo.span = Some(offsetter.span(start, index)?);
    }
    if options.include_raw {
        pseudo.raw = Some(input[start..index].to_owned());
    }
    Ok((pseudo, index))
}

fn matching_delimiter(
    input: &str,
    open: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    let bytes = input.as_bytes();
    let mut stack = vec![b')'];
    let mut quote = None;
    let mut regex = false;
    let mut regex_class = false;
    let mut index = open + 1;
    while index < end {
        let byte = bytes[index];
        if byte == 0 {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "NUL is not valid in a functional pseudo-class",
                index,
                index + 1,
            ));
        }
        if matches!(byte, b'\r' | b'\n' | b'\x0c') {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "line breaks are not valid inside functional pseudo-classes",
                index,
                index + 1,
            ));
        }
        if byte == b'\\' {
            index = skip_escape(input, index, end, offsetter)?;
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
            index += 1;
            continue;
        }
        if regex {
            match (regex_class, byte) {
                (false, b'[') => regex_class = true,
                (true, b']') => regex_class = false,
                (false, b'/') => regex = false,
                _ => {}
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        match byte {
            b'/' if input.as_bytes()[open + 1..index]
                .iter()
                .rfind(|byte| !byte.is_ascii_whitespace())
                .is_none_or(|byte| matches!(*byte, b'(' | b',' | b'=' | b':'))
                && has_committed_regex_close(input, index + 1, end) =>
            {
                regex = true;
                regex_class = false;
            }
            b'(' => stack.push(b')'),
            b'[' => stack.push(b']'),
            b'{' => stack.push(b'}'),
            b')' | b']' | b'}' => {
                if stack.last() != Some(&byte) {
                    return Err(offsetter.error(
                        ParseErrorKind::UnbalancedDelimiter,
                        "mismatched delimiter in pseudo-class argument",
                        index,
                        index + 1,
                    ));
                }
                stack.pop();
                if stack.is_empty() {
                    return Ok(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    if quote.is_some() {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "unterminated string in pseudo-class argument",
            open,
            end,
        ));
    }
    Err(offsetter.error(
        ParseErrorKind::UnbalancedDelimiter,
        "pseudo-class is missing its closing ')'",
        open,
        end,
    ))
}

fn matching_quote(
    input: &str,
    start: usize,
    end: usize,
    quote: u8,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    let mut index = start + 1;
    while index < end {
        match input.as_bytes()[index] {
            b'\\' => index = skip_escape(input, index, end, offsetter)?,
            byte if byte == quote => return Ok(index),
            0 => {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "NUL is not valid inside selector strings",
                    index,
                    index + 1,
                ));
            }
            b'\r' | b'\n' | b'\x0c' => {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "line breaks are not valid inside selector strings",
                    index,
                    index + 1,
                ));
            }
            _ => index += input[index..].chars().next().map_or(1, char::len_utf8),
        }
    }
    Err(offsetter.error(
        ParseErrorKind::UnbalancedDelimiter,
        "unterminated string in attribute selector",
        start,
        end,
    ))
}

fn parse_identifier<'a>(
    input: &'a str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
    empty_message: &'static str,
) -> Result<(&'a str, usize), ParseError> {
    if start >= end || !is_identifier_start(input, start) {
        return Err(offsetter.error(ParseErrorKind::ExpectedToken, empty_message, start, start));
    }
    let mut index = start;
    while index < end {
        if input.as_bytes()[index] == b'\\' {
            index = skip_escape(input, index, end, offsetter)?;
        } else if is_identifier_continue(input, index) {
            index += input[index..].chars().next().map_or(1, char::len_utf8);
        } else {
            break;
        }
    }
    if index == start || &input[start..index] == "-" {
        return Err(offsetter.error(ParseErrorKind::ExpectedToken, empty_message, start, index));
    }
    Ok((&input[start..index], index))
}

fn is_identifier_start(input: &str, index: usize) -> bool {
    match input.as_bytes()[index] {
        b'-' => input
            .as_bytes()
            .get(index + 1)
            .is_some_and(|next| *next == b'-' || *next == b'\\' || is_identifier_start_byte(*next)),
        byte => is_identifier_start_byte(byte),
    }
}

const fn is_identifier_start_byte(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'\\') || byte >= 0x80
}

fn is_identifier_continue(input: &str, index: usize) -> bool {
    is_identifier_continue_byte(input.as_bytes()[index])
}

fn is_identifier_continue_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') || byte >= 0x80
}

fn skip_escape(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    if start + 1 >= end {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "escape sequence is incomplete",
            start,
            end,
        ));
    }
    let mut index = start + 1;
    if input.as_bytes()[index] == 0 {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "NUL is not valid in a selector escape",
            index,
            index + 1,
        ));
    }
    if input.as_bytes()[index].is_ascii_hexdigit() {
        let mut digits = 0;
        while index < end && digits < 6 && input.as_bytes()[index].is_ascii_hexdigit() {
            index += 1;
            digits += 1;
        }
        if index < end && is_whitespace(input.as_bytes()[index]) {
            index += 1;
        }
        Ok(index)
    } else {
        if matches!(input.as_bytes()[index], b'\r' | b'\n' | b'\x0c') {
            return Err(offsetter.error(
                ParseErrorKind::UnexpectedToken,
                "line continuation is not valid in a selector escape",
                start,
                index + 1,
            ));
        }
        Ok(index + input[index..].chars().next().map_or(1, char::len_utf8))
    }
}

fn semantic_value(
    semantic: impl Into<String>,
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Value<String>, ParseError> {
    let mut value = Value::new(semantic);
    if options.include_raw {
        value = value.with_raw(&input[start..end]);
    }
    if options.include_locations {
        value = value.with_span(offsetter.span(start, end)?);
    }
    Ok(value)
}

fn semantic_identifier_value(
    semantic: &str,
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Value<String>, ParseError> {
    semantic_value(
        decode_css_escapes(semantic),
        input,
        start,
        end,
        options,
        offsetter,
    )
}

fn decode_css_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'\\' {
            let character = input[index..]
                .chars()
                .next()
                .expect("index is always on a UTF-8 boundary");
            output.push(if character == '\0' {
                '\u{fffd}'
            } else {
                character
            });
            index += character.len_utf8();
            continue;
        }

        index += 1;
        if bytes[index].is_ascii_hexdigit() {
            let mut code_point = 0_u32;
            let mut digits = 0;
            while index < bytes.len() && digits < 6 && bytes[index].is_ascii_hexdigit() {
                code_point = (code_point << 4) | u32::from(hex_value(bytes[index]));
                index += 1;
                digits += 1;
            }
            if index < bytes.len() && is_whitespace(bytes[index]) {
                index += 1;
            }
            output.push(if code_point == 0 {
                '\u{fffd}'
            } else {
                char::from_u32(code_point).unwrap_or('\u{fffd}')
            });
        } else {
            let character = input[index..]
                .chars()
                .next()
                .expect("validated escape has a complete UTF-8 character");
            output.push(if character == '\0' {
                '\u{fffd}'
            } else {
                character
            });
            index += character.len_utf8();
        }
    }
    output
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => unreachable!("hex_value is called only for ASCII hexadecimal bytes"),
    }
}

fn optional_raw(options: &ParserOptions, input: &str, start: usize, end: usize) -> Option<String> {
    options.include_raw.then(|| input[start..end].to_owned())
}

fn optional_span(
    options: &ParserOptions,
    offsetter: Offsetter,
    start: usize,
    end: usize,
) -> Result<Option<crate::nodes::SourceSpan>, ParseError> {
    if options.include_locations {
        offsetter.span(start, end).map(Some)
    } else {
        Ok(None)
    }
}

fn skip_whitespace(input: &str, start: usize, end: usize) -> usize {
    input.as_bytes()[start..end]
        .iter()
        .position(|byte| !is_whitespace(*byte))
        .map_or(end, |offset| start + offset)
}

const fn is_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
}

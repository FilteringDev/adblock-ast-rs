use crate::errors::{GenerationError, GenerationErrorKind};
use crate::nodes::{
    AttributeSelector, AttributeSelectorOperator, ComplexSelector, CompoundSelector,
    PseudoClassArgument, PseudoClassSelector, QuoteKind, SelectorCombinator, SelectorList,
    SimpleSelector, SourceSpan,
};
use crate::utils::has_committed_regex_close;

pub(crate) fn generate_selector_list(list: &SelectorList) -> Result<String, GenerationError> {
    generate_selector_list_with_context(list, false)
}

pub(crate) fn generate_relative_selector_list(
    list: &SelectorList,
) -> Result<String, GenerationError> {
    generate_selector_list_with_context(list, true)
}

fn generate_selector_list_with_context(
    list: &SelectorList,
    allow_relative: bool,
) -> Result<String, GenerationError> {
    if list.children.is_empty() {
        return Err(error("selector list cannot be empty", list.span));
    }
    let mut output = String::new();
    for (index, selector) in list.children.iter().enumerate() {
        if index > 0 {
            output.push_str(", ");
        }
        output.push_str(&generate_complex_selector(selector, allow_relative)?);
    }
    Ok(output)
}

fn generate_complex_selector(
    selector: &ComplexSelector,
    allow_relative: bool,
) -> Result<String, GenerationError> {
    if selector.compounds.is_empty() {
        return Err(error(
            "complex selector must contain a compound",
            selector.span,
        ));
    }
    if selector.compounds.len() != selector.combinators.len() + 1 {
        return Err(error(
            "complex selector must contain one more compound than combinator",
            selector.span,
        ));
    }

    let mut output = String::new();
    if let Some(combinator) = &selector.leading_combinator {
        if !allow_relative {
            return Err(error(
                "leading combinators are valid only in relative selector arguments",
                combinator.span.or(selector.span),
            ));
        }
        output.push_str(match combinator.value {
            SelectorCombinator::Descendant => {
                return Err(error(
                    "a relative selector cannot begin with a descendant combinator",
                    combinator.span.or(selector.span),
                ));
            }
            SelectorCombinator::Child => "> ",
            SelectorCombinator::AdjacentSibling => "+ ",
            SelectorCombinator::GeneralSibling => "~ ",
        });
    }
    output.push_str(&generate_compound_selector(&selector.compounds[0])?);
    for (combinator, compound) in selector
        .combinators
        .iter()
        .zip(selector.compounds.iter().skip(1))
    {
        match combinator.value {
            SelectorCombinator::Descendant => output.push(' '),
            SelectorCombinator::Child => output.push_str(" > "),
            SelectorCombinator::AdjacentSibling => output.push_str(" + "),
            SelectorCombinator::GeneralSibling => output.push_str(" ~ "),
        }
        output.push_str(&generate_compound_selector(compound)?);
    }
    Ok(output)
}

fn generate_compound_selector(selector: &CompoundSelector) -> Result<String, GenerationError> {
    if selector.children.is_empty() {
        return Err(error("compound selector cannot be empty", selector.span));
    }
    let mut output = String::new();
    for (index, simple) in selector.children.iter().enumerate() {
        if index > 0
            && matches!(
                simple,
                SimpleSelector::Type(_) | SimpleSelector::Universal { .. }
            )
        {
            return Err(error(
                "type and universal selectors must be the first simple selector",
                simple.span().or(selector.span),
            ));
        }
        output.push_str(&generate_simple_selector(simple)?);
    }
    Ok(output)
}

fn generate_simple_selector(selector: &SimpleSelector) -> Result<String, GenerationError> {
    match selector {
        SimpleSelector::Type(value) => {
            generate_identifier(&value.value, "type selector", value.span)
        }
        SimpleSelector::Universal { .. } => Ok("*".to_owned()),
        SimpleSelector::Id(value) => Ok(format!(
            "#{}",
            generate_identifier(&value.value, "ID selector", value.span)?
        )),
        SimpleSelector::Class(value) => Ok(format!(
            ".{}",
            generate_identifier(&value.value, "class selector", value.span)?
        )),
        SimpleSelector::Attribute(attribute) => generate_attribute_selector(attribute),
        SimpleSelector::PseudoClass(pseudo) => generate_pseudo_class(pseudo),
    }
}

fn generate_attribute_selector(attribute: &AttributeSelector) -> Result<String, GenerationError> {
    let name = generate_identifier(&attribute.name.value, "attribute name", attribute.name.span)?;
    let Some(operator) = &attribute.operator else {
        if attribute.value.is_some() || attribute.case.is_some() {
            return Err(error(
                "attribute presence selectors cannot contain a value or case flag",
                attribute.span,
            ));
        }
        return Ok(format!("[{name}]"));
    };
    let Some(value) = &attribute.value else {
        return Err(error(
            "attribute selector operator requires a value",
            attribute.span,
        ));
    };
    let operator = match operator.value {
        AttributeSelectorOperator::Equals => "=",
        AttributeSelectorOperator::Includes => "~=",
        AttributeSelectorOperator::DashMatch => "|=",
        AttributeSelectorOperator::Prefix => "^=",
        AttributeSelectorOperator::Suffix => "$=",
        AttributeSelectorOperator::Substring => "*=",
    };
    let rendered_value = match value.quote {
        QuoteKind::Unquoted => generate_identifier(
            &value.value.value,
            "unquoted attribute value",
            value.value.span,
        )?,
        QuoteKind::Single => generate_quoted_string(&value.value.value, '\'', value.value.span)?,
        QuoteKind::Double => generate_quoted_string(&value.value.value, '"', value.value.span)?,
        QuoteKind::Backtick => {
            return Err(error(
                "backticks are not valid attribute-selector quotes",
                value.value.span.or(attribute.span),
            ));
        }
    };
    let mut output = format!("[{name}{operator}{rendered_value}");
    if let Some(case) = &attribute.case {
        output.push(' ');
        output.push(match case.value {
            crate::nodes::AttributeSelectorCase::Insensitive => 'i',
            crate::nodes::AttributeSelectorCase::Sensitive => 's',
        });
    }
    output.push(']');
    Ok(output)
}

fn generate_pseudo_class(pseudo: &PseudoClassSelector) -> Result<String, GenerationError> {
    let name = generate_identifier(&pseudo.name.value, "pseudo-class name", pseudo.name.span)?;
    let selector_argument = matches!(
        pseudo.name.value.to_ascii_lowercase().as_str(),
        "not" | "has" | "is" | "where" | "matches"
    );
    let mut output = format!(":{name}");
    match &pseudo.argument {
        None => {
            if selector_argument {
                return Err(error(
                    "selector-taking pseudo-class requires an argument",
                    pseudo.span.or(pseudo.name.span),
                ));
            }
        }
        Some(PseudoClassArgument::SelectorList(list)) => {
            if !selector_argument {
                return Err(error(
                    "structured selector arguments are incompatible with this pseudo-class",
                    list.span.or(pseudo.span),
                ));
            }
            output.push('(');
            output.push_str(&generate_selector_list_with_context(
                list,
                pseudo.name.value.eq_ignore_ascii_case("has"),
            )?);
            output.push(')');
        }
        Some(PseudoClassArgument::Raw(value)) => {
            if selector_argument {
                return Err(error(
                    "selector-taking pseudo-class requires a structured selector list",
                    value.span.or(pseudo.span),
                ));
            }
            if value.value.bytes().all(is_selector_whitespace) {
                return Err(error(
                    "functional pseudo-class argument cannot be empty",
                    value.span.or(pseudo.span),
                ));
            }
            validate_balanced_argument(&value.value, value.span.or(pseudo.span))?;
            output.push('(');
            output.push_str(&value.value);
            output.push(')');
        }
    }
    Ok(output)
}

fn generate_identifier(
    value: &str,
    description: &str,
    span: Option<SourceSpan>,
) -> Result<String, GenerationError> {
    if value.is_empty() {
        return Err(error(format!("{description} cannot be empty"), span));
    }

    let mut output = String::with_capacity(value.len());
    let mut characters = value.chars().peekable();
    let mut first = true;
    while let Some(character) = characters.next() {
        if character == '\0' {
            return Err(error(format!("{description} cannot contain NUL"), span));
        }
        let valid_raw = if first {
            is_identifier_start_character(character)
                || (character == '-'
                    && characters
                        .peek()
                        .is_some_and(|next| *next == '-' || is_identifier_start_character(*next)))
        } else {
            is_identifier_continue_character(character)
        };
        if valid_raw {
            output.push(character);
        } else {
            output.push_str(&format!("\\{:X} ", character as u32));
        }
        first = false;
    }
    Ok(output)
}

fn is_identifier_start_character(character: char) -> bool {
    character.is_ascii_alphabetic() || matches!(character, '_') || !character.is_ascii()
}

fn is_identifier_continue_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '_' | '-') || !character.is_ascii()
}

fn generate_quoted_string(
    value: &str,
    quote: char,
    span: Option<SourceSpan>,
) -> Result<String, GenerationError> {
    let mut output = String::with_capacity(value.len() + 2);
    output.push(quote);
    for character in value.chars() {
        if character == '\0' {
            return Err(error("attribute string cannot contain NUL", span));
        }
        if character == quote || character == '\\' {
            output.push('\\');
            output.push(character);
        } else if character.is_ascii_control() {
            output.push_str(&format!("\\{:X} ", character as u32));
        } else {
            output.push(character);
        }
    }
    output.push(quote);
    Ok(output)
}

fn escape_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start + 1;
    if index >= bytes.len() || matches!(bytes[index], 0 | b'\r' | b'\n' | b'\x0c') {
        return None;
    }
    if bytes[index].is_ascii_hexdigit() {
        let mut digits = 0;
        while index < bytes.len() && digits < 6 && bytes[index].is_ascii_hexdigit() {
            index += 1;
            digits += 1;
        }
        if index < bytes.len() && matches!(bytes[index], b' ' | b'\t' | b'\r' | b'\n' | b'\x0c') {
            index += 1;
        }
        Some(index)
    } else if bytes[index] >= 0x80 {
        let character = std::str::from_utf8(&bytes[index..]).ok()?.chars().next()?;
        Some(index + character.len_utf8())
    } else {
        Some(index + 1)
    }
}

fn validate_balanced_argument(
    value: &str,
    span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    let bytes = value.as_bytes();
    let mut delimiters = Vec::new();
    let mut quote = None;
    let mut regex = false;
    let mut regex_class = false;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == 0 {
            return Err(error("pseudo-class argument cannot contain NUL", span));
        }
        if byte == b'\\' {
            let Some(next) = escape_end(bytes, index) else {
                return Err(error(
                    "pseudo-class argument contains an invalid escape",
                    span,
                ));
            };
            index = next;
            continue;
        }
        if matches!(byte, b'\r' | b'\n' | b'\x0c') {
            return Err(error(
                "pseudo-class argument cannot contain a line break",
                span,
            ));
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
            b'/' if bytes[..index]
                .iter()
                .rfind(|byte| !byte.is_ascii_whitespace())
                .is_none_or(|byte| matches!(*byte, b'(' | b',' | b'=' | b':'))
                && has_committed_regex_close(value, index + 1, value.len()) =>
            {
                regex = true;
                regex_class = false;
            }
            b'(' => delimiters.push(b')'),
            b'[' => delimiters.push(b']'),
            b'{' => delimiters.push(b'}'),
            b')' | b']' | b'}' if delimiters.pop() != Some(byte) => {
                return Err(error(
                    "pseudo-class argument has mismatched delimiters",
                    span,
                ));
            }
            b')' | b']' | b'}' => {}
            _ => {}
        }
        index += 1;
    }
    if quote.is_some() || !delimiters.is_empty() {
        return Err(error(
            "pseudo-class argument has unclosed delimiters or strings",
            span,
        ));
    }
    Ok(())
}

fn error(message: impl Into<String>, span: Option<SourceSpan>) -> GenerationError {
    match span {
        Some(span) => GenerationError::at(GenerationErrorKind::InvalidConfiguration, message, span),
        None => GenerationError::new(GenerationErrorKind::InvalidConfiguration, message),
    }
}

const fn is_selector_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
}

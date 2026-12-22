use crate::errors::{GenerationError, GenerationErrorKind};
use crate::nodes::{
    CssInjectionRule, CssInjectionRuleBody, ElementHidingRule, ElementHidingRuleBody,
    ExtendedCssActionKind, ExtendedCssArgument, ExtendedCssArgumentValue, ExtendedCssPattern,
    ExtendedCssPatternKind, ExtendedCssRule, ExtendedCssSelector, ExtendedCssSelectorComponent,
    ExtendedCssSelectorList, QuoteKind, SourceSpan, Value,
};

use super::cosmetic::{generate_css_rule, generate_element_rule};
use super::selector::{
    generate_relative_selector_list, generate_selector_list as generate_native_selector_list,
};

/// Stable source-to-text serializer for structured extended-CSS rules.
#[derive(Copy, Clone, Debug, Default)]
pub struct ExtendedCssGenerator;

impl ExtendedCssGenerator {
    /// Generates one complete extended-CSS cosmetic rule.
    ///
    /// Existing raw cosmetic ASTs are not consulted. The semantic extended-CSS
    /// values are authoritative, while retained source fields only supply
    /// diagnostics and round-trip context.
    ///
    /// # Errors
    ///
    /// Returns a typed error for invalid component order, an empty selector,
    /// inconsistent action/declaration state, malformed pattern text, or a
    /// separator incompatible with the rule syntax.
    pub fn generate(&self, rule: &ExtendedCssRule) -> Result<String, GenerationError> {
        generate_extended_css_rule(rule)
    }

    /// Generates only an extended selector list.
    ///
    /// # Errors
    ///
    /// Returns a typed error for malformed selector/model values.
    pub fn generate_selector_list(
        &self,
        selector: &ExtendedCssSelectorList,
    ) -> Result<String, GenerationError> {
        reject_nested_action(selector)?;
        generate_extended_selector_list(selector, false, false)
    }
}

/// Generates one complete extended-CSS cosmetic rule.
///
/// # Errors
///
/// Returns the same typed errors as [`ExtendedCssGenerator::generate`].
pub fn generate_extended_css_rule(rule: &ExtendedCssRule) -> Result<String, GenerationError> {
    reject_nested_action(&rule.body.selector)?;
    if rule.body.declarations.is_some() || rule.body.media_query.is_some() {
        return generate_extended_css_injection(rule);
    }
    generate_extended_element_rule(rule)
}

fn reject_nested_action(selector: &ExtendedCssSelectorList) -> Result<(), GenerationError> {
    if let Some(action) = selector.first_nested_action() {
        return Err(error(
            "extended-CSS action cannot appear below a structural operator",
            action.span,
        ));
    }
    Ok(())
}

fn generate_extended_element_rule(rule: &ExtendedCssRule) -> Result<String, GenerationError> {
    let selector = generate_extended_selector_list(&rule.body.selector, false, false)?;
    let element = ElementHidingRule {
        metadata: rule.metadata.clone(),
        modifiers: rule.modifiers.clone(),
        domains: rule.domains.clone(),
        separator: rule.separator.clone(),
        exception: rule.exception,
        body: ElementHidingRuleBody {
            selector: Value::new(selector),
            span: rule.body.span,
            raw: rule.body.raw.clone(),
        },
    };
    generate_element_rule(&element)
}

fn generate_extended_css_injection(rule: &ExtendedCssRule) -> Result<String, GenerationError> {
    let remove = detect_shared_remove_action(&rule.body.selector)?;
    if remove
        && rule
            .body
            .declarations
            .as_ref()
            .is_some_and(|value| !value.value.is_empty())
    {
        return Err(error(
            "CSS removal actions cannot also contain declarations",
            rule.body
                .declarations
                .as_ref()
                .and_then(|value| value.span)
                .or(rule.body.span),
        ));
    }
    if rule
        .body
        .declarations
        .as_ref()
        .is_some_and(|declarations| !declarations.value.is_empty())
        && selector_has_action(&rule.body.selector, ExtendedCssActionKind::Style)
    {
        return Err(error(
            "CSS declarations cannot duplicate a selector style action",
            rule.body
                .declarations
                .as_ref()
                .and_then(|value| value.span)
                .or(rule.body.span),
        ));
    }
    let selector = generate_extended_selector_list(&rule.body.selector, remove, false)?;
    let declarations = rule
        .body
        .declarations
        .clone()
        .unwrap_or_else(|| Value::new(""));
    if !remove && declarations.value.trim().is_empty() && rule.body.media_query.is_none() {
        return Err(error(
            "CSS injection declarations cannot be empty",
            rule.body
                .declarations
                .as_ref()
                .and_then(|value| value.span)
                .or(rule.body.span),
        ));
    }
    let css = CssInjectionRule {
        metadata: rule.metadata.clone(),
        modifiers: rule.modifiers.clone(),
        domains: rule.domains.clone(),
        separator: rule.separator.clone(),
        exception: rule.exception,
        body: CssInjectionRuleBody {
            media_query: rule.body.media_query.clone(),
            selector: Value::new(selector),
            declarations,
            remove,
            span: rule.body.span,
            raw: rule.body.raw.clone(),
        },
    };
    generate_css_rule(&css)
}

fn detect_shared_remove_action(
    selector: &ExtendedCssSelectorList,
) -> Result<bool, GenerationError> {
    if selector.children.is_empty() {
        return Err(error(
            "extended CSS selector list cannot be empty",
            selector.span,
        ));
    }

    let mut shared_remove = None;
    for branch in &selector.children {
        let branch_remove = branch.components.last().is_some_and(|component| {
            matches!(
                component,
                ExtendedCssSelectorComponent::Action(action)
                    if action.kind == Some(ExtendedCssActionKind::Remove)
            )
        });
        if shared_remove.is_some_and(|shared| shared != branch_remove) {
            return Err(error(
                "a CSS removal action must be present on every selector branch",
                branch.span.or(selector.span),
            ));
        }
        shared_remove = Some(branch_remove);
    }
    Ok(shared_remove.unwrap_or(false))
}

fn selector_has_action(selector: &ExtendedCssSelectorList, kind: ExtendedCssActionKind) -> bool {
    selector.children.iter().any(|branch| {
        matches!(
            branch.components.last(),
            Some(ExtendedCssSelectorComponent::Action(action)) if action.kind == Some(kind)
        )
    })
}

fn generate_extended_selector_list(
    selector: &ExtendedCssSelectorList,
    omit_final_remove: bool,
    allow_initial_relative: bool,
) -> Result<String, GenerationError> {
    if selector.children.is_empty() {
        return Err(error(
            "extended CSS selector list cannot be empty",
            selector.span,
        ));
    }
    let mut output = String::new();
    for (index, branch) in selector.children.iter().enumerate() {
        if index > 0 {
            output.push_str(", ");
        }
        output.push_str(&generate_selector(
            branch,
            omit_final_remove,
            allow_initial_relative,
        )?);
    }
    Ok(output)
}

fn generate_selector(
    selector: &ExtendedCssSelector,
    omit_final_remove: bool,
    allow_initial_relative: bool,
) -> Result<String, GenerationError> {
    if selector.components.is_empty() {
        return Err(error(
            "extended CSS selector cannot be empty",
            selector.span,
        ));
    }
    let action_positions: Vec<_> = selector
        .components
        .iter()
        .enumerate()
        .filter_map(|(index, component)| {
            matches!(component, ExtendedCssSelectorComponent::Action(_)).then_some(index)
        })
        .collect();
    if action_positions.len() > 1
        || action_positions
            .first()
            .is_some_and(|index| *index != selector.components.len() - 1)
    {
        return Err(error(
            "extended CSS action must be unique and final within its selector branch",
            selector.span,
        ));
    }

    let mut output = String::new();
    let last = selector.components.len() - 1;
    for (index, component) in selector.components.iter().enumerate() {
        if omit_final_remove
            && index == last
            && matches!(
                component,
                ExtendedCssSelectorComponent::Action(action)
                    if action.kind == Some(ExtendedCssActionKind::Remove)
            )
        {
            continue;
        }
        match component {
            ExtendedCssSelectorComponent::Css(css) => {
                let generator = if (allow_initial_relative && index == 0) || index > 0 {
                    generate_relative_selector_list
                } else {
                    generate_native_selector_list
                };
                output.push_str(&generator(css)?)
            }
            ExtendedCssSelectorComponent::Operator(operator) => {
                output.push(':');
                output.push_str(&generate_name(
                    &operator.name.value,
                    operator.span.or(operator.name.span),
                    "extended CSS operator name",
                )?);
                if let Some(argument) = &operator.argument {
                    output.push('(');
                    output.push_str(&generate_argument(argument, true)?);
                    output.push(')');
                }
            }
            ExtendedCssSelectorComponent::Action(action) => {
                output.push(':');
                output.push_str(&generate_name(
                    &action.name.value,
                    action.span.or(action.name.span),
                    "extended CSS action name",
                )?);
                if let Some(argument) = &action.argument {
                    output.push('(');
                    output.push_str(&generate_argument(argument, false)?);
                    output.push(')');
                }
            }
        }
    }
    Ok(output)
}

fn generate_argument(
    argument: &ExtendedCssArgument,
    allow_relative_selector: bool,
) -> Result<String, GenerationError> {
    let span = argument.span;
    match &argument.value {
        ExtendedCssArgumentValue::Selector(selector) => {
            generate_extended_selector_list(selector, false, allow_relative_selector)
        }
        ExtendedCssArgumentValue::Pattern(pattern) => generate_pattern(pattern),
        ExtendedCssArgumentValue::Integer(value) => Ok(value.value.to_string()),
        ExtendedCssArgumentValue::NameValue { name, value } => {
            let mut output =
                ensure_scalar(&name.value, name.span.or(span), "argument name")?.to_owned();
            if let Some(value) = value {
                output.push('=');
                output.push_str(&generate_argument(value, allow_relative_selector)?);
            }
            Ok(output)
        }
        ExtendedCssArgumentValue::CssProperty { property, pattern } => {
            let mut output =
                ensure_scalar(&property.value, property.span.or(span), "CSS property name")?
                    .to_owned();
            output.push_str(": ");
            output.push_str(&generate_pattern(pattern)?);
            Ok(output)
        }
        ExtendedCssArgumentValue::Raw(value) => ensure_balanced(&value.value, value.span.or(span)),
    }
}

fn generate_pattern(pattern: &ExtendedCssPattern) -> Result<String, GenerationError> {
    let span = pattern.value.span;
    ensure_no_line_break_or_nul(&pattern.value.value, span)?;
    let mut output = String::new();
    match pattern.kind {
        ExtendedCssPatternKind::Regex => {
            if pattern.quote != QuoteKind::Unquoted {
                return Err(error(
                    "regular-expression extended CSS patterns cannot be quoted",
                    span,
                ));
            }
            let unescaped_slash = has_unescaped_slash_outside_class(&pattern.value.value);
            if unescaped_slash {
                return Err(error(
                    "regular-expression pattern contains an unescaped slash",
                    span,
                ));
            }
            output.push('/');
            output.push_str(&pattern.value.value);
            output.push('/');
            if let Some(flags) = &pattern.flags {
                ensure_scalar(
                    &flags.value,
                    flags.span.or(span),
                    "regular-expression flags",
                )?;
                output.push_str(&flags.value);
            }
        }
        ExtendedCssPatternKind::Literal | ExtendedCssPatternKind::Wildcard => {
            match pattern.quote {
                QuoteKind::Unquoted => output.push_str(&pattern.value.value),
                QuoteKind::Single => output.push_str(&quoted(&pattern.value.value, '\'', span)?),
                QuoteKind::Double => output.push_str(&quoted(&pattern.value.value, '"', span)?),
                QuoteKind::Backtick => {
                    return Err(error(
                        "backticks are invalid extended CSS pattern quotes",
                        span,
                    ));
                }
            }
            if pattern.flags.is_some() {
                return Err(error(
                    "non-regex extended CSS patterns cannot contain regex flags",
                    pattern.flags.as_ref().and_then(|flags| flags.span).or(span),
                ));
            }
        }
    }
    Ok(output)
}

fn has_unescaped_slash_outside_class(input: &str) -> bool {
    let mut in_class = false;
    for (index, byte) in input.as_bytes().iter().copied().enumerate() {
        if crate::utils::is_escaped_at(input, index) {
            continue;
        }
        match (in_class, byte) {
            (false, b'[') => in_class = true,
            (true, b']') => in_class = false,
            (false, b'/') => return true,
            _ => {}
        }
    }
    false
}

fn generate_name(
    name: &str,
    span: Option<SourceSpan>,
    description: &str,
) -> Result<String, GenerationError> {
    if name.is_empty()
        || !name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(error(format!("{description} is invalid"), span));
    }
    Ok(name.to_owned())
}

fn ensure_scalar<'a>(
    value: &'a str,
    span: Option<SourceSpan>,
    description: &str,
) -> Result<&'a str, GenerationError> {
    if value.trim().is_empty() {
        return Err(error(format!("{description} cannot be empty"), span));
    }
    ensure_no_line_break_or_nul(value, span)?;
    Ok(value)
}

fn ensure_balanced(value: &str, span: Option<SourceSpan>) -> Result<String, GenerationError> {
    ensure_no_line_break_or_nul(value, span)?;
    let bytes = value.as_bytes();
    let mut quote = None;
    let mut stack = Vec::new();
    let mut regex = false;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' && index + 1 < bytes.len() {
            index += 2;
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
            if byte == b'/' {
                regex = false;
            }
            index += 1;
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'/' if has_unescaped_slash_after(bytes, index + 1) => regex = true,
            b'(' => stack.push(b')'),
            b'[' => stack.push(b']'),
            b'{' => stack.push(b'}'),
            b')' | b']' | b'}' if stack.pop() != Some(byte) => {
                return Err(error(
                    "extended CSS argument has mismatched delimiters",
                    span,
                ));
            }
            _ => {}
        }
        index += 1;
    }
    if quote.is_some() || !stack.is_empty() {
        return Err(error(
            "extended CSS argument has unclosed strings or delimiters",
            span,
        ));
    }
    Ok(value.to_owned())
}

fn has_unescaped_slash_after(bytes: &[u8], start: usize) -> bool {
    let mut index = start;
    while index < bytes.len() {
        if bytes[index] == b'/' {
            let slashes = bytes[..index]
                .iter()
                .rev()
                .take_while(|byte| **byte == b'\\')
                .count();
            if slashes % 2 == 0 {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn ensure_no_line_break_or_nul(
    value: &str,
    span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    if value.bytes().any(|byte| matches!(byte, 0 | b'\r' | b'\n')) {
        Err(error(
            "extended CSS argument cannot contain NUL or line breaks",
            span,
        ))
    } else {
        Ok(())
    }
}

fn quoted(value: &str, quote: char, span: Option<SourceSpan>) -> Result<String, GenerationError> {
    let mut output = String::with_capacity(value.len() + 2);
    output.push(quote);
    for character in value.chars() {
        if character == quote || character == '\\' {
            output.push('\\');
        }
        output.push(character);
    }
    ensure_no_line_break_or_nul(value, span)?;
    output.push(quote);
    Ok(output)
}

fn error(message: impl Into<String>, span: Option<SourceSpan>) -> GenerationError {
    match span {
        Some(span) => GenerationError::at(GenerationErrorKind::InvalidConfiguration, message, span),
        None => GenerationError::new(GenerationErrorKind::InvalidConfiguration, message),
    }
}

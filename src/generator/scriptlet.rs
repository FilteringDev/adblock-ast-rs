use std::fmt::Write;

use crate::errors::{GenerationError, GenerationErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRuleSeparator, DomainList, ModifierList, Parameter, ParameterList,
    QuoteKind, ScriptletInjectionRule, ScriptletInjectionRuleBody, SourceSpan,
};
use crate::utils::escape_unescaped_occurrences;

/// Generates one scriptlet-injection cosmetic rule.
///
/// Domains, modifiers, separators, and arguments are generated from semantic
/// values rather than retained raw lexemes. The returned text excludes any
/// source line ending from [`ScriptletInjectionRule::metadata`].
///
/// # Errors
///
/// Returns [`GenerationError`] when the selected syntax cannot represent the
/// rule, or when the scriptlet body or an argument is invalid.
pub fn generate_scriptlet_rule(rule: &ScriptletInjectionRule) -> Result<String, GenerationError> {
    ensure_supported_syntax(rule)?;
    ensure_compatible_separator(rule)?;

    let mut output = String::new();
    if let Some(modifiers) = &rule.modifiers {
        generate_modifiers(modifiers, &mut output);
    }
    generate_domains(&rule.domains, &mut output);
    output.push_str(rule.separator.value.as_str());
    generate_body(rule, &mut output)?;
    Ok(output)
}

fn ensure_supported_syntax(rule: &ScriptletInjectionRule) -> Result<(), GenerationError> {
    if matches!(rule.metadata.syntax, AdblockSyntax::AdGuard) {
        return Ok(());
    }

    if rule.modifiers.is_some() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "modifiers are supported only for AdGuard scriptlet rules",
            rule.modifiers
                .as_ref()
                .and_then(|modifiers| modifiers.span)
                .or(rule.metadata.span),
        ));
    }

    if matches!(
        rule.metadata.syntax,
        AdblockSyntax::UBlockOrigin | AdblockSyntax::AdblockPlus
    ) {
        Ok(())
    } else {
        Err(error_at(
            GenerationErrorKind::UnsupportedRule,
            format!(
                "scriptlet generation is unsupported for {}",
                rule.metadata.syntax
            ),
            rule.metadata.span,
        ))
    }
}

fn ensure_compatible_separator(rule: &ScriptletInjectionRule) -> Result<(), GenerationError> {
    let compatible = match (rule.metadata.syntax, rule.exception) {
        (AdblockSyntax::AdGuard, false) => {
            rule.separator.value == CosmeticRuleSeparator::AdGuardScriptletInjection
        }
        (AdblockSyntax::AdGuard, true) => {
            rule.separator.value == CosmeticRuleSeparator::AdGuardScriptletInjectionException
        }
        (AdblockSyntax::UBlockOrigin, false) => {
            rule.separator.value == CosmeticRuleSeparator::ElementHiding
        }
        (AdblockSyntax::UBlockOrigin, true) => {
            rule.separator.value == CosmeticRuleSeparator::ElementHidingException
        }
        (AdblockSyntax::AdblockPlus, false) => {
            rule.separator.value == CosmeticRuleSeparator::AdblockPlusSnippet
        }
        (AdblockSyntax::AdblockPlus, true) => {
            rule.separator.value == CosmeticRuleSeparator::AdblockPlusSnippetException
        }
        _ => false,
    };

    if compatible {
        Ok(())
    } else {
        Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "scriptlet separator is incompatible with syntax or exception state",
            rule.separator.span.or(rule.metadata.span),
        ))
    }
}

pub(super) fn generate_modifiers(modifiers: &ModifierList, output: &mut String) {
    output.push_str("[$");
    for (index, modifier) in modifiers.children.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        if modifier.exception {
            output.push('~');
        }
        output.push_str(&modifier.name.value);
        if let Some(value) = &modifier.value {
            output.push('=');
            output.push_str(&value.value);
        }
    }
    output.push(']');
}

pub(super) fn generate_domains(domains: &DomainList, output: &mut String) {
    for (index, domain) in domains.children.iter().enumerate() {
        if index > 0 {
            output.push_str(domains.separator.as_str());
        }
        if domain.exception {
            output.push('~');
        }
        output.push_str(&domain.value.value);
    }
}

fn generate_body(
    rule: &ScriptletInjectionRule,
    output: &mut String,
) -> Result<(), GenerationError> {
    match rule.metadata.syntax {
        AdblockSyntax::AdGuard => generate_adguard_body(rule, output),
        AdblockSyntax::UBlockOrigin => generate_ubo_body(rule, output),
        AdblockSyntax::AdblockPlus => generate_abp_body(rule, output),
        _ => unreachable!("unsupported syntax was rejected"),
    }
}

fn generate_adguard_body(
    rule: &ScriptletInjectionRule,
    output: &mut String,
) -> Result<(), GenerationError> {
    if rule.body.children.len() > 1 {
        return Err(body_error(
            rule,
            GenerationErrorKind::InvalidScriptlet,
            "AdGuard scriptlet rules support at most one call",
        ));
    }

    output.push_str("//scriptlet(");
    if let Some(call) = rule.body.children.first() {
        generate_parameters(rule, call, output, ParameterStyle::AdGuard)?;
    }
    output.push(')');
    Ok(())
}

fn generate_ubo_body(
    rule: &ScriptletInjectionRule,
    output: &mut String,
) -> Result<(), GenerationError> {
    if rule.body.children.len() > 1 {
        return Err(body_error(
            rule,
            GenerationErrorKind::InvalidScriptlet,
            "uBlock Origin scriptlet rules support at most one call",
        ));
    }

    output.push_str("+js(");
    if let Some(call) = rule.body.children.first() {
        generate_parameters(rule, call, output, ParameterStyle::UBlockOrigin)?;
    }
    output.push(')');
    Ok(())
}

fn generate_abp_body(
    rule: &ScriptletInjectionRule,
    output: &mut String,
) -> Result<(), GenerationError> {
    if rule.body.children.is_empty() {
        return Err(body_error(
            rule,
            GenerationErrorKind::InvalidScriptlet,
            "Adblock Plus scriptlet rules require at least one call",
        ));
    }

    for (index, call) in rule.body.children.iter().enumerate() {
        if index > 0 {
            output.push_str("; ");
        }
        ensure_abp_call_has_name(rule, call)?;
        generate_parameters(rule, call, output, ParameterStyle::AdblockPlus)?;
    }
    Ok(())
}

fn ensure_abp_call_has_name(
    rule: &ScriptletInjectionRule,
    call: &ParameterList,
) -> Result<(), GenerationError> {
    let invalid_span =
        |span: Option<SourceSpan>| span.or(call.span).or(rule.body.span).or(rule.metadata.span);
    match call.children.first() {
        Some(Parameter::Value(argument)) if !argument.value.is_empty() => Ok(()),
        Some(Parameter::Value(argument)) => Err(error_at(
            GenerationErrorKind::InvalidParameter,
            "Adblock Plus scriptlet calls require a nonempty first name",
            invalid_span(argument.span),
        )),
        Some(Parameter::Empty { span, .. }) => Err(error_at(
            GenerationErrorKind::InvalidParameter,
            "Adblock Plus scriptlet calls cannot begin with an empty parameter",
            invalid_span(*span),
        )),
        None => Err(error_at(
            GenerationErrorKind::InvalidScriptlet,
            "Adblock Plus scriptlet calls require a first name",
            invalid_span(None),
        )),
    }
}

#[derive(Copy, Clone)]
enum ParameterStyle {
    AdGuard,
    UBlockOrigin,
    AdblockPlus,
}

fn generate_parameters(
    rule: &ScriptletInjectionRule,
    call: &ParameterList,
    output: &mut String,
    style: ParameterStyle,
) -> Result<(), GenerationError> {
    let separator = match style {
        ParameterStyle::AdGuard | ParameterStyle::UBlockOrigin => ", ",
        ParameterStyle::AdblockPlus => " ",
    };

    for (index, parameter) in call.children.iter().enumerate() {
        if index == 0
            && matches!(parameter, Parameter::Empty { .. })
            && matches!(
                style,
                ParameterStyle::AdGuard | ParameterStyle::UBlockOrigin
            )
        {
            let Parameter::Empty { span, .. } = parameter else {
                unreachable!();
            };
            return Err(error_at(
                GenerationErrorKind::InvalidParameter,
                "a scriptlet call cannot begin with an empty parameter",
                span.or(call.span).or(rule.body.span).or(rule.metadata.span),
            ));
        }

        if index > 0 {
            output.push_str(separator);
        }

        if let Parameter::Value(argument) = parameter {
            generate_argument(rule, call, argument, style, output)?;
        }
    }
    Ok(())
}

fn generate_argument(
    rule: &ScriptletInjectionRule,
    call: &ParameterList,
    argument: &crate::nodes::ScriptletArgument,
    style: ParameterStyle,
    output: &mut String,
) -> Result<(), GenerationError> {
    let quote = match argument.quote {
        _ if matches!(style, ParameterStyle::AdblockPlus)
            && argument.quote != QuoteKind::Unquoted =>
        {
            Some('\'')
        }
        QuoteKind::Single => Some('\''),
        QuoteKind::Double => Some('"'),
        QuoteKind::Backtick => Some('`'),
        QuoteKind::Unquoted => None,
    };

    if matches!(style, ParameterStyle::AdGuard) && quote.is_none_or(|quote| quote == '`') {
        return Err(error_at(
            GenerationErrorKind::InvalidParameter,
            "AdGuard scriptlet arguments require single or double quotes",
            argument
                .span
                .or(call.span)
                .or(rule.body.span)
                .or(rule.metadata.span),
        ));
    }
    if let Some(quote) = quote {
        let escaped = if matches!(style, ParameterStyle::AdblockPlus) {
            escape_abp_argument(&argument.value, true)
        } else {
            escape_selected_quote(&argument.value, quote)
        };
        write!(output, "{quote}{escaped}{quote}").expect("writing to a String cannot fail");
    } else if matches!(style, ParameterStyle::AdblockPlus) {
        output.push_str(&escape_abp_argument(&argument.value, false));
    } else {
        let character = match style {
            ParameterStyle::UBlockOrigin => ',',
            ParameterStyle::AdGuard => unreachable!("AdGuard argument quote was validated"),
            ParameterStyle::AdblockPlus => ' ',
        };
        output.push_str(&escape_unescaped_occurrences(&argument.value, character));
    }
    Ok(())
}

fn escape_abp_argument(input: &str, quoted: bool) -> String {
    let mut output = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '\'' => output.push_str("\\'"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            ';' if !quoted => output.push_str("\\;"),
            character if !quoted && character.is_whitespace() => {
                output.push('\\');
                output.push(character);
            }
            character => output.push(character),
        }
    }
    output
}

fn escape_selected_quote(input: &str, quote: char) -> String {
    let mut output = String::with_capacity(input.len());
    for character in input.chars() {
        if character == quote {
            output.push('\\');
        }
        output.push(character);
    }
    output
}

fn body_error(
    rule: &ScriptletInjectionRule,
    kind: GenerationErrorKind,
    message: impl Into<String>,
) -> GenerationError {
    error_at(kind, message, body_span(&rule.body).or(rule.metadata.span))
}

fn body_span(body: &ScriptletInjectionRuleBody) -> Option<SourceSpan> {
    body.span
}

fn error_at(
    kind: GenerationErrorKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) -> GenerationError {
    match span {
        Some(span) => GenerationError::at(kind, message, span),
        None => GenerationError::new(kind, message),
    }
}

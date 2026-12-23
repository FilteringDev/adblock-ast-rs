use crate::errors::{GenerationError, GenerationErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRule, CosmeticRuleSeparator, CssInjectionRule, DomainList,
    ElementHidingRule, HtmlFilteringRule, JsInjectionRule, ModifierList, SourceSpan,
};

use super::scriptlet::{generate_domains, generate_modifiers, generate_scriptlet_rule};
use super::selector::generate_selector_list;

/// Generates one cosmetic rule from semantic AST values.
///
/// Retained raw lexemes are ignored. The returned rule excludes the source
/// line ending attached to the rule metadata.
///
/// # Errors
///
/// Returns a typed error when the body, syntax, separator, exception state, or
/// modifier placement cannot be represented consistently.
pub fn generate_cosmetic_rule(rule: &CosmeticRule) -> Result<String, GenerationError> {
    match rule {
        CosmeticRule::ElementHiding(rule) => generate_element_rule(rule),
        CosmeticRule::CssInjection(rule) => generate_css_rule(rule),
        CosmeticRule::HtmlFiltering(rule) => generate_html_rule(rule),
        CosmeticRule::JsInjection(rule) => generate_js_rule(rule),
        CosmeticRule::Scriptlet(rule) => generate_scriptlet_rule(rule),
        #[allow(unreachable_patterns)]
        _ => Err(error_at(
            GenerationErrorKind::UnsupportedRule,
            "unsupported cosmetic rule variant",
            rule.metadata().span,
        )),
    }
}

pub(super) fn generate_element_rule(rule: &ElementHidingRule) -> Result<String, GenerationError> {
    ensure_pattern_syntax(
        rule.metadata.syntax,
        rule.modifiers.as_ref(),
        rule.metadata.span,
    )?;
    ensure_nonempty(
        &rule.body.selector.value,
        "element-hiding selector cannot be empty",
        rule.body
            .selector
            .span
            .or(rule.body.span)
            .or(rule.metadata.span),
    )?;
    ensure_element_separator(rule)?;

    let mut output = String::new();
    generate_pattern(
        rule.metadata.syntax,
        rule.modifiers.as_ref(),
        &rule.domains,
        &mut output,
    )?;
    output.push_str(rule.separator.value.as_str());
    generate_ubo_modifiers(rule.metadata.syntax, rule.modifiers.as_ref(), &mut output)?;
    output.push_str(&rule.body.selector.value);
    Ok(output)
}

pub(super) fn generate_css_rule(rule: &CssInjectionRule) -> Result<String, GenerationError> {
    ensure_pattern_syntax(
        rule.metadata.syntax,
        rule.modifiers.as_ref(),
        rule.metadata.span,
    )?;
    ensure_css_separator(rule)?;
    ensure_nonempty(
        &rule.body.selector.value,
        "CSS injection selector cannot be empty",
        rule.body
            .selector
            .span
            .or(rule.body.span)
            .or(rule.metadata.span),
    )?;
    if let Some(media_query) = &rule.body.media_query {
        ensure_nonempty(
            &media_query.value,
            "CSS media query cannot be empty",
            media_query.span.or(rule.body.span).or(rule.metadata.span),
        )?;
    }

    let mut output = String::new();
    generate_pattern(
        rule.metadata.syntax,
        rule.modifiers.as_ref(),
        &rule.domains,
        &mut output,
    )?;
    output.push_str(rule.separator.value.as_str());
    generate_ubo_modifiers(rule.metadata.syntax, rule.modifiers.as_ref(), &mut output)?;
    match rule.metadata.syntax {
        AdblockSyntax::UBlockOrigin => generate_ubo_css_body(rule, &mut output)?,
        AdblockSyntax::AdGuard | AdblockSyntax::AdblockPlus => {
            generate_braced_css_body(rule, &mut output)?
        }
        _ => {
            return Err(error_at(
                GenerationErrorKind::UnsupportedRule,
                "CSS injection is unsupported for this syntax",
                rule.metadata.span,
            ));
        }
    }
    Ok(output)
}

fn generate_braced_css_body(
    rule: &CssInjectionRule,
    output: &mut String,
) -> Result<(), GenerationError> {
    let declarations = if rule.body.remove {
        if !rule.body.declarations.value.trim().is_empty() {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "a CSS removal body cannot also contain declarations",
                rule.body
                    .declarations
                    .span
                    .or(rule.body.span)
                    .or(rule.metadata.span),
            ));
        }
        match rule.metadata.syntax {
            AdblockSyntax::AdblockPlus => "remove:true;",
            _ => "remove: true;",
        }
        .to_owned()
    } else {
        ensure_nonempty(
            &rule.body.declarations.value,
            "CSS injection declarations cannot be empty",
            rule.body
                .declarations
                .span
                .or(rule.body.span)
                .or(rule.metadata.span),
        )?;
        rule.body.declarations.value.clone()
    };

    if let Some(media_query) = &rule.body.media_query {
        output.push_str("@media ");
        output.push_str(&media_query.value);
        output.push_str(" { ");
    }
    output.push_str(&rule.body.selector.value);
    output.push_str(" { ");
    output.push_str(&declarations);
    output.push_str(" }");
    if rule.body.media_query.is_some() {
        output.push_str(" }");
    }
    Ok(())
}

fn generate_ubo_css_body(
    rule: &CssInjectionRule,
    output: &mut String,
) -> Result<(), GenerationError> {
    if rule.body.remove && !rule.body.declarations.value.trim().is_empty() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "a uBlock Origin removal body cannot also contain declarations",
            rule.body
                .declarations
                .span
                .or(rule.body.span)
                .or(rule.metadata.span),
        ));
    }
    if !rule.body.remove
        && rule.body.declarations.value.trim().is_empty()
        && rule.body.media_query.is_none()
        && !rule.body.selector.value.contains(":matches-media(")
        && !has_inline_ubo_action(&rule.body.selector.value)
    {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "uBlock Origin CSS injection requires an action or media pseudo",
            rule.body.span.or(rule.metadata.span),
        ));
    }

    if let Some(media_query) = &rule.body.media_query {
        output.push_str(":matches-media(");
        output.push_str(&media_query.value);
        output.push_str(") ");
    }
    output.push_str(&rule.body.selector.value);
    if rule.body.remove {
        output.push_str(":remove()");
    } else if !rule.body.declarations.value.trim().is_empty() {
        output.push_str(":style(");
        output.push_str(&rule.body.declarations.value);
        output.push(')');
    }
    Ok(())
}

fn has_inline_ubo_action(selector: &str) -> bool {
    selector.contains(":remove-attr(") || selector.contains(":remove-class(")
}

fn generate_html_rule(rule: &HtmlFilteringRule) -> Result<String, GenerationError> {
    ensure_pattern_syntax(
        rule.metadata.syntax,
        rule.modifiers.as_ref(),
        rule.metadata.span,
    )?;
    let expected = expected_html_separator(rule.metadata.syntax, rule.exception);
    ensure_separator(
        rule.separator.value,
        expected,
        rule.exception,
        rule.separator.span.or(rule.metadata.span),
    )?;

    let mut output = String::new();
    generate_pattern(
        rule.metadata.syntax,
        rule.modifiers.as_ref(),
        &rule.domains,
        &mut output,
    )?;
    output.push_str(rule.separator.value.as_str());
    generate_ubo_modifiers(rule.metadata.syntax, rule.modifiers.as_ref(), &mut output)?;
    if rule.metadata.syntax == AdblockSyntax::UBlockOrigin {
        output.push('^');
    }
    if let Some(selector) = &rule.body.parsed_selector {
        output.push_str(&generate_selector_list(selector)?);
    } else {
        ensure_nonempty(
            &rule.body.selector.value,
            "HTML-filtering selector cannot be empty",
            rule.body
                .selector
                .span
                .or(rule.body.span)
                .or(rule.metadata.span),
        )?;
        output.push_str(&rule.body.selector.value);
    }
    Ok(output)
}

fn generate_js_rule(rule: &JsInjectionRule) -> Result<String, GenerationError> {
    ensure_pattern_syntax(
        rule.metadata.syntax,
        rule.modifiers.as_ref(),
        rule.metadata.span,
    )?;
    if rule.metadata.syntax != AdblockSyntax::AdGuard {
        return Err(error_at(
            GenerationErrorKind::UnsupportedRule,
            "raw JavaScript injection generation is supported only for AdGuard",
            rule.metadata.span,
        ));
    }
    ensure_nonempty(
        &rule.body.value,
        "JavaScript injection body cannot be empty",
        rule.body.span.or(rule.metadata.span),
    )?;
    let expected = if rule.exception {
        CosmeticRuleSeparator::AdGuardScriptletInjectionException
    } else {
        CosmeticRuleSeparator::AdGuardScriptletInjection
    };
    ensure_separator(
        rule.separator.value,
        Some(expected),
        rule.exception,
        rule.separator.span.or(rule.metadata.span),
    )?;

    let mut output = String::new();
    generate_pattern(
        rule.metadata.syntax,
        rule.modifiers.as_ref(),
        &rule.domains,
        &mut output,
    )?;
    output.push_str(rule.separator.value.as_str());
    output.push_str(&rule.body.value);
    Ok(output)
}

fn generate_pattern(
    syntax: AdblockSyntax,
    modifiers: Option<&ModifierList>,
    domains: &DomainList,
    output: &mut String,
) -> Result<(), GenerationError> {
    if let Some(modifiers) = modifiers
        && syntax == AdblockSyntax::AdGuard
    {
        generate_modifiers(modifiers, output);
    }
    generate_domains(domains, output);
    Ok(())
}

fn generate_ubo_modifiers(
    syntax: AdblockSyntax,
    modifiers: Option<&ModifierList>,
    output: &mut String,
) -> Result<(), GenerationError> {
    if syntax != AdblockSyntax::UBlockOrigin {
        return Ok(());
    }
    let Some(modifiers) = modifiers else {
        return Ok(());
    };
    if modifiers.children.is_empty() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "uBlock Origin modifier list cannot be empty",
            modifiers.span,
        ));
    }
    for (index, modifier) in modifiers.children.iter().enumerate() {
        if index > 0 {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "uBlock Origin cosmetic rules support one matches-path modifier",
                modifier.span.or(modifiers.span),
            ));
        }
        if modifier.name.value != "matches-path" {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "uBlock Origin cosmetic modifiers must be matches-path",
                modifier.name.span.or(modifier.span).or(modifiers.span),
            ));
        }
        let Some(value) = &modifier.value else {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "uBlock Origin matches-path modifier requires a value",
                modifier.span.or(modifiers.span),
            ));
        };
        if modifier.exception {
            output.push_str(":not(:matches-path(");
            output.push_str(&value.value);
            output.push_str(")) ");
        } else {
            output.push_str(":matches-path(");
            output.push_str(&value.value);
            output.push_str(") ");
        }
    }
    Ok(())
}

fn ensure_pattern_syntax(
    syntax: AdblockSyntax,
    modifiers: Option<&ModifierList>,
    span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    let invalid_ubo = syntax == AdblockSyntax::UBlockOrigin
        && modifiers.is_some_and(|list| {
            list.children.len() != 1
                || list.children[0].name.value != "matches-path"
                || list.children[0].value.is_none()
        });
    if (modifiers.is_some() && matches!(syntax, AdblockSyntax::AdblockPlus | AdblockSyntax::Common))
        || invalid_ubo
    {
        Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "cosmetic modifiers are incompatible with this syntax",
            modifiers.and_then(|list| list.span).or(span),
        ))
    } else {
        Ok(())
    }
}

fn ensure_element_separator(rule: &ElementHidingRule) -> Result<(), GenerationError> {
    if rule.metadata.syntax == AdblockSyntax::AdGuard && rule.modifiers.is_none() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "AdGuard element hiding with a normal separator requires modifiers",
            rule.separator.span.or(rule.metadata.span),
        ));
    }
    let separator_matches = matches!(
        (rule.metadata.syntax, rule.exception, rule.separator.value),
        (
            AdblockSyntax::Common,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::Common,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        ) | (
            AdblockSyntax::UBlockOrigin,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding
        ) | (
            AdblockSyntax::UBlockOrigin,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException
        ) | (
            AdblockSyntax::AdGuard,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding
        ) | (
            AdblockSyntax::AdGuard,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        ) | (
            AdblockSyntax::AdblockPlus,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding
        ) | (
            AdblockSyntax::AdblockPlus,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException
        )
    );
    if separator_matches {
        Ok(())
    } else {
        Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "element-hiding separator is incompatible with syntax or exception state",
            rule.separator.span.or(rule.metadata.span),
        ))
    }
}

fn ensure_css_separator(rule: &CssInjectionRule) -> Result<(), GenerationError> {
    if rule.metadata.syntax == AdblockSyntax::AdGuard
        && matches!(
            rule.separator.value,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ElementHidingException
        )
        && rule.modifiers.is_none()
    {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "AdGuard CSS injection with a normal separator requires modifiers",
            rule.separator.span.or(rule.metadata.span),
        ));
    }
    let compatible = matches!(
        (rule.metadata.syntax, rule.exception, rule.separator.value),
        (
            AdblockSyntax::AdGuard,
            false,
            CosmeticRuleSeparator::AdGuardCssInjection
                | CosmeticRuleSeparator::AdGuardExtendedCssInjection
                | CosmeticRuleSeparator::ElementHiding
        ) | (
            AdblockSyntax::AdGuard,
            true,
            CosmeticRuleSeparator::AdGuardCssInjectionException
                | CosmeticRuleSeparator::AdGuardExtendedCssInjectionException
                | CosmeticRuleSeparator::ElementHidingException
        ) | (
            AdblockSyntax::UBlockOrigin,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding
        ) | (
            AdblockSyntax::UBlockOrigin,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException
        ) | (
            AdblockSyntax::AdblockPlus,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding
        ) | (
            AdblockSyntax::AdblockPlus,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException
        )
    );
    if compatible {
        Ok(())
    } else {
        Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "CSS separator is incompatible with syntax or exception state",
            rule.separator.span.or(rule.metadata.span),
        ))
    }
}

fn expected_html_separator(
    syntax: AdblockSyntax,
    exception: bool,
) -> Option<CosmeticRuleSeparator> {
    match (syntax, exception) {
        (AdblockSyntax::AdGuard, false) => Some(CosmeticRuleSeparator::HtmlFiltering),
        (AdblockSyntax::AdGuard, true) => Some(CosmeticRuleSeparator::HtmlFilteringException),
        (AdblockSyntax::UBlockOrigin, false) => Some(CosmeticRuleSeparator::ElementHiding),
        (AdblockSyntax::UBlockOrigin, true) => Some(CosmeticRuleSeparator::ElementHidingException),
        _ => None,
    }
}

fn ensure_separator(
    actual: CosmeticRuleSeparator,
    expected: Option<CosmeticRuleSeparator>,
    exception: bool,
    span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    if expected == Some(actual) {
        return Ok(());
    }
    let message = if expected.is_none() {
        "cosmetic syntax cannot represent this rule variant"
    } else if actual.as_str().contains('@') != exception {
        "cosmetic separator is incompatible with exception state"
    } else {
        "cosmetic separator is incompatible with rule syntax"
    };
    Err(error_at(
        GenerationErrorKind::InvalidConfiguration,
        message,
        span,
    ))
}

fn ensure_nonempty(
    value: &str,
    message: &str,
    span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    if value.trim().is_empty() {
        Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            message,
            span,
        ))
    } else {
        Ok(())
    }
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

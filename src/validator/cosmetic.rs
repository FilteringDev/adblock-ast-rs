//! Cosmetic-rule semantic and selector validation.

use crate::compatibility_tables::{SelectorDialect, SyntaxFeature, TrustGatedSyntax};
use crate::errors::ValidationErrorKind;
use crate::nodes::{
    AdblockSyntax, CosmeticRule, CosmeticRuleSeparator, CssInjectionRule, DomainList,
    ElementHidingRule, Modifier, SourceSpan,
};
use crate::regex::RegexContext;

use super::diagnostics::{ValidationResult, push_error};
use super::dispatch::validate_registry_feature;
use super::domains::{has_abp_positive_domain, valid_domain};
use super::modifiers::{ModifierScope, validate_modifiers};
use super::options::ValidationOptions;
use super::regex_inputs::{validate_procedural_selector, validate_regex_input};
use super::scriptlets::{validate_scriptlet, validate_scriptlet_syntax};

pub(super) fn validate(
    rule: &CosmeticRule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    match rule {
        CosmeticRule::Scriptlet(scriptlet) => {
            validate_separator_kind(
                "scriptlet",
                scriptlet.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::AdGuardScriptletInjection,
                    crate::nodes::CosmeticRuleSeparator::AdGuardScriptletInjectionException,
                    crate::nodes::CosmeticRuleSeparator::ElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ElementHidingException,
                    crate::nodes::CosmeticRuleSeparator::AdblockPlusSnippet,
                    crate::nodes::CosmeticRuleSeparator::AdblockPlusSnippetException,
                ],
                scriptlet.separator.span,
                scriptlet.metadata.span,
                result,
            );
            validate_cosmetic_common(
                scriptlet.metadata.syntax,
                false,
                scriptlet
                    .modifiers
                    .as_ref()
                    .map(|list| list.children.as_slice()),
                &scriptlet.domains,
                scriptlet.exception,
                separator_is_exception(scriptlet.separator.value),
                options,
                scriptlet.metadata.span,
                result,
            );
            if validate_scriptlet_syntax(scriptlet, options, result) {
                validate_scriptlet(scriptlet, options, result);
            }
        }
        CosmeticRule::ElementHiding(element) => {
            validate_selector_support(
                element.metadata.syntax,
                options,
                element
                    .body
                    .selector
                    .span
                    .or(element.body.span)
                    .or(element.metadata.span),
                result,
            );
            validate_cosmetic_product(
                element.metadata.syntax,
                element
                    .modifiers
                    .as_ref()
                    .is_some_and(|list| !list.children.is_empty()),
                None,
                "element-hiding",
                options,
                element.separator.span.or(element.metadata.span),
                result,
            );
            validate_separator_kind(
                "element-hiding",
                element.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::ElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ElementHidingException,
                    crate::nodes::CosmeticRuleSeparator::ExtendedCssElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ExtendedCssElementHidingException,
                ],
                element.separator.span,
                element.metadata.span,
                result,
            );
            validate_cosmetic_common(
                element.metadata.syntax,
                true,
                element
                    .modifiers
                    .as_ref()
                    .map(|list| list.children.as_slice()),
                &element.domains,
                element.exception,
                separator_is_exception(element.separator.value),
                options,
                element.metadata.span,
                result,
            );
            if matches!(
                element.separator.value,
                CosmeticRuleSeparator::ExtendedCssElementHiding
                    | CosmeticRuleSeparator::ExtendedCssElementHidingException
            ) {
                validate_abp_positive_domain(
                    &element.domains,
                    element.exception,
                    options,
                    element.metadata.span,
                    "extended-CSS rule",
                    result,
                );
            }
            validate_element_separator(element, result);
            validate_procedural_selector(
                &element.body.selector,
                false,
                &element.domains,
                element.exception,
                options,
                element.body.span.or(element.metadata.span),
                result,
            );
            if element.body.selector.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "element-hiding selector must not be empty",
                    element.body.selector.span.or(element.body.span),
                );
            }
        }
        CosmeticRule::CssInjection(css) => {
            validate_selector_support(
                css.metadata.syntax,
                options,
                css.body
                    .selector
                    .span
                    .or(css.body.span)
                    .or(css.metadata.span),
                result,
            );
            let required_product = match css.separator.value {
                crate::nodes::CosmeticRuleSeparator::AdGuardCssInjection
                | crate::nodes::CosmeticRuleSeparator::AdGuardCssInjectionException
                | crate::nodes::CosmeticRuleSeparator::AdGuardExtendedCssInjection
                | crate::nodes::CosmeticRuleSeparator::AdGuardExtendedCssInjectionException => {
                    Some(crate::nodes::AdblockProduct::AdGuard)
                }
                _ => None,
            };
            validate_cosmetic_product(
                css.metadata.syntax,
                css.modifiers
                    .as_ref()
                    .is_some_and(|list| !list.children.is_empty()),
                required_product,
                "CSS-injection",
                options,
                css.separator.span.or(css.metadata.span),
                result,
            );
            validate_separator_kind(
                "CSS-injection",
                css.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::ElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ElementHidingException,
                    crate::nodes::CosmeticRuleSeparator::ExtendedCssElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ExtendedCssElementHidingException,
                    crate::nodes::CosmeticRuleSeparator::AdGuardExtendedCssInjection,
                    crate::nodes::CosmeticRuleSeparator::AdGuardExtendedCssInjectionException,
                    crate::nodes::CosmeticRuleSeparator::AdGuardCssInjection,
                    crate::nodes::CosmeticRuleSeparator::AdGuardCssInjectionException,
                ],
                css.separator.span,
                css.metadata.span,
                result,
            );
            validate_cosmetic_common(
                css.metadata.syntax,
                true,
                css.modifiers.as_ref().map(|list| list.children.as_slice()),
                &css.domains,
                css.exception,
                separator_is_exception(css.separator.value),
                options,
                css.metadata.span,
                result,
            );
            if matches!(
                css.separator.value,
                CosmeticRuleSeparator::ExtendedCssElementHiding
                    | CosmeticRuleSeparator::ExtendedCssElementHidingException
            ) {
                validate_abp_positive_domain(
                    &css.domains,
                    css.exception,
                    options,
                    css.metadata.span,
                    "extended-CSS rule",
                    result,
                );
            }
            validate_css_separator(css, result);
            validate_procedural_selector(
                &css.body.selector,
                css.body.remove
                    || css.body.media_query.is_some()
                    || !css.body.declarations.value.trim().is_empty(),
                &css.domains,
                css.exception,
                options,
                css.body.span.or(css.metadata.span),
                result,
            );
            if css.body.selector.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "CSS selector must not be empty",
                    css.body.selector.span.or(css.body.span),
                );
            }
            if let Some(media_query) = &css.body.media_query
                && media_query.value.trim().is_empty()
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "CSS media query must not be empty",
                    media_query.span.or(css.body.span).or(css.metadata.span),
                );
            }
            if !css.body.remove
                && css.body.declarations.value.trim().is_empty()
                && !(css.metadata.syntax == AdblockSyntax::UBlockOrigin
                    && (css.body.media_query.is_some()
                        || has_inline_ubo_action(&css.body.selector.value)))
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "CSS injection declarations must not be empty",
                    css.body.declarations.span.or(css.body.span),
                );
            }
            if !css.body.remove && options.platform.product() == crate::nodes::AdblockProduct::Brave
            {
                super::extended_css::validate_safe_style_declarations(
                    &css.body.declarations.value,
                    css.body.declarations.span,
                    crate::nodes::ExtendedCssDialect::Brave,
                    css.body.span,
                    result,
                );
            }
            if !css.body.remove
                && options.platform.product() == crate::nodes::AdblockProduct::AdblockPlus
                && css
                    .body
                    .declarations
                    .value
                    .split(';')
                    .filter_map(|declaration| declaration.split_once(':').map(|pair| pair.0))
                    .any(|name| name.trim() == "remove")
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "Adblock Plus removal requires the exact 'remove:true;' literal",
                    css.body.declarations.span.or(css.body.span),
                );
            }
            if css.body.remove && !css.body.declarations.value.is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "CSS removal action cannot also contain declarations",
                    css.body.declarations.span.or(css.body.span),
                );
            }
        }
        CosmeticRule::HtmlFiltering(html) => {
            let required_product = match html.separator.value {
                crate::nodes::CosmeticRuleSeparator::HtmlFiltering
                | crate::nodes::CosmeticRuleSeparator::HtmlFilteringException => {
                    Some(crate::nodes::AdblockProduct::AdGuard)
                }
                crate::nodes::CosmeticRuleSeparator::ElementHiding
                | crate::nodes::CosmeticRuleSeparator::ElementHidingException => {
                    Some(crate::nodes::AdblockProduct::UBlockOrigin)
                }
                _ => None,
            };
            validate_cosmetic_product(
                html.metadata.syntax,
                html.modifiers
                    .as_ref()
                    .is_some_and(|list| !list.children.is_empty()),
                required_product,
                "HTML-filtering",
                options,
                html.separator.span.or(html.metadata.span),
                result,
            );
            validate_separator_kind(
                "HTML-filtering",
                html.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::HtmlFiltering,
                    crate::nodes::CosmeticRuleSeparator::HtmlFilteringException,
                    crate::nodes::CosmeticRuleSeparator::ElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ElementHidingException,
                ],
                html.separator.span,
                html.metadata.span,
                result,
            );
            validate_cosmetic_common(
                html.metadata.syntax,
                true,
                html.modifiers.as_ref().map(|list| list.children.as_slice()),
                &html.domains,
                html.exception,
                separator_is_exception(html.separator.value),
                options,
                html.metadata.span,
                result,
            );
            if let Some(selector) = &html.body.parsed_selector {
                match crate::generator::generate_selector_list(selector) {
                    Ok(generated) => validate_procedural_selector(
                        &crate::nodes::Value::new(generated),
                        false,
                        &html.domains,
                        html.exception,
                        options,
                        html.body.span.or(html.metadata.span),
                        result,
                    ),
                    Err(error) => push_error(
                        result,
                        ValidationErrorKind::InvalidValue,
                        error.message(),
                        error
                            .span()
                            .or(selector.span)
                            .or(html.body.selector.span)
                            .or(html.body.span)
                            .or(html.metadata.span),
                    ),
                }
            } else if html.body.selector.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "HTML-filtering selector must not be empty",
                    html.body
                        .selector
                        .span
                        .or(html.body.span)
                        .or(html.metadata.span),
                );
            }
            if html.body.parsed_selector.is_none() {
                validate_procedural_selector(
                    &html.body.selector,
                    false,
                    &html.domains,
                    html.exception,
                    options,
                    html.body.span.or(html.metadata.span),
                    result,
                );
            }
        }
        CosmeticRule::JsInjection(js) => {
            validate_cosmetic_product(
                js.metadata.syntax,
                js.modifiers
                    .as_ref()
                    .is_some_and(|list| !list.children.is_empty()),
                Some(crate::nodes::AdblockProduct::AdGuard),
                "JavaScript-injection",
                options,
                js.separator.span.or(js.metadata.span),
                result,
            );
            validate_separator_kind(
                "JavaScript-injection",
                js.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::AdGuardScriptletInjection,
                    crate::nodes::CosmeticRuleSeparator::AdGuardScriptletInjectionException,
                ],
                js.separator.span,
                js.metadata.span,
                result,
            );
            validate_cosmetic_common(
                js.metadata.syntax,
                false,
                js.modifiers.as_ref().map(|list| list.children.as_slice()),
                &js.domains,
                js.exception,
                separator_is_exception(js.separator.value),
                options,
                js.metadata.span,
                result,
            );
            if matches!(
                options.platform.product(),
                crate::nodes::AdblockProduct::AdGuard | crate::nodes::AdblockProduct::WBlock
            ) && !js.exception
            {
                validate_registry_feature(
                    options,
                    SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::RawJavaScript),
                    ValidationErrorKind::TrustRequired,
                    js.body.span.or(js.metadata.span),
                    result,
                );
                if !options.filter_list_trusted {
                    push_error(
                        result,
                        ValidationErrorKind::TrustRequired,
                        format!(
                            "{} raw JavaScript requires a trusted filter-list context",
                            options.platform.product().as_str()
                        ),
                        js.body.span.or(js.metadata.span),
                    );
                }
                if !options.trusted_resource_eligible {
                    push_error(
                        result,
                        ValidationErrorKind::TrustRequired,
                        format!(
                            "{} raw JavaScript requires trusted-resource eligibility",
                            options.platform.product().as_str()
                        ),
                        js.body.span.or(js.metadata.span),
                    );
                }
            }
            if js.body.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "JavaScript body must not be empty",
                    js.body.span.or(js.metadata.span),
                );
            }
        }
    }
}

fn has_inline_ubo_action(selector: &str) -> bool {
    selector.contains(":remove-attr(") || selector.contains(":remove-class(")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_cosmetic_common(
    syntax: AdblockSyntax,
    allow_ubo_matches_path: bool,
    modifiers: Option<&[Modifier]>,
    domains: &DomainList,
    exception: bool,
    separator_exception: bool,
    options: &ValidationOptions,
    rule_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    if exception != separator_exception {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "cosmetic exception state does not match its separator",
            rule_span,
        );
    }
    for domain in &domains.children {
        let regex = crate::validator::regex::is_committed_network_regex(&domain.value.value)
            && validate_regex_input(
                &domain.value.value,
                RegexContext::CosmeticDomainItem,
                options,
                domain.value.span.or(domains.span).or(rule_span),
                true,
                result,
            );
        if !regex && !valid_domain(&domain.value.value) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!("invalid cosmetic domain {:?}", domain.value.value),
                domain.value.span.or(domains.span).or(rule_span),
            );
        }
    }
    if let Some(modifiers) = modifiers {
        let span = modifiers
            .first()
            .and_then(|modifier| modifier.span.or(modifier.name.span))
            .or(rule_span);
        if modifiers.is_empty() {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "modifier list must not be empty",
                span,
            );
        } else if syntax == AdblockSyntax::AdGuard {
            validate_modifiers(
                modifiers,
                options,
                ModifierScope::Cosmetic,
                exception,
                rule_span,
                result,
            );
        } else if syntax == AdblockSyntax::UBlockOrigin && allow_ubo_matches_path {
            if modifiers.len() != 1 {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "uBlock Origin cosmetic rules support one matches-path modifier",
                    span,
                );
                return;
            }
            let modifier = &modifiers[0];
            if !validate_registry_feature(
                options,
                SyntaxFeature::cosmetic_modifier(modifier.name.value.as_str()),
                ValidationErrorKind::UnsupportedPlatform,
                modifier.name.span.or(modifier.span).or(span),
                result,
            ) {
                return;
            }
            if modifier.name.value != "matches-path" {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "uBlock Origin cosmetic modifiers must be matches-path",
                    modifier.name.span.or(modifier.span).or(span),
                );
            } else if modifier
                .value
                .as_ref()
                .is_none_or(|value| value.value.is_empty())
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "uBlock Origin matches-path modifier requires a non-empty value",
                    modifier.span.or(span),
                );
            } else if let Some(value) = &modifier.value {
                validate_regex_input(
                    &value.value,
                    RegexContext::MatchesPath,
                    options,
                    value.span.or(modifier.span).or(span),
                    true,
                    result,
                );
            }
        } else {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "cosmetic modifiers are incompatible with this syntax",
                span,
            );
        }
    }
}

pub(super) fn validate_abp_positive_domain(
    domains: &DomainList,
    exception: bool,
    options: &ValidationOptions,
    rule_span: Option<SourceSpan>,
    kind: &str,
    result: &mut ValidationResult,
) {
    if options.platform.product() == crate::nodes::AdblockProduct::AdblockPlus
        && !exception
        && !has_abp_positive_domain(domains)
    {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!("Adblock Plus {kind} requires an active dotted or localhost domain"),
            rule_span.or(domains.span),
        );
    }
}

fn validate_element_separator(rule: &ElementHidingRule, result: &mut ValidationResult) {
    if rule.metadata.syntax == AdblockSyntax::AdGuard && rule.modifiers.is_none() {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "AdGuard element hiding requires cosmetic modifiers",
            rule.separator.span.or(rule.metadata.span),
        );
    }
    let compatible = matches!(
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
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::UBlockOrigin,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        ) | (
            AdblockSyntax::AdGuard,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::AdGuard,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        )
    );
    if !compatible {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "element-hiding separator is incompatible with syntax or exception state",
            rule.separator.span.or(rule.metadata.span),
        );
    }
}

fn validate_css_separator(rule: &CssInjectionRule, result: &mut ValidationResult) {
    if rule.metadata.syntax == AdblockSyntax::AdGuard
        && rule.modifiers.is_none()
        && matches!(
            rule.separator.value,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ElementHidingException
        )
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "AdGuard CSS injection with a normal separator requires modifiers",
            rule.separator.span.or(rule.metadata.span),
        );
    }
    let compatible = matches!(
        (rule.metadata.syntax, rule.exception, rule.separator.value),
        (
            AdblockSyntax::AdGuard,
            false,
            CosmeticRuleSeparator::AdGuardCssInjection
                | CosmeticRuleSeparator::AdGuardExtendedCssInjection
                | CosmeticRuleSeparator::ElementHiding,
        ) | (
            AdblockSyntax::AdGuard,
            true,
            CosmeticRuleSeparator::AdGuardCssInjectionException
                | CosmeticRuleSeparator::AdGuardExtendedCssInjectionException
                | CosmeticRuleSeparator::ElementHidingException,
        ) | (
            AdblockSyntax::UBlockOrigin,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::UBlockOrigin,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        ) | (
            AdblockSyntax::AdblockPlus,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::AdblockPlus,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        )
    );
    if !compatible {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "CSS separator is incompatible with syntax or exception state",
            rule.separator.span.or(rule.metadata.span),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_cosmetic_product(
    syntax: crate::nodes::AdblockSyntax,
    has_modifiers: bool,
    required_product: Option<crate::nodes::AdblockProduct>,
    kind: &str,
    options: &ValidationOptions,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) -> bool {
    if let Some(required_product) = required_product {
        if syntax.product() != Some(required_product) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "{kind} separator requires {} syntax",
                    required_product.as_str()
                ),
                span,
            );
            return false;
        }
        if !options.platform.accepts_syntax(syntax) {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                format!(
                    "{kind} syntax is not valid for target platform {}",
                    options.platform.as_str()
                ),
                span,
            );
            return false;
        }
    } else if syntax == crate::nodes::AdblockSyntax::Common
        && (has_modifiers || kind == "CSS-injection")
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!("{kind} AST cannot use Common syntax in this form"),
            span,
        );
        return false;
    }
    true
}

fn separator_is_exception(separator: crate::nodes::CosmeticRuleSeparator) -> bool {
    use crate::nodes::CosmeticRuleSeparator as S;
    matches!(
        separator,
        S::ElementHidingException
            | S::ExtendedCssElementHidingException
            | S::AdGuardExtendedCssInjectionException
            | S::AdGuardCssInjectionException
            | S::AdGuardScriptletInjectionException
            | S::AdblockPlusSnippetException
            | S::HtmlFilteringException
    )
}

pub(super) fn validate_selector_support(
    syntax: AdblockSyntax,
    options: &ValidationOptions,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let dialect = match syntax {
        AdblockSyntax::Common => SelectorDialect::CommonCss,
        AdblockSyntax::AdGuard => SelectorDialect::AdGuard,
        AdblockSyntax::UBlockOrigin => SelectorDialect::UBlockOrigin,
        AdblockSyntax::AdblockPlus => SelectorDialect::AdblockPlus,
    };
    validate_registry_feature(
        options,
        SyntaxFeature::selector_dialect(dialect),
        ValidationErrorKind::UnsupportedPlatform,
        span,
        result,
    );
}

fn validate_separator_kind(
    kind: &str,
    separator: crate::nodes::CosmeticRuleSeparator,
    allowed: &[crate::nodes::CosmeticRuleSeparator],
    separator_span: Option<SourceSpan>,
    rule_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    if !allowed.contains(&separator) {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "separator {:?} is not valid for a {kind} rule",
                separator.as_str()
            ),
            separator_span.or(rule_span),
        );
    }
}

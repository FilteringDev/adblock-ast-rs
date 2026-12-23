use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRule, CssInjectionRule, DomainList, ElementHidingRule,
    ElementHidingRuleBody, HtmlFilteringRule, HtmlFilteringRuleBody, JsInjectionRule, ModifierList,
};

use super::super::scriptlet::trimmed_range;
use super::super::selector::parse_selector_list;
use super::common::{
    CosmeticParseContext, metadata, reject_non_adguard_modifiers, separator_range, separator_value,
    value_at,
};
use super::css::parse_braced_css_body;
use super::path::parse_ubo_matches_path_modifiers;

pub(super) fn parse_element_rule(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    lexeme: &str,
    syntax: AdblockSyntax,
    modifiers: Option<ModifierList>,
    domains: DomainList,
) -> Result<CosmeticRule, ParseError> {
    let CosmeticParseContext {
        input,
        options,
        offsetter,
    } = context;
    reject_non_adguard_modifiers(&modifiers, syntax, offsetter)?;
    let parsed_path = parse_ubo_matches_path_modifiers(
        input, body_start, body_end, modifiers, options, offsetter,
    )?;
    let modifiers = parsed_path.modifiers;
    let body_start = parsed_path.body_start;
    let body_end = parsed_path.body_end;
    let syntax = if parsed_path.ubo {
        AdblockSyntax::UBlockOrigin
    } else {
        syntax
    };
    let (separator_start, separator_end) = separator_range(input, offsetter)?;
    let (separator, exception) =
        separator_value(lexeme, separator_start, separator_end, options, offsetter)?;
    let selector = value_at(
        input, body_start, body_end, body_start, body_end, options, offsetter,
    )?;
    let mut body = ElementHidingRuleBody {
        selector,
        span: None,
        raw: None,
    };
    if options.include_locations {
        body = body.with_span(offsetter.span(body_start, body_end)?);
    }
    if options.include_raw {
        body = body.with_raw(&input[body_start..body_end]);
    }
    Ok(CosmeticRule::ElementHiding(ElementHidingRule {
        metadata: metadata(syntax, input, options, offsetter)?,
        modifiers,
        domains,
        separator,
        exception,
        body,
    }))
}

pub(super) fn parse_js_rule(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    lexeme: &str,
    modifiers: Option<ModifierList>,
    domains: DomainList,
) -> Result<CosmeticRule, ParseError> {
    let CosmeticParseContext {
        input,
        options,
        offsetter,
    } = context;
    let (separator_start, separator_end) = separator_range(input, offsetter)?;
    let (separator, exception) =
        separator_value(lexeme, separator_start, separator_end, options, offsetter)?;
    let body = value_at(
        input, body_start, body_end, body_start, body_end, options, offsetter,
    )?;
    Ok(CosmeticRule::JsInjection(JsInjectionRule {
        metadata: metadata(AdblockSyntax::AdGuard, input, options, offsetter)?,
        modifiers,
        domains,
        separator,
        exception,
        body,
    }))
}

pub(super) fn parse_html_rule(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    lexeme: &str,
    strip_caret: bool,
    modifiers: Option<ModifierList>,
    domains: DomainList,
) -> Result<CosmeticRule, ParseError> {
    let CosmeticParseContext {
        input,
        options,
        offsetter,
    } = context;
    let syntax = if modifiers.is_some() {
        AdblockSyntax::AdGuard
    } else if strip_caret {
        AdblockSyntax::UBlockOrigin
    } else {
        AdblockSyntax::AdGuard
    };
    let (separator_start, separator_end) = separator_range(input, offsetter)?;
    let (separator, exception) =
        separator_value(lexeme, separator_start, separator_end, options, offsetter)?;
    let semantic_start = if strip_caret {
        body_start + 1
    } else {
        body_start
    };
    let (selector_start, selector_end) = trimmed_range(input, semantic_start, body_end);
    if selector_start == selector_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "HTML-filtering selector cannot be empty",
            semantic_start,
            body_end,
        ));
    }
    let selector = value_at(
        input,
        selector_start,
        selector_end,
        selector_start,
        selector_end,
        options,
        offsetter,
    )?;
    let mut body = HtmlFilteringRuleBody {
        selector,
        parsed_selector: if options.parse_html_filtering_bodies {
            Some(parse_selector_list(
                input,
                selector_start,
                selector_end,
                options,
                offsetter,
            )?)
        } else {
            None
        },
        span: None,
        raw: None,
    };
    if options.include_locations {
        body = body.with_span(offsetter.span(body_start, body_end)?);
    }
    if options.include_raw {
        body = body.with_raw(&input[body_start..body_end]);
    }
    Ok(CosmeticRule::HtmlFiltering(HtmlFilteringRule {
        metadata: metadata(syntax, input, options, offsetter)?,
        modifiers,
        domains,
        separator,
        exception,
        body,
    }))
}

pub(super) fn parse_braced_css_rule(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    lexeme: &str,
    syntax: AdblockSyntax,
    modifiers: Option<ModifierList>,
    domains: DomainList,
) -> Result<CosmeticRule, ParseError> {
    let CosmeticParseContext {
        input,
        options,
        offsetter,
    } = context;
    reject_non_adguard_modifiers(&modifiers, syntax, offsetter)?;
    let body = parse_braced_css_body(input, body_start, body_end, options, offsetter, syntax)?;
    let (separator_start, separator_end) = separator_range(input, offsetter)?;
    let (separator, exception) =
        separator_value(lexeme, separator_start, separator_end, options, offsetter)?;
    Ok(CosmeticRule::CssInjection(CssInjectionRule {
        metadata: metadata(syntax, input, options, offsetter)?,
        modifiers,
        domains,
        separator,
        exception,
        body,
    }))
}

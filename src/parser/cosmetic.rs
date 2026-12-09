use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRule, CosmeticRuleSeparator, CssInjectionRule, CssInjectionRuleBody,
    ElementHidingRule, ElementHidingRuleBody, HtmlFilteringRule, HtmlFilteringRuleBody,
    JsInjectionRule, Modifier, ModifierList, RawSource, RuleMetadata, Value,
};
use crate::utils::is_escaped_at;

use super::ParserOptions;
use super::scriptlet::{
    Offsetter, find_cosmetic_separator, is_comment_rule, looks_like_css_injection,
    looks_like_ubo_scriptlet, parse_cosmetic_pattern, parse_scriptlet_rule_at, reject_comment,
    reject_line_break, trimmed_range,
};
use super::selector::parse_selector_list;

#[derive(Copy, Clone)]
struct CosmeticParseContext<'a> {
    input: &'a str,
    options: &'a ParserOptions,
    offsetter: Offsetter,
}

/// Parses one supported cosmetic filtering rule.
///
/// The direct entry point is always strict. The input must contain one rule
/// without its line ending. Body values retain semantic text and optional
/// lexical state according to `options`.
///
/// # Errors
///
/// Returns a typed error for malformed, empty, unsupported, or syntax-disabled
/// cosmetic input.
pub fn parse_cosmetic_rule(
    input: &str,
    options: &ParserOptions,
) -> Result<CosmeticRule, ParseError> {
    parse_cosmetic_rule_at(input, options, 0)
}

/// Parses one cosmetic rule using `base_offset` for spans and diagnostics.
///
/// # Errors
///
/// Returns a typed parse error for malformed input or offset overflow.
pub fn parse_cosmetic_rule_at(
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
) -> Result<CosmeticRule, ParseError> {
    let offsetter = Offsetter::new(base_offset, input)?;
    reject_line_break(input, offsetter)?;
    reject_comment(input, offsetter)?;

    let (separator_start, separator_end, lexeme) =
        find_cosmetic_separator(input).ok_or_else(|| {
            offsetter.error(
                ParseErrorKind::UnsupportedSyntax,
                "cosmetic separator not found",
                0,
                input.len(),
            )
        })?;
    let (body_start, body_end) = trimmed_range(input, separator_end, input.len());
    if body_start == body_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "cosmetic rule body cannot be empty",
            separator_end,
            separator_end,
        ));
    }
    let body_text = &input[body_start..body_end];

    if matches!(lexeme, "#%#" | "#@%#") && body_text.starts_with("//scriptlet") {
        return parse_scriptlet_rule_at(input, options, base_offset).map(CosmeticRule::Scriptlet);
    }
    if matches!(lexeme, "##" | "#@#") && looks_like_ubo_scriptlet(body_text) {
        return parse_scriptlet_rule_at(input, options, base_offset).map(CosmeticRule::Scriptlet);
    }
    if matches!(lexeme, "#$#" | "#@$#") && !looks_like_css_injection(body_text) {
        if !options.parse_abp_specific_rules {
            return Err(offsetter.error(
                ParseErrorKind::UnsupportedSyntax,
                "Adblock Plus-specific snippet parsing is disabled",
                separator_start,
                separator_end,
            ));
        }
        return parse_scriptlet_rule_at(input, options, base_offset).map(CosmeticRule::Scriptlet);
    }

    let (modifiers, domains) = parse_cosmetic_pattern(input, separator_start, options, offsetter)?;
    let context = CosmeticParseContext {
        input,
        options,
        offsetter,
    };

    match lexeme {
        "##" | "#@#" if body_text.starts_with('^') => {
            require_ubo(options, separator_start, separator_end, offsetter)?;
            reject_modifiers(
                &modifiers,
                "uBlock Origin HTML filtering",
                offsetter,
                separator_start,
            )?;
            parse_html_rule(
                context, body_start, body_end, lexeme, true, modifiers, domains,
            )
        }
        "##" | "#@#" if looks_like_ubo_css(body_text) => {
            require_ubo(options, separator_start, separator_end, offsetter)?;
            reject_modifiers(
                &modifiers,
                "uBlock Origin CSS injection",
                offsetter,
                separator_start,
            )?;
            parse_ubo_css_rule(context, body_start, body_end, lexeme, modifiers, domains)
        }
        "##" | "#@#" if looks_like_css_injection(body_text) => {
            if modifiers.is_none() && !options.parse_abp_specific_rules {
                return Err(offsetter.error(
                    ParseErrorKind::UnsupportedSyntax,
                    "Adblock Plus-specific CSS parsing is disabled",
                    separator_start,
                    separator_end,
                ));
            }
            parse_braced_css_rule(
                context,
                body_start,
                body_end,
                lexeme,
                if modifiers.is_some() {
                    AdblockSyntax::AdGuard
                } else {
                    AdblockSyntax::AdblockPlus
                },
                modifiers,
                domains,
            )
        }
        "##" | "#@#" => parse_element_rule(
            context,
            body_start,
            body_end,
            lexeme,
            cosmetic_syntax(&modifiers),
            modifiers,
            domains,
        ),
        "#?#" | "#@?#" if looks_like_ubo_css(body_text) => {
            require_ubo(options, separator_start, separator_end, offsetter)?;
            reject_modifiers(
                &modifiers,
                "uBlock Origin CSS injection",
                offsetter,
                separator_start,
            )?;
            parse_ubo_css_rule(context, body_start, body_end, lexeme, modifiers, domains)
        }
        "#?#" | "#@?#" if looks_like_css_injection(body_text) => {
            if modifiers.is_none() && !options.parse_abp_specific_rules {
                return Err(offsetter.error(
                    ParseErrorKind::UnsupportedSyntax,
                    "Adblock Plus-specific CSS parsing is disabled",
                    separator_start,
                    separator_end,
                ));
            }
            parse_braced_css_rule(
                context,
                body_start,
                body_end,
                lexeme,
                if modifiers.is_some() {
                    AdblockSyntax::AdGuard
                } else {
                    AdblockSyntax::AdblockPlus
                },
                modifiers,
                domains,
            )
        }
        "#?#" | "#@?#" => parse_element_rule(
            context,
            body_start,
            body_end,
            lexeme,
            cosmetic_syntax(&modifiers),
            modifiers,
            domains,
        ),
        "#$?#" | "#@$?#" => parse_braced_css_rule(
            context,
            body_start,
            body_end,
            lexeme,
            AdblockSyntax::AdGuard,
            modifiers,
            domains,
        ),
        "#$#" | "#@$#" => parse_braced_css_rule(
            context,
            body_start,
            body_end,
            lexeme,
            AdblockSyntax::AdGuard,
            modifiers,
            domains,
        ),
        "#%#" | "#@%#" => parse_js_rule(context, body_start, body_end, lexeme, modifiers, domains),
        "$$" | "$@$" => parse_html_rule(
            context, body_start, body_end, lexeme, false, modifiers, domains,
        ),
        _ => Err(offsetter.error(
            ParseErrorKind::UnsupportedSyntax,
            "unsupported cosmetic separator",
            separator_start,
            separator_end,
        )),
    }
}

pub(crate) fn syntax_hint(input: &str) -> AdblockSyntax {
    if is_comment_rule(input) {
        return AdblockSyntax::Common;
    }
    let Some((_, end, lexeme)) = find_cosmetic_separator(input) else {
        return AdblockSyntax::Common;
    };
    let (body_start, body_end) = trimmed_range(input, end, input.len());
    let body = &input[body_start..body_end];
    let (pattern_start, pattern_end) = trimmed_range(input, 0, end - lexeme.len());
    if input[pattern_start..pattern_end].starts_with("[$") {
        return AdblockSyntax::AdGuard;
    }
    match lexeme {
        "#%#" | "#@%#" | "#$?#" | "#@$?#" | "$$" | "$@$" => AdblockSyntax::AdGuard,
        "##" | "#@#" | "#?#" | "#@?#"
            if looks_like_ubo_scriptlet(body)
                || body.starts_with('^')
                || looks_like_ubo_css(body)
                || body.as_bytes().starts_with(b":matches-path")
                || body.as_bytes().starts_with(b":not(:matches-path") =>
        {
            AdblockSyntax::UBlockOrigin
        }
        "##" | "#@#" | "#?#" | "#@?#" if looks_like_css_injection(body) => {
            AdblockSyntax::AdblockPlus
        }
        "#$#" | "#@$#" if looks_like_css_injection(body) => AdblockSyntax::AdGuard,
        "#$#" | "#@$#" => AdblockSyntax::AdblockPlus,
        _ => AdblockSyntax::Common,
    }
}

fn require_ubo(
    options: &ParserOptions,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if options.parse_ubo_specific_rules {
        Ok(())
    } else {
        Err(offsetter.error(
            ParseErrorKind::UnsupportedSyntax,
            "uBlock Origin-specific cosmetic parsing is disabled",
            start,
            end,
        ))
    }
}

fn reject_modifiers(
    modifiers: &Option<crate::nodes::ModifierList>,
    body: &str,
    offsetter: Offsetter,
    separator_start: usize,
) -> Result<(), ParseError> {
    if modifiers.is_some() {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            format!("AdGuard cosmetic modifiers cannot be combined with {body}"),
            0,
            separator_start,
        ));
    }
    Ok(())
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

fn separator_value(
    lexeme: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<(Value<CosmeticRuleSeparator>, bool), ParseError> {
    let (separator, exception) = match lexeme {
        "##" => (CosmeticRuleSeparator::ElementHiding, false),
        "#@#" => (CosmeticRuleSeparator::ElementHidingException, true),
        "#?#" => (CosmeticRuleSeparator::ExtendedCssElementHiding, false),
        "#@?#" => (
            CosmeticRuleSeparator::ExtendedCssElementHidingException,
            true,
        ),
        "#$?#" => (CosmeticRuleSeparator::AdGuardExtendedCssInjection, false),
        "#@$?#" => (
            CosmeticRuleSeparator::AdGuardExtendedCssInjectionException,
            true,
        ),
        "#$#" => (CosmeticRuleSeparator::AdGuardCssInjection, false),
        "#@$#" => (CosmeticRuleSeparator::AdGuardCssInjectionException, true),
        "#%#" => (CosmeticRuleSeparator::AdGuardScriptletInjection, false),
        "#@%#" => (
            CosmeticRuleSeparator::AdGuardScriptletInjectionException,
            true,
        ),
        "$$" => (CosmeticRuleSeparator::HtmlFiltering, false),
        "$@$" => (CosmeticRuleSeparator::HtmlFilteringException, true),
        _ => {
            return Err(offsetter.error(
                ParseErrorKind::UnsupportedSyntax,
                "unknown cosmetic separator",
                start,
                end,
            ));
        }
    };
    let mut value = Value::new(separator);
    if options.include_locations {
        value = value.with_span(offsetter.span(start, end)?);
    }
    if options.include_raw {
        value = value.with_raw(lexeme);
    }
    Ok((value, exception))
}

fn parse_element_rule(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    lexeme: &str,
    syntax: AdblockSyntax,
    modifiers: Option<crate::nodes::ModifierList>,
    domains: crate::nodes::DomainList,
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

fn parse_js_rule(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    lexeme: &str,
    modifiers: Option<crate::nodes::ModifierList>,
    domains: crate::nodes::DomainList,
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

fn parse_html_rule(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    lexeme: &str,
    strip_caret: bool,
    modifiers: Option<crate::nodes::ModifierList>,
    domains: crate::nodes::DomainList,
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

fn parse_braced_css_rule(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    lexeme: &str,
    syntax: AdblockSyntax,
    modifiers: Option<crate::nodes::ModifierList>,
    domains: crate::nodes::DomainList,
) -> Result<CosmeticRule, ParseError> {
    let CosmeticParseContext {
        input,
        options,
        offsetter,
    } = context;
    reject_non_adguard_modifiers(&modifiers, syntax, offsetter)?;
    let body = parse_braced_css_body(input, body_start, body_end, options, offsetter)?;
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

fn cosmetic_syntax(modifiers: &Option<crate::nodes::ModifierList>) -> AdblockSyntax {
    if modifiers.is_some() {
        AdblockSyntax::AdGuard
    } else {
        AdblockSyntax::Common
    }
}

struct ParsedUboPath {
    modifiers: Option<ModifierList>,
    body_start: usize,
    body_end: usize,
    ubo: bool,
}

#[derive(Copy, Clone)]
struct MatchesPathPseudo {
    start: usize,
    end: usize,
    argument_start: usize,
    argument_end: usize,
    exception: bool,
}

fn parse_ubo_matches_path_modifiers(
    input: &str,
    body_start: usize,
    body_end: usize,
    modifiers: Option<ModifierList>,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ParsedUboPath, ParseError> {
    let paths = matches_path_pseudos(input, body_start, body_end, offsetter)?;
    if paths.is_empty() {
        return Ok(ParsedUboPath {
            modifiers,
            body_start,
            body_end,
            ubo: false,
        });
    }
    if !options.parse_ubo_specific_rules {
        return Err(offsetter.error(
            ParseErrorKind::UnsupportedSyntax,
            "uBlock Origin-specific cosmetic parsing is disabled",
            paths[0].start,
            paths[0].end,
        ));
    }
    if modifiers.is_some() {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "AdGuard modifiers cannot be combined with :matches-path()",
            body_start,
            paths[0].end,
        ));
    }
    if paths.len() > 1 {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            ":matches-path() modifier cannot be repeated",
            paths[1].start,
            paths[1].end,
        ));
    }
    let path = paths[0];
    if path.start != body_start {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            ":matches-path() modifier must prefix the selector",
            path.start,
            path.end,
        ));
    }
    let (value_start, value_end) = trimmed_range(input, path.argument_start, path.argument_end);
    if value_start == value_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            ":matches-path() requires a value",
            path.argument_start,
            path.argument_end,
        ));
    }

    let mut value: Value<String> = Value::new(&input[value_start..value_end]);
    if options.include_raw {
        value = value.with_raw(&input[value_start..value_end]);
    }
    if options.include_locations {
        value = value.with_span(offsetter.span(value_start, value_end)?);
    }
    let mut modifier = Modifier::new("matches-path")
        .with_value(value.value.clone())
        .with_exception(path.exception);
    modifier.value = Some(value);
    if options.include_locations {
        modifier.span = Some(offsetter.span(path.start, path.end)?);
    }
    if options.include_raw {
        modifier.raw = Some(input[path.start..path.end].to_owned());
    }
    let mut list = ModifierList::new(vec![modifier]);
    if options.include_locations {
        list = list.with_span(offsetter.span(path.start, path.end)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[path.start..path.end]);
    }
    let (body_start, body_end) = trimmed_range(input, path.end, body_end);
    if body_start == body_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "uBlock Origin cosmetic selector cannot be empty after :matches-path()",
            path.end,
            body_end,
        ));
    }
    Ok(ParsedUboPath {
        modifiers: Some(list),
        body_start,
        body_end,
        ubo: true,
    })
}

fn matches_path_pseudos(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<Vec<MatchesPathPseudo>, ParseError> {
    const DIRECT: &[u8] = b":matches-path";
    const NEGATED: &[u8] = b":not(:matches-path";
    let bytes = input.as_bytes();
    let mut pseudos = Vec::new();
    let mut stack = Vec::new();
    let mut quote = None;
    let mut index = start;
    while index < end {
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
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if stack.is_empty() {
            let (open, exception) = if bytes[index..end].starts_with(NEGATED)
                && bytes.get(index + NEGATED.len()) == Some(&b'(')
            {
                (index + NEGATED.len(), true)
            } else if bytes[index..end].starts_with(DIRECT)
                && bytes.get(index + DIRECT.len()) == Some(&b'(')
            {
                (index + DIRECT.len(), false)
            } else {
                (usize::MAX, false)
            };
            if open != usize::MAX {
                let close = matching_pair(input, open, end, offsetter)?;
                let pseudo_end = if exception {
                    if bytes.get(close + 1) != Some(&b')') {
                        return Err(offsetter.error(
                            ParseErrorKind::UnbalancedDelimiter,
                            ":not(:matches-path()) is missing its closing ')'",
                            close + 1,
                            close + 2,
                        ));
                    }
                    close + 2
                } else {
                    close + 1
                };
                pseudos.push(MatchesPathPseudo {
                    start: index,
                    end: pseudo_end,
                    argument_start: open + 1,
                    argument_end: close,
                    exception,
                });
                index = pseudo_end;
                continue;
            }
        }
        match byte {
            b'(' | b'[' | b'{' => stack.push((byte, index)),
            b')' => close_nested(b')', b'(', index, &mut stack, offsetter)?,
            b']' => close_nested(b']', b'[', index, &mut stack, offsetter)?,
            b'}' => close_nested(b'}', b'{', index, &mut stack, offsetter)?,
            _ => {}
        }
        index += 1;
    }
    Ok(pseudos)
}

fn parse_ubo_css_rule(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    lexeme: &str,
    modifiers: Option<crate::nodes::ModifierList>,
    domains: crate::nodes::DomainList,
) -> Result<CosmeticRule, ParseError> {
    let CosmeticParseContext {
        input,
        options,
        offsetter,
    } = context;
    let parsed_path = parse_ubo_matches_path_modifiers(
        input, body_start, body_end, modifiers, options, offsetter,
    )?;
    let modifiers = parsed_path.modifiers;
    let body_start = parsed_path.body_start;
    let body_end = parsed_path.body_end;
    let body = parse_ubo_css_body(input, body_start, body_end, options, offsetter)?;
    let (separator_start, separator_end) = separator_range(input, offsetter)?;
    let (separator, exception) =
        separator_value(lexeme, separator_start, separator_end, options, offsetter)?;
    Ok(CosmeticRule::CssInjection(CssInjectionRule {
        metadata: metadata(AdblockSyntax::UBlockOrigin, input, options, offsetter)?,
        modifiers,
        domains,
        separator,
        exception,
        body,
    }))
}

fn separator_range(input: &str, offsetter: Offsetter) -> Result<(usize, usize), ParseError> {
    find_cosmetic_separator(input)
        .map(|(start, end, _)| (start, end))
        .ok_or_else(|| {
            offsetter.error(
                ParseErrorKind::InvalidConfiguration,
                "cosmetic separator disappeared during parsing",
                0,
                input.len(),
            )
        })
}

fn reject_non_adguard_modifiers(
    modifiers: &Option<crate::nodes::ModifierList>,
    syntax: AdblockSyntax,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if modifiers.is_some()
        && matches!(
            syntax,
            AdblockSyntax::UBlockOrigin | AdblockSyntax::AdblockPlus
        )
    {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "AdGuard cosmetic modifiers are incompatible with this syntax",
            0,
            0,
        ));
    }
    Ok(())
}

fn parse_braced_css_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<CssInjectionRuleBody, ParseError> {
    let context = CosmeticParseContext {
        input,
        options,
        offsetter,
    };
    let mut content_start = body_start;
    if input[body_start..body_end].starts_with("@media") {
        content_start = body_start + "@media".len();
        let outer_open =
            find_first_top_level_open_brace(input, content_start, body_end, offsetter)?;
        let outer_close = matching_pair(input, outer_open, body_end, offsetter)?;
        require_only_whitespace(input, outer_close + 1, body_end, offsetter)?;
        let (query_start, query_end) = trimmed_range(input, content_start, outer_open);
        if query_start == query_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "CSS media query cannot be empty",
                content_start,
                outer_open,
            ));
        }
        let media = Some(value_at(
            input,
            query_start,
            query_end,
            query_start,
            query_end,
            options,
            offsetter,
        )?);
        let (inner_start, inner_end) = trimmed_range(input, outer_open + 1, outer_close);
        if inner_start == inner_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "CSS media block cannot be empty",
                outer_open + 1,
                outer_close,
            ));
        }
        content_start = inner_start;
        let inner_open = find_first_top_level_open_brace(input, inner_start, inner_end, offsetter)?;
        let inner_close = matching_pair(input, inner_open, inner_end, offsetter)?;
        require_only_whitespace(input, inner_close + 1, inner_end, offsetter)?;
        return finish_css_body(
            context,
            body_start,
            body_end,
            content_start,
            inner_open,
            inner_close,
            media,
        );
    }

    let open = find_first_top_level_open_brace(input, content_start, body_end, offsetter)?;
    let close = matching_pair(input, open, body_end, offsetter)?;
    require_only_whitespace(input, close + 1, body_end, offsetter)?;
    finish_css_body(context, body_start, body_end, body_start, open, close, None)
}

fn finish_css_body(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    selector_limit: usize,
    open: usize,
    close: usize,
    media_query: Option<Value<String>>,
) -> Result<CssInjectionRuleBody, ParseError> {
    let CosmeticParseContext {
        input,
        options,
        offsetter,
    } = context;
    let (selector_start, selector_end) = trimmed_range(input, selector_limit, open);
    if selector_start == selector_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "CSS injection selector cannot be empty",
            selector_limit,
            open,
        ));
    }
    let (declarations_start, declarations_end) = trimmed_range(input, open + 1, close);
    if declarations_start == declarations_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "CSS injection declarations cannot be empty",
            open + 1,
            close,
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
    let remove = is_remove_declaration(&input[declarations_start..declarations_end]);
    let declarations = if remove {
        let mut value = Value::new("");
        if options.include_raw {
            value = value.with_raw(&input[declarations_start..declarations_end]);
        }
        if options.include_locations {
            value = value.with_span(offsetter.span(declarations_start, declarations_end)?);
        }
        value
    } else {
        value_at(
            input,
            declarations_start,
            declarations_end,
            declarations_start,
            declarations_end,
            options,
            offsetter,
        )?
    };
    let mut body = CssInjectionRuleBody {
        media_query,
        selector,
        declarations,
        remove,
        span: None,
        raw: None,
    };
    if options.include_locations {
        body = body.with_span(offsetter.span(body_start, body_end)?);
    }
    if options.include_raw {
        body = body.with_raw(&input[body_start..body_end]);
    }
    Ok(body)
}

fn is_remove_declaration(input: &str) -> bool {
    let text = input
        .trim_matches(|character: char| character.is_ascii_whitespace())
        .strip_suffix(';')
        .unwrap_or(input.trim_matches(|character: char| character.is_ascii_whitespace()))
        .trim_matches(|character: char| character.is_ascii_whitespace());
    let Some((name, value)) = text.split_once(':') else {
        return false;
    };
    name.trim() == "remove" && value.trim() == "true"
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PseudoKind {
    Media,
    Style,
    Remove,
}

#[derive(Copy, Clone, Debug)]
struct Pseudo {
    kind: PseudoKind,
    start: usize,
    end: usize,
    argument_start: usize,
    argument_end: usize,
}

fn parse_ubo_css_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<CssInjectionRuleBody, ParseError> {
    let pseudos = top_level_pseudos(input, body_start, body_end, offsetter)?;
    let action: Vec<_> = pseudos
        .iter()
        .copied()
        .filter(|pseudo| pseudo.kind != PseudoKind::Media)
        .collect();
    if action.len() > 1 {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "uBlock Origin CSS injection supports one action pseudo",
            action[1].start,
            action[1].end,
        ));
    }
    if let Some(action) = action.first()
        && action.end != body_end
    {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "uBlock Origin action pseudo must be final",
            action.start,
            action.end,
        ));
    }
    let media: Vec<_> = pseudos
        .iter()
        .copied()
        .filter(|pseudo| pseudo.kind == PseudoKind::Media)
        .collect();
    if media.len() > 1 {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "uBlock Origin CSS injection supports one media pseudo",
            media[1].start,
            media[1].end,
        ));
    }

    let action = action.first().copied();
    let selector_end = action.map_or(body_end, |pseudo| pseudo.start);
    let (selector_start, selector_end) = if let Some(media) = media.first().copied() {
        if media.start == body_start {
            (media.end, selector_end)
        } else if media.end == selector_end {
            (body_start, media.start)
        } else {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                ":matches-media() must prefix the selector or follow it immediately",
                media.start,
                media.end,
            ));
        }
    } else {
        (body_start, selector_end)
    };
    let (selector_start, selector_end) = trimmed_range(input, selector_start, selector_end);
    if selector_start == selector_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "uBlock Origin CSS selector cannot be empty",
            selector_start,
            selector_end,
        ));
    }

    let media_query = if let Some(media) = media.first() {
        let (start, end) = trimmed_range(input, media.argument_start, media.argument_end);
        if start == end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                ":matches-media() query cannot be empty",
                media.argument_start,
                media.argument_end,
            ));
        }
        Some(value_at(input, start, end, start, end, options, offsetter)?)
    } else {
        None
    };

    let selector = value_at(
        input,
        selector_start,
        selector_end,
        selector_start,
        selector_end,
        options,
        offsetter,
    )?;
    let (declarations, remove) = match action.map(|pseudo| pseudo.kind) {
        Some(PseudoKind::Remove) => {
            let action = action.expect("action kind came from action");
            let (start, end) = trimmed_range(input, action.argument_start, action.argument_end);
            if start != end {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    ":remove() does not accept arguments",
                    start,
                    end,
                ));
            }
            (empty_value(start, options, offsetter)?, true)
        }
        Some(PseudoKind::Style) => {
            let action = action.expect("action kind came from action");
            let (start, end) = trimmed_range(input, action.argument_start, action.argument_end);
            if start == end {
                return Err(offsetter.error(
                    ParseErrorKind::ExpectedToken,
                    ":style() declarations cannot be empty",
                    start,
                    end,
                ));
            }
            (
                value_at(input, start, end, start, end, options, offsetter)?,
                false,
            )
        }
        Some(PseudoKind::Media) | None => (empty_value(selector_end, options, offsetter)?, false),
    };

    let mut body = CssInjectionRuleBody {
        media_query,
        selector,
        declarations,
        remove,
        span: None,
        raw: None,
    };
    if options.include_locations {
        body = body.with_span(offsetter.span(body_start, body_end)?);
    }
    if options.include_raw {
        body = body.with_raw(&input[body_start..body_end]);
    }
    Ok(body)
}

fn looks_like_ubo_css(input: &str) -> bool {
    find_any_top_level_pseudo(input)
}

const UBO_PSEUDO_NAMES: &[(&[u8], PseudoKind)] = &[
    (b":matches-media", PseudoKind::Media),
    (b":style", PseudoKind::Style),
    (b":remove", PseudoKind::Remove),
];

fn find_any_top_level_pseudo(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut quote = None;
    let mut stack = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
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
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if stack.is_empty()
            && UBO_PSEUDO_NAMES
                .iter()
                .any(|(name, _)| bytes[index..].starts_with(name))
        {
            return true;
        }
        match byte {
            b'(' | b'[' | b'{' => stack.push(byte),
            b')' => {
                if stack.last() != Some(&b'(') {
                    return false;
                }
                stack.pop();
            }
            b']' => {
                if stack.last() != Some(&b'[') {
                    return false;
                }
                stack.pop();
            }
            b'}' => {
                if stack.last() != Some(&b'{') {
                    return false;
                }
                stack.pop();
            }
            _ => {}
        }
        index += 1;
    }
    false
}

fn top_level_pseudos(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<Vec<Pseudo>, ParseError> {
    let bytes = input.as_bytes();
    let mut pseudos = Vec::new();
    let mut stack = Vec::new();
    let mut quote = None;
    let mut quote_start = None;
    let mut index = start;
    while index < end {
        let byte = bytes[index];
        if is_escaped_at(input, index) {
            index += 1;
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
                quote_start = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            quote_start = Some(index);
            index += 1;
            continue;
        }
        if stack.is_empty() {
            let recognized = UBO_PSEUDO_NAMES
                .iter()
                .copied()
                .find(|(name, _)| bytes[index..end].starts_with(name));
            if let Some((name, kind)) = recognized
                && bytes.get(index + name.len()) == Some(&b'(')
            {
                let open = index + name.len();
                let close = matching_pair(input, open, end, offsetter)?;
                pseudos.push(Pseudo {
                    kind,
                    start: index,
                    end: close + 1,
                    argument_start: open + 1,
                    argument_end: close,
                });
                index = close + 1;
                continue;
            }
        }
        match byte {
            b'(' | b'[' | b'{' => stack.push((byte, index)),
            b')' => close_nested(b')', b'(', index, &mut stack, offsetter)?,
            b']' => close_nested(b']', b'[', index, &mut stack, offsetter)?,
            b'}' => close_nested(b'}', b'{', index, &mut stack, offsetter)?,
            _ => {}
        }
        index += 1;
    }
    if let Some(quote_start) = quote_start {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "uBlock Origin cosmetic quote is not closed",
            quote_start,
            quote_start + 1,
        ));
    }
    if let Some((_, open)) = stack.last().copied() {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "uBlock Origin cosmetic delimiter is not closed",
            open,
            open + 1,
        ));
    }
    Ok(pseudos)
}

fn close_nested(
    close: u8,
    expected_open: u8,
    index: usize,
    stack: &mut Vec<(u8, usize)>,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if stack.last().is_some_and(|(open, _)| *open == expected_open) {
        stack.pop();
        Ok(())
    } else {
        Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            format!("unmatched '{}'", char::from(close)),
            index,
            index + 1,
        ))
    }
}

fn find_first_top_level_open_brace(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    let bytes = input.as_bytes();
    let mut stack = Vec::new();
    let mut quote = None;
    let mut quote_start = None;
    for (index, byte) in bytes.iter().copied().enumerate().take(end).skip(start) {
        if is_escaped_at(input, index) {
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
                quote_start = None;
            }
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            quote_start = Some(index);
            continue;
        }
        match byte {
            b'{' if stack.is_empty() => return Ok(index),
            b'(' | b'[' => stack.push((byte, index)),
            b')' => close_nested(b')', b'(', index, &mut stack, offsetter)?,
            b']' => close_nested(b']', b'[', index, &mut stack, offsetter)?,
            b'}' => {
                return Err(offsetter.error(
                    ParseErrorKind::UnbalancedDelimiter,
                    "unmatched '}'",
                    index,
                    index + 1,
                ));
            }
            _ => {}
        }
    }
    if let Some(quote_start) = quote_start {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "CSS quote is not closed",
            quote_start,
            quote_start + 1,
        ));
    }
    if let Some((_, open)) = stack.last() {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "CSS selector delimiter is not closed",
            *open,
            *open + 1,
        ));
    }
    Err(offsetter.error(
        ParseErrorKind::InvalidSyntax,
        "CSS injection body is missing '{'",
        start,
        end,
    ))
}

fn matching_pair(
    input: &str,
    open: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    let expected = match input.as_bytes().get(open) {
        Some(b'(') => b')',
        Some(b'[') => b']',
        Some(b'{') => b'}',
        _ => {
            return Err(offsetter.error(
                ParseErrorKind::InvalidConfiguration,
                "delimiter matcher requires an opening delimiter",
                open,
                open + 1,
            ));
        }
    };
    let mut stack = vec![(input.as_bytes()[open], open)];
    let mut quote = None;
    let mut quote_start = None;
    for index in open + 1..end {
        if is_escaped_at(input, index) {
            continue;
        }
        let byte = input.as_bytes()[index];
        if let Some(current) = quote {
            if byte == current {
                quote = None;
                quote_start = None;
            }
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            quote_start = Some(index);
            continue;
        }
        match byte {
            b'(' | b'[' | b'{' => stack.push((byte, index)),
            b')' => close_nested(b')', b'(', index, &mut stack, offsetter)?,
            b']' => close_nested(b']', b'[', index, &mut stack, offsetter)?,
            b'}' => close_nested(b'}', b'{', index, &mut stack, offsetter)?,
            _ => {}
        }
        if stack.is_empty() {
            if expected == byte {
                return Ok(index);
            }
            return Err(offsetter.error(
                ParseErrorKind::UnbalancedDelimiter,
                "cosmetic delimiters are mismatched",
                index,
                index + 1,
            ));
        }
    }
    if let Some(quote_start) = quote_start {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "cosmetic quote is not closed",
            quote_start,
            quote_start + 1,
        ));
    }
    Err(offsetter.error(
        ParseErrorKind::UnbalancedDelimiter,
        format!("'{}' is not closed", char::from(expected)),
        open,
        open + 1,
    ))
}

fn require_only_whitespace(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if trimmed_range(input, start, end).0 != end {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "unexpected CSS content after closing block",
            start,
            end,
        ));
    }
    Ok(())
}

fn empty_value(
    position: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Value<String>, ParseError> {
    let mut value = Value::new("");
    if options.include_locations {
        value = value.with_span(offsetter.span(position, position)?);
    }
    if options.include_raw {
        value = value.with_raw("");
    }
    Ok(value)
}

fn value_at(
    input: &str,
    value_start: usize,
    value_end: usize,
    span_start: usize,
    span_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Value<String>, ParseError> {
    let mut value = Value::new(&input[value_start..value_end]);
    if options.include_locations {
        value = value.with_span(offsetter.span(span_start, span_end)?);
    }
    if options.include_raw {
        value = value.with_raw(&input[span_start..span_end]);
    }
    Ok(value)
}

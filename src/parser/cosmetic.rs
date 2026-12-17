mod common;
mod css;
mod path;
mod rules;
mod scanner;
mod ubo_css;

use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{AdblockSyntax, CosmeticRule};

use super::ParserOptions;
use super::scriptlet::{
    Offsetter, find_cosmetic_separator, is_comment_rule, looks_like_css_injection,
    looks_like_ubo_scriptlet, parse_cosmetic_pattern, parse_scriptlet_rule_at, reject_comment,
    reject_line_break, trimmed_range,
};
use common::{CosmeticParseContext, cosmetic_syntax, reject_modifiers, require_ubo};
use scanner::looks_like_ubo_css;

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
            rules::parse_html_rule(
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
            path::parse_ubo_css_rule(context, body_start, body_end, lexeme, modifiers, domains)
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
            rules::parse_braced_css_rule(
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
        "##" | "#@#" => {
            let syntax = cosmetic_syntax(&modifiers, &domains);
            if syntax == AdblockSyntax::UBlockOrigin {
                require_ubo(options, separator_start, separator_end, offsetter)?;
            }
            rules::parse_element_rule(
                context, body_start, body_end, lexeme, syntax, modifiers, domains,
            )
        }
        "#?#" | "#@?#" if looks_like_ubo_css(body_text) => {
            require_ubo(options, separator_start, separator_end, offsetter)?;
            reject_modifiers(
                &modifiers,
                "uBlock Origin CSS injection",
                offsetter,
                separator_start,
            )?;
            path::parse_ubo_css_rule(context, body_start, body_end, lexeme, modifiers, domains)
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
            rules::parse_braced_css_rule(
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
        "#?#" | "#@?#" => {
            let syntax = cosmetic_syntax(&modifiers, &domains);
            if syntax == AdblockSyntax::UBlockOrigin {
                require_ubo(options, separator_start, separator_end, offsetter)?;
            }
            rules::parse_element_rule(
                context, body_start, body_end, lexeme, syntax, modifiers, domains,
            )
        }
        "#$?#" | "#@$?#" => rules::parse_braced_css_rule(
            context,
            body_start,
            body_end,
            lexeme,
            AdblockSyntax::AdGuard,
            modifiers,
            domains,
        ),
        "#$#" | "#@$#" => rules::parse_braced_css_rule(
            context,
            body_start,
            body_end,
            lexeme,
            AdblockSyntax::AdGuard,
            modifiers,
            domains,
        ),
        "#%#" | "#@%#" => {
            rules::parse_js_rule(context, body_start, body_end, lexeme, modifiers, domains)
        }
        "$$" | "$@$" => rules::parse_html_rule(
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
    if Offsetter::new(0, input)
        .ok()
        .and_then(|offsetter| {
            parse_cosmetic_pattern(
                input,
                end - lexeme.len(),
                &super::ParserOptions::default(),
                offsetter,
            )
            .ok()
        })
        .is_some_and(|(modifiers, domains)| {
            cosmetic_syntax(&modifiers, &domains) == AdblockSyntax::UBlockOrigin
        })
    {
        return AdblockSyntax::UBlockOrigin;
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

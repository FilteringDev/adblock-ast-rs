mod body;
mod calls;
mod domain;
mod modifiers;
mod syntax;

use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRuleSeparator, RawSource, RuleMetadata, ScriptletInjectionRule,
    SourceSpan, Value,
};

use super::ParserOptions;
pub(super) use domain::parse_cosmetic_pattern;
pub(crate) use syntax::is_cosmetic_rule;
pub(super) use syntax::{
    find_cosmetic_separator, is_comment_rule, looks_like_css_injection, looks_like_ubo_scriptlet,
    reject_comment, reject_line_break, trimmed_range,
};

#[derive(Copy, Clone)]
pub(super) struct Offsetter {
    base: usize,
    length: usize,
}

impl Offsetter {
    pub(super) fn new(base: usize, input: &str) -> Result<Self, ParseError> {
        base.checked_add(input.len()).ok_or_else(|| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "source offset overflow",
            )
        })?;
        Ok(Self {
            base,
            length: input.len(),
        })
    }

    pub(super) fn span(self, start: usize, end: usize) -> Result<SourceSpan, ParseError> {
        if start > end || end > self.length {
            return Err(ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "parser produced an invalid source range",
            ));
        }
        let absolute_start = self.base.checked_add(start).ok_or_else(|| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "source offset overflow",
            )
        })?;
        let absolute_end = self.base.checked_add(end).ok_or_else(|| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "source offset overflow",
            )
        })?;
        SourceSpan::new(absolute_start, absolute_end).map_err(|_| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "parser produced an invalid source range",
            )
        })
    }

    pub(super) fn error(
        self,
        kind: ParseErrorKind,
        message: impl Into<String>,
        start: usize,
        end: usize,
    ) -> ParseError {
        match self.span(start, end) {
            Ok(span) => ParseError::at(kind, message, span),
            Err(error) => error,
        }
    }
}

/// Parses one supported AdGuard, uBlock Origin, or Adblock Plus scriptlet rule.
///
/// The input is interpreted as one rule without a line ending. This entry
/// point always reports syntax failures as [`ParseError`], including when
/// `options.mode` requests tolerant rule parsing. Spans use UTF-8 byte offsets.
///
/// # Errors
///
/// Returns a typed parse error when the syntax is malformed, unsupported, or
/// disabled by `options`.
pub fn parse_scriptlet_rule(
    input: &str,
    options: &ParserOptions,
) -> Result<ScriptletInjectionRule, ParseError> {
    parse_scriptlet_rule_at(input, options, 0)
}

pub(crate) fn parse_scriptlet_rule_at(
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
) -> Result<ScriptletInjectionRule, ParseError> {
    let offsetter = Offsetter::new(base_offset, input)?;
    reject_line_break(input, offsetter)?;
    reject_comment(input, offsetter)?;

    let (separator_start, separator_end, separator_lexeme) = find_cosmetic_separator(input)
        .ok_or_else(|| {
            offsetter.error(
                ParseErrorKind::UnsupportedSyntax,
                "scriptlet cosmetic separator not found",
                0,
                input.len(),
            )
        })?;
    let (body_start, body_end) = trimmed_range(input, separator_end, input.len());
    let body = &input[body_start..body_end];

    let separator = match separator_lexeme {
        "#%#" => CosmeticRuleSeparator::AdGuardScriptletInjection,
        "#@%#" => CosmeticRuleSeparator::AdGuardScriptletInjectionException,
        "##" if looks_like_ubo_scriptlet(body) => CosmeticRuleSeparator::ElementHiding,
        "#@#" if looks_like_ubo_scriptlet(body) => CosmeticRuleSeparator::ElementHidingException,
        "#$#" if !looks_like_css_injection(body) => CosmeticRuleSeparator::AdblockPlusSnippet,
        "#@$#" if !looks_like_css_injection(body) => {
            CosmeticRuleSeparator::AdblockPlusSnippetException
        }
        "#$#" | "#@$#" => {
            return Err(offsetter.error(
                ParseErrorKind::UnsupportedSyntax,
                "CSS injection is outside the scriptlet parser's supported syntax",
                separator_end,
                separator_end,
            ));
        }
        _ => {
            return Err(offsetter.error(
                ParseErrorKind::UnsupportedSyntax,
                "cosmetic separator is not a scriptlet separator",
                separator_start,
                separator_end,
            ));
        }
    };
    if matches!(
        separator,
        CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ElementHidingException
    ) && !options.parse_ubo_specific_rules
    {
        return Err(offsetter.error(
            ParseErrorKind::UnsupportedSyntax,
            "uBlock Origin-specific scriptlet parsing is disabled",
            separator_start,
            separator_end,
        ));
    }
    if matches!(
        separator,
        CosmeticRuleSeparator::AdblockPlusSnippet
            | CosmeticRuleSeparator::AdblockPlusSnippetException
    ) && !options.parse_abp_specific_rules
    {
        return Err(offsetter.error(
            ParseErrorKind::UnsupportedSyntax,
            "Adblock Plus-specific snippet parsing is disabled",
            separator_start,
            separator_end,
        ));
    }
    let (modifiers, domains) = parse_cosmetic_pattern(input, separator_start, options, offsetter)?;

    if modifiers.is_some()
        && !matches!(
            separator,
            CosmeticRuleSeparator::AdGuardScriptletInjection
                | CosmeticRuleSeparator::AdGuardScriptletInjectionException
        )
    {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "AdGuard cosmetic modifiers cannot be combined with this scriptlet syntax",
            0,
            separator_start,
        ));
    }

    let (syntax, parsed_body) = match separator {
        CosmeticRuleSeparator::AdGuardScriptletInjection
        | CosmeticRuleSeparator::AdGuardScriptletInjectionException => (
            AdblockSyntax::AdGuard,
            body::parse_adguard_body(input, body_start, body_end, options, offsetter)?,
        ),
        CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ElementHidingException => (
            AdblockSyntax::UBlockOrigin,
            body::parse_ubo_body(input, body_start, body_end, options, offsetter)?,
        ),
        CosmeticRuleSeparator::AdblockPlusSnippet
        | CosmeticRuleSeparator::AdblockPlusSnippetException => (
            AdblockSyntax::AdblockPlus,
            body::parse_abp_body(input, body_start, body_end, options, offsetter)?,
        ),
        _ => unreachable!("the separator match above only creates scriptlet separators"),
    };

    let mut metadata = RuleMetadata::new(syntax);
    if options.include_locations {
        metadata = metadata.with_span(offsetter.span(0, input.len())?);
    }
    if options.include_raw {
        metadata = metadata.with_raw(RawSource::new(input));
    }

    let mut separator_value = Value::new(separator);
    if options.include_raw {
        separator_value = separator_value.with_raw(separator_lexeme);
    }
    if options.include_locations {
        separator_value =
            separator_value.with_span(offsetter.span(separator_start, separator_end)?);
    }

    Ok(ScriptletInjectionRule {
        metadata,
        modifiers,
        domains,
        separator: separator_value,
        exception: matches!(
            separator,
            CosmeticRuleSeparator::AdGuardScriptletInjectionException
                | CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::AdblockPlusSnippetException
        ),
        body: parsed_body,
    })
}

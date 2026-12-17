use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRuleSeparator, DomainList, ModifierList, RawSource, RuleMetadata, Value,
};

use super::super::ParserOptions;
use super::super::scriptlet::{Offsetter, find_cosmetic_separator};

#[derive(Copy, Clone)]
pub(super) struct CosmeticParseContext<'a> {
    pub(super) input: &'a str,
    pub(super) options: &'a ParserOptions,
    pub(super) offsetter: Offsetter,
}

pub(super) fn require_ubo(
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

pub(super) fn reject_modifiers(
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

pub(super) fn metadata(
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

pub(super) fn separator_value(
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

pub(super) fn cosmetic_syntax(
    modifiers: &Option<ModifierList>,
    domains: &DomainList,
) -> AdblockSyntax {
    if modifiers.is_some() {
        AdblockSyntax::AdGuard
    } else if domains
        .children
        .iter()
        .any(|domain| crate::regex::is_committed_network_regex(&domain.value.value))
    {
        AdblockSyntax::UBlockOrigin
    } else {
        AdblockSyntax::Common
    }
}

pub(super) fn separator_range(
    input: &str,
    offsetter: Offsetter,
) -> Result<(usize, usize), ParseError> {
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

pub(super) fn reject_non_adguard_modifiers(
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

pub(super) fn empty_value(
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

pub(super) fn value_at(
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

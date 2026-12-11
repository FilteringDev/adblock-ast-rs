use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{Domain, DomainList, DomainListSeparator, ModifierList, Value};
use crate::utils::find_next_unquoted_unescaped_non_regex_byte;

use super::super::ParserOptions;
use super::Offsetter;
use super::calls::separator_positions;
use super::modifiers::{misplaced_modifier_start, parse_modifiers};
use super::syntax::{is_space_or_tab, trimmed_range};

pub(in crate::parser) fn parse_cosmetic_pattern(
    input: &str,
    separator_start: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<(Option<ModifierList>, DomainList), ParseError> {
    let (pattern_start, pattern_end) = trimmed_range(input, 0, separator_start);
    let mut modifiers = None;
    let mut domains_start = pattern_start;

    if input
        .as_bytes()
        .get(pattern_start)
        .is_some_and(|byte| *byte == b'[')
    {
        let open = pattern_start;
        if input.as_bytes().get(open + 1) != Some(&b'$') {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "AdGuard cosmetic modifier list must start with '[$'",
                open,
                open + 1,
            ));
        }
        let close = find_next_unquoted_unescaped_non_regex_byte(input, b']', open + 2)
            .filter(|position| *position < pattern_end)
            .ok_or_else(|| {
                offsetter.error(
                    ParseErrorKind::UnbalancedDelimiter,
                    "AdGuard cosmetic modifier list is missing ']'",
                    open,
                    open + 2,
                )
            })?;
        modifiers = Some(parse_modifiers(input, open, close + 1, options, offsetter)?);
        domains_start = close + 1;
    } else if let Some(position) = misplaced_modifier_start(input, pattern_start, pattern_end) {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "AdGuard cosmetic modifiers must precede the domain list",
            position,
            position + 2,
        ));
    }

    let domains = parse_domains(input, domains_start, pattern_end, options, offsetter)?;
    Ok((modifiers, domains))
}

pub(super) fn parse_domains(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<DomainList, ParseError> {
    let (list_start, list_end) = trimmed_range(input, start, end);
    let mut children = Vec::new();
    if list_start != list_end {
        let delimiters = separator_positions(input, b',', list_start, list_end, false);
        let mut piece_start = list_start;
        for separator in delimiters.into_iter().chain(std::iter::once(list_end)) {
            let (domain_start, domain_end) = trimmed_range(input, piece_start, separator);
            if domain_start == domain_end {
                return Err(offsetter.error(
                    ParseErrorKind::ExpectedToken,
                    "cosmetic domain list contains an empty domain",
                    piece_start,
                    separator,
                ));
            }
            let (exception, value_start) =
                parse_domain_marker(input, domain_start, domain_end, offsetter)?;
            if value_start >= domain_end {
                return Err(offsetter.error(
                    ParseErrorKind::ExpectedToken,
                    "cosmetic domain is missing its name",
                    domain_start,
                    domain_end,
                ));
            }
            if input.as_bytes()[value_start] == b'~' {
                return Err(offsetter.error(
                    ParseErrorKind::UnexpectedToken,
                    "cosmetic domain cannot start with two negation markers",
                    value_start,
                    value_start + 1,
                ));
            }
            if is_space_or_tab(input.as_bytes()[value_start]) {
                return Err(offsetter.error(
                    ParseErrorKind::UnexpectedToken,
                    "whitespace is not allowed after a domain negation marker",
                    domain_start,
                    value_start + 1,
                ));
            }

            let mut value = Value::new(&input[value_start..domain_end]);
            if options.include_raw {
                value = value.with_raw(&input[value_start..domain_end]);
            }
            if options.include_locations {
                value = value.with_span(offsetter.span(value_start, domain_end)?);
            }
            children.push(Domain { value, exception });
            piece_start = separator + 1;
        }
    }

    let mut domains = DomainList::new(DomainListSeparator::Comma, children);
    if options.include_locations {
        domains = domains.with_span(offsetter.span(list_start, list_end)?);
    }
    if options.include_raw {
        domains = domains.with_raw(&input[list_start..list_end]);
    }
    Ok(domains)
}

pub(super) fn parse_domain_marker(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<(bool, usize), ParseError> {
    if input.as_bytes().get(start) != Some(&b'~') {
        return Ok((false, start));
    }
    if start + 1 < end && is_space_or_tab(input.as_bytes()[start + 1]) {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "whitespace is not allowed after a domain negation marker",
            start,
            start + 2,
        ));
    }
    if start + 1 >= end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "cosmetic domain is missing its name",
            start,
            end,
        ));
    }
    Ok((true, start + 1))
}

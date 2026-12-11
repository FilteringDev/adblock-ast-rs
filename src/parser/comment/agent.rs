use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{AdblockSyntax, Agent, AgentCommentRule, CommentRule};
use crate::utils::is_rule_whitespace;

use super::super::ParserOptions;
use super::common::{Offsetter, metadata, trimmed_range, value};

pub(super) fn parse_agent(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<CommentRule, ParseError> {
    let mut agents = Vec::new();
    let mut entry_start = start + 1;
    let mut index = entry_start;
    while index < end - 1 {
        let byte = input.as_bytes()[index];
        if byte == b';' {
            agents.push(parse_agent_entry(
                input,
                entry_start,
                index,
                options,
                offsetter,
            )?);
            entry_start = index + 1;
        }
        index += 1;
    }
    agents.push(parse_agent_entry(
        input,
        entry_start,
        end - 1,
        options,
        offsetter,
    )?);
    if agents.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "agent comment requires at least one entry",
            start + 1,
            end - 1,
        ));
    }

    Ok(CommentRule::Agent(AgentCommentRule {
        metadata: metadata(AdblockSyntax::Common, input, options, offsetter)?,
        agents,
    }))
}

pub(super) fn parse_agent_entry(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Agent, ParseError> {
    let (entry_start, entry_end) = trimmed_range(input, start, end);
    if entry_start == entry_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "agent comment contains an empty entry",
            start,
            end,
        ));
    }

    let tokens = whitespace_token_ranges(input, entry_start, entry_end);
    let mut version_start = None;
    for (token_start, token_end) in &tokens {
        let token = &input[*token_start..*token_end];
        if is_agent_version(token) {
            if version_start.is_some() {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "agent comment entry contains duplicate versions",
                    *token_start,
                    *token_end,
                ));
            }
            if *token_end != entry_end {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "agent version must be the final token",
                    *token_start,
                    *token_end,
                ));
            }
            version_start = Some(*token_start);
        } else if token.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "agent version is invalid",
                *token_start,
                *token_end,
            ));
        }
    }
    let (adblock_end, version) = if let Some(version_start) = version_start {
        let (name_start, name_end) = trimmed_range(input, entry_start, version_start);
        if name_start == name_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "agent comment entry is missing its product name",
                entry_start,
                entry_end,
            ));
        }
        (
            name_end,
            Some(value(input, version_start, entry_end, options, offsetter)?),
        )
    } else {
        (entry_end, None)
    };
    let adblock = value(input, entry_start, adblock_end, options, offsetter)?;
    let product = agent_product(&adblock.value);
    Ok(Agent {
        adblock,
        version,
        product,
    })
}

pub(super) fn agent_product(name: &str) -> AdblockSyntax {
    if name.eq_ignore_ascii_case("adguard") || name.eq_ignore_ascii_case("adg") {
        AdblockSyntax::AdGuard
    } else if ["ublock", "ublock origin", "ubo"]
        .iter()
        .any(|alias| name.eq_ignore_ascii_case(alias))
    {
        AdblockSyntax::UBlockOrigin
    } else if ["adblock", "adblock plus", "adblockplus", "abp"]
        .iter()
        .any(|alias| name.eq_ignore_ascii_case(alias))
    {
        AdblockSyntax::AdblockPlus
    } else {
        AdblockSyntax::Common
    }
}

pub(super) fn whitespace_token_ranges(
    input: &str,
    start: usize,
    end: usize,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut token_start = None;
    for (index, byte) in input
        .as_bytes()
        .iter()
        .copied()
        .enumerate()
        .take(end)
        .skip(start)
    {
        if is_rule_whitespace(byte) {
            if let Some(token_start) = token_start.take() {
                ranges.push((token_start, index));
            }
        } else {
            token_start.get_or_insert(index);
        }
    }
    if let Some(token_start) = token_start {
        ranges.push((token_start, end));
    }
    ranges
}

pub(super) fn is_agent_version(value: &str) -> bool {
    let mut parts = value.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    is_digits(major) && is_digits(minor) && parts.all(is_digits)
}

pub(super) fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

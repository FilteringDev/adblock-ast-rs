use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{AdblockSyntax, CosmeticRule, CssInjectionRule, Modifier, ModifierList, Value};
use crate::utils::is_escaped_at;

use super::super::ParserOptions;
use super::super::scriptlet::{Offsetter, trimmed_range};
use super::common::{CosmeticParseContext, metadata, separator_range, separator_value};
use super::scanner::{advance_regex, can_start_regex, close_nested, matching_pair};
use super::ubo_css::parse_ubo_css_body;

pub(super) struct ParsedUboPath {
    pub(super) modifiers: Option<ModifierList>,
    pub(super) body_start: usize,
    pub(super) body_end: usize,
    pub(super) ubo: bool,
}

#[derive(Copy, Clone)]
struct MatchesPathPseudo {
    start: usize,
    end: usize,
    argument_start: usize,
    argument_end: usize,
    exception: bool,
}

pub(super) fn parse_ubo_matches_path_modifiers(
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
    let mut regex = false;
    let mut regex_class = false;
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
        if regex {
            advance_regex(byte, &mut regex, &mut regex_class);
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if byte == b'/' && can_start_regex(input, index, start, end) {
            regex = true;
            regex_class = false;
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

pub(super) fn parse_ubo_css_rule(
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

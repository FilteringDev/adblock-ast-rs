use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::CssInjectionRuleBody;

use super::super::ParserOptions;
use super::super::scriptlet::{Offsetter, trimmed_range};
use super::common::{empty_value, value_at};
use super::scanner::{PseudoKind, top_level_pseudos};

pub(super) fn parse_ubo_css_body(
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

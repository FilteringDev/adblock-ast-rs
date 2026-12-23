use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{AdblockSyntax, CssInjectionRuleBody, Value};

use super::super::ParserOptions;
use super::super::scriptlet::{Offsetter, trimmed_range};
use super::common::{CosmeticParseContext, value_at};
use super::scanner::{find_first_top_level_open_brace, matching_pair, require_only_whitespace};

pub(super) fn parse_braced_css_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
    syntax: AdblockSyntax,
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
            (inner_open, inner_close),
            media,
            syntax,
        );
    }

    let open = find_first_top_level_open_brace(input, content_start, body_end, offsetter)?;
    let close = matching_pair(input, open, body_end, offsetter)?;
    require_only_whitespace(input, close + 1, body_end, offsetter)?;
    finish_css_body(
        context,
        body_start,
        body_end,
        body_start,
        (open, close),
        None,
        syntax,
    )
}

pub(super) fn finish_css_body(
    context: CosmeticParseContext<'_>,
    body_start: usize,
    body_end: usize,
    selector_limit: usize,
    (open, close): (usize, usize),
    media_query: Option<Value<String>>,
    syntax: AdblockSyntax,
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
    let remove = is_remove_declaration(&input[declarations_start..declarations_end], syntax);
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

pub(super) fn is_remove_declaration(input: &str, syntax: AdblockSyntax) -> bool {
    if syntax == AdblockSyntax::AdblockPlus {
        return input.contains("remove:true;");
    }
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

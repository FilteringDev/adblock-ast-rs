use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    ExtendedCssAction, ExtendedCssActionKind, ExtendedCssOperator, ExtendedCssOperatorKind,
    ExtendedCssSelector, ExtendedCssSelectorComponent, ExtendedCssSelectorList,
    PseudoClassArgument, SelectorList, SimpleSelector,
};

use super::ParseContext;
use super::arguments::parse_argument;
use crate::parser::scriptlet::Offsetter;
use crate::parser::selector::{
    parse_relative_selector_list, parse_selector_list as parse_native_selector_list,
};
use crate::utils::has_committed_regex_close;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum PseudoRole {
    Operator(Option<ExtendedCssOperatorKind>),
    Action(ExtendedCssActionKind),
}

pub(super) fn parse_selector_list(
    input: &str,
    base_offset: usize,
    context: &mut ParseContext<'_>,
) -> Result<ExtendedCssSelectorList, ParseError> {
    parse_selector_list_with_relative(input, base_offset, context, false)
}

fn parse_selector_list_with_relative(
    input: &str,
    base_offset: usize,
    context: &mut ParseContext<'_>,
    allow_initial_relative: bool,
) -> Result<ExtendedCssSelectorList, ParseError> {
    let offsetter = Offsetter::new(base_offset, input)?;
    let ranges = split_branches(input, offsetter)?;
    if ranges.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "extended CSS selector list cannot be empty",
            0,
            input.len(),
        ));
    }
    let mut children = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        context.count_branch()?;
        children.push(parse_selector(
            input,
            start,
            end,
            base_offset,
            context,
            allow_initial_relative,
        )?);
    }
    let mut list = ExtendedCssSelectorList::new(children);
    if context.options().parser.include_locations {
        list = list.with_span(offsetter.span(0, input.len())?);
    }
    if context.options().parser.include_raw {
        list = list.with_raw(input);
    }
    Ok(list)
}

pub(super) fn parse_nested_selector_list(
    input: &str,
    base_offset: usize,
    context: &mut ParseContext<'_>,
) -> Result<ExtendedCssSelectorList, ParseError> {
    context.enter_depth()?;
    context.enter_structural_operator();
    let result = parse_selector_list_with_relative(input, base_offset, context, true);
    context.leave_structural_operator();
    context.leave_depth();
    result
}

fn parse_selector(
    input: &str,
    start: usize,
    end: usize,
    base_offset: usize,
    context: &mut ParseContext<'_>,
    allow_initial_relative: bool,
) -> Result<ExtendedCssSelector, ParseError> {
    let offsetter = Offsetter::new(base_offset, input)?;
    let (trimmed_start, trimmed_end) = trim_range(input, start, end);
    if trimmed_start == trimmed_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "extended CSS selector branch cannot be empty",
            start,
            end,
        ));
    }

    let mut components = Vec::new();
    let mut segment_start = trimmed_start;
    let mut index = trimmed_start;
    let mut after_operator = false;
    while let Some((colon, name_start, name_end, role)) =
        find_next_known_pseudo(input, index, trimmed_end)?
    {
        let argument_close = if input.as_bytes().get(name_end) == Some(&b'(') {
            Some(matching_close(input, name_end, trimmed_end, offsetter)?)
        } else {
            None
        };
        let pseudo_end = argument_close.map_or(name_end, |close| close + 1);
        if let (PseudoRole::Operator(Some(kind)), Some(close)) = (role, argument_close)
            && operator_takes_selector(kind)
            && let Some((action_start, action_end)) = selector_action(input, name_end + 1, close)
        {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "extended-CSS action cannot appear below a structural operator",
                action_start,
                action_end,
            ));
        }
        if pseudo_is_native(
            role,
            input,
            name_start,
            name_end,
            argument_close,
            base_offset,
            context,
        )? {
            index = pseudo_end;
            continue;
        }
        if matches!(role, PseudoRole::Action(_)) && context.is_below_structural_operator() {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "extended-CSS action cannot appear below a structural operator",
                colon,
                pseudo_end,
            ));
        }
        let (native_start, native_end) = trim_range(input, segment_start, colon);
        if native_start < native_end {
            let allow_relative =
                after_operator || (allow_initial_relative && components.is_empty());
            push_css_component(
                &mut components,
                input,
                native_start,
                native_end,
                base_offset,
                context,
                allow_relative,
            )?;
        }
        let argument = if let Some(close) = argument_close {
            Some(parse_argument(
                role,
                input,
                name_end + 1,
                close,
                base_offset,
                context,
            )?)
        } else {
            None
        };

        match role {
            PseudoRole::Operator(kind) => {
                context.count_nodes(2 + usize::from(argument.is_some()))?;
                let mut operator = ExtendedCssOperator::new(&input[name_start..name_end]);
                if let Some(kind) = kind {
                    operator = operator.with_kind(kind);
                }
                operator.name = retained_value(
                    &input[name_start..name_end],
                    name_start,
                    name_end,
                    base_offset,
                    context.options().parser.include_locations,
                    context.options().parser.include_raw,
                )?;
                if let Some(argument) = argument {
                    operator = operator.with_argument(argument);
                }
                operator.span = optional_span(
                    base_offset,
                    colon,
                    pseudo_end,
                    context.options().parser.include_locations,
                )?;
                operator.raw = optional_raw(
                    input,
                    colon,
                    pseudo_end,
                    context.options().parser.include_raw,
                );
                components.push(ExtendedCssSelectorComponent::Operator(operator));
            }
            PseudoRole::Action(kind) => {
                context.count_nodes(2 + usize::from(argument.is_some()))?;
                let mut action =
                    ExtendedCssAction::new(&input[name_start..name_end]).with_kind(kind);
                action.name = retained_value(
                    &input[name_start..name_end],
                    name_start,
                    name_end,
                    base_offset,
                    context.options().parser.include_locations,
                    context.options().parser.include_raw,
                )?;
                if let Some(argument) = argument {
                    action = action.with_argument(argument);
                }
                action.span = optional_span(
                    base_offset,
                    colon,
                    pseudo_end,
                    context.options().parser.include_locations,
                )?;
                action.raw = optional_raw(
                    input,
                    colon,
                    pseudo_end,
                    context.options().parser.include_raw,
                );
                components.push(ExtendedCssSelectorComponent::Action(action));
            }
        }

        segment_start = pseudo_end;
        index = pseudo_end;
        after_operator = true;
    }

    let (native_start, native_end) = trim_range(input, segment_start, trimmed_end);
    if native_start < native_end {
        let allow_relative = after_operator || (allow_initial_relative && components.is_empty());
        push_css_component(
            &mut components,
            input,
            native_start,
            native_end,
            base_offset,
            context,
            allow_relative,
        )?;
    }
    if components.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "extended CSS selector contains no semantic components",
            trimmed_start,
            trimmed_end,
        ));
    }

    let mut selector = ExtendedCssSelector::new(components);
    if context.options().parser.include_locations {
        selector = selector.with_span(offsetter.span(trimmed_start, trimmed_end)?);
    }
    if context.options().parser.include_raw {
        selector = selector.with_raw(&input[trimmed_start..trimmed_end]);
    }
    Ok(selector)
}

fn pseudo_is_native(
    role: PseudoRole,
    input: &str,
    name_start: usize,
    name_end: usize,
    close: Option<usize>,
    base_offset: usize,
    context: &ParseContext<'_>,
) -> Result<bool, ParseError> {
    let kind = match role {
        PseudoRole::Operator(Some(
            kind @ (ExtendedCssOperatorKind::Has | ExtendedCssOperatorKind::Not),
        )) => kind,
        _ => return Ok(false),
    };
    let Some(close) = close else {
        return Ok(false);
    };
    let name = &input[name_start..name_end];
    if name != kind.canonical_name() {
        return Ok(false);
    }
    let offsetter = Offsetter::new(base_offset, input)?;
    let start = name_end + 1;
    let nested = if kind == ExtendedCssOperatorKind::Has {
        parse_relative_selector_list(input, start, close, &context.options().parser, offsetter)?
    } else {
        parse_native_selector_list(input, start, close, &context.options().parser, offsetter)?
    };
    let semantics = selector_semantics(&nested, context.allows_native_has());
    Ok(match kind {
        ExtendedCssOperatorKind::Has => {
            context.allows_native_has() && !semantics.procedural && !semantics.has
        }
        ExtendedCssOperatorKind::Not => !semantics.procedural,
        _ => false,
    })
}

fn selector_action(input: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let mut quote = None;
    let mut regex = false;
    let mut regex_class = false;
    let mut attribute_depth = 0_usize;
    let mut index = start;
    while index < end {
        let byte = bytes[index];
        if is_escaped(input, index) {
            index += 1;
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == delimiter {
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
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'/' if can_start_regex(input, index, start, end) => {
                regex = true;
                regex_class = false;
            }
            b'[' => attribute_depth += 1,
            b']' => attribute_depth = attribute_depth.saturating_sub(1),
            b':' if attribute_depth == 0 && bytes.get(index + 1) != Some(&b':') => {
                let name_start = index + 1;
                let mut name_end = name_start;
                while name_end < end
                    && (bytes[name_end].is_ascii_alphanumeric()
                        || matches!(bytes[name_end], b'-' | b'_'))
                {
                    name_end += 1;
                }
                if matches!(
                    &input[name_start..name_end],
                    "remove" | "remove-attr" | "remove-class" | "style"
                ) {
                    return Some((index, name_end));
                }
                index = name_end;
                continue;
            }
            _ => {}
        }
        index += 1;
    }
    None
}

const fn operator_takes_selector(kind: ExtendedCssOperatorKind) -> bool {
    matches!(
        kind,
        ExtendedCssOperatorKind::Has
            | ExtendedCssOperatorKind::Is
            | ExtendedCssOperatorKind::Not
            | ExtendedCssOperatorKind::If
            | ExtendedCssOperatorKind::IfNot
            | ExtendedCssOperatorKind::Content
            | ExtendedCssOperatorKind::Shadow
            | ExtendedCssOperatorKind::Upward
    )
}

#[derive(Copy, Clone, Debug, Default)]
struct SelectorSemantics {
    procedural: bool,
    has: bool,
}

fn selector_semantics(selector: &SelectorList, allow_native_has: bool) -> SelectorSemantics {
    let mut semantics = SelectorSemantics::default();
    for complex in &selector.children {
        for compound in &complex.compounds {
            for simple in &compound.children {
                let SimpleSelector::PseudoClass(pseudo) = simple else {
                    continue;
                };
                let functional = pseudo.argument.is_some();
                let role = pseudo_role(&pseudo.name.value, functional);
                let Some(PseudoClassArgument::SelectorList(nested)) = &pseudo.argument else {
                    if role.is_some() {
                        semantics.procedural = true;
                    }
                    continue;
                };
                let nested = selector_semantics(nested, allow_native_has);
                semantics.has |= nested.has;
                match role {
                    Some(PseudoRole::Action(_)) => semantics.procedural = true,
                    Some(PseudoRole::Operator(Some(ExtendedCssOperatorKind::Has)))
                        if pseudo.name.value == "has" =>
                    {
                        semantics.has = true;
                        semantics.procedural |=
                            !allow_native_has || nested.procedural || nested.has;
                    }
                    Some(PseudoRole::Operator(Some(ExtendedCssOperatorKind::Not)))
                        if pseudo.name.value == "not" =>
                    {
                        semantics.procedural |= nested.procedural;
                    }
                    Some(PseudoRole::Operator(_)) => semantics.procedural = true,
                    None => semantics.procedural |= nested.procedural,
                }
            }
        }
    }
    semantics
}

fn push_css_component(
    components: &mut Vec<ExtendedCssSelectorComponent>,
    input: &str,
    start: usize,
    end: usize,
    base_offset: usize,
    context: &mut ParseContext<'_>,
    allow_relative: bool,
) -> Result<(), ParseError> {
    let selector = if allow_relative
        && matches!(
            input.as_bytes().get(start),
            Some(b'>') | Some(b'+') | Some(b'~')
        ) {
        parse_relative_selector_list(
            input,
            start,
            end,
            &context.options().parser,
            Offsetter::new(base_offset, input)?,
        )?
    } else {
        parse_native_selector_list(
            input,
            start,
            end,
            &context.options().parser,
            Offsetter::new(base_offset, input)?,
        )?
    };
    context.count_nodes(1)?;
    components.push(ExtendedCssSelectorComponent::Css(selector));
    Ok(())
}

fn find_next_known_pseudo(
    input: &str,
    start: usize,
    end: usize,
) -> Result<Option<(usize, usize, usize, PseudoRole)>, ParseError> {
    let offsetter = Offsetter::new(0, input)?;
    let bytes = input.as_bytes();
    let mut quote = None;
    let mut stack = Vec::new();
    let mut regex = false;
    let mut regex_class = false;
    let mut index = start;
    while index < end {
        let byte = bytes[index];
        if is_escaped(input, index) {
            index += 1;
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == delimiter {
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
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'/' if can_start_regex(input, index, start, end) => {
                regex = true;
                regex_class = false;
            }
            b'(' | b'[' | b'{' => stack.push((byte, index)),
            b')' => close_delimiter(b')', b'(', index, &mut stack, offsetter)?,
            b']' => close_delimiter(b']', b'[', index, &mut stack, offsetter)?,
            b'}' => close_delimiter(b'}', b'{', index, &mut stack, offsetter)?,
            b':' if stack.is_empty() => {
                if bytes.get(index + 1) == Some(&b':') {
                    index += 2;
                    continue;
                }
                let name_start = index + 1;
                let mut name_end = name_start;
                while name_end < end
                    && (bytes[name_end].is_ascii_alphanumeric()
                        || matches!(bytes[name_end], b'-' | b'_'))
                {
                    name_end += 1;
                }
                if name_end > name_start {
                    if let Some(role) = pseudo_role(
                        &input[name_start..name_end],
                        bytes.get(name_end) == Some(&b'('),
                    ) {
                        return Ok(Some((index, name_start, name_end, role)));
                    }
                    index = name_end;
                    continue;
                }
            }
            _ => {}
        }
        index += 1;
    }
    if quote.is_some() {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "selector quote is not closed",
            end.saturating_sub(1),
            end,
        ));
    }
    if regex {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "selector regular expression is not closed",
            end.saturating_sub(1),
            end,
        ));
    }
    if let Some((_, position)) = stack.last() {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "selector delimiter is not closed",
            *position,
            *position + 1,
        ));
    }
    Ok(None)
}

pub(super) fn matching_close(
    input: &str,
    open: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    let bytes = input.as_bytes();
    let mut stack = vec![(b'(', open)];
    let mut quote = None;
    let mut regex = false;
    let mut regex_class = false;
    let mut index = open + 1;
    while index < end {
        let byte = bytes[index];
        if is_escaped(input, index) {
            index += 1;
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == delimiter {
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
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'/' if can_start_regex(input, index, open + 1, end) => {
                regex = true;
                regex_class = false;
            }
            b'(' | b'[' | b'{' => stack.push((byte, index)),
            b')' | b']' | b'}' => {
                close_delimiter(byte, matching_open(byte), index, &mut stack, offsetter)?;
                if stack.is_empty() {
                    return Ok(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    Err(offsetter.error(
        ParseErrorKind::UnbalancedDelimiter,
        "procedural pseudo argument is missing a closing delimiter",
        open,
        open + 1,
    ))
}

fn split_branches(input: &str, offsetter: Offsetter) -> Result<Vec<(usize, usize)>, ParseError> {
    let bytes = input.as_bytes();
    let mut ranges = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut stack = Vec::new();
    let mut regex = false;
    let mut regex_class = false;
    let mut index = 0;
    while index < input.len() {
        let byte = bytes[index];
        if is_escaped(input, index) {
            index += 1;
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == delimiter {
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
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'/' if can_start_regex(input, index, start, input.len()) => {
                regex = true;
                regex_class = false;
            }
            b'(' | b'[' | b'{' => stack.push((byte, index)),
            b')' | b']' | b'}' => {
                close_delimiter(byte, matching_open(byte), index, &mut stack, offsetter)?
            }
            b',' if stack.is_empty() => {
                let (branch_start, branch_end) = trim_range(input, start, index);
                if branch_start == branch_end {
                    return Err(offsetter.error(
                        ParseErrorKind::ExpectedToken,
                        "extended CSS selector branch cannot be empty",
                        start,
                        index,
                    ));
                }
                ranges.push((branch_start, branch_end));
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    if quote.is_some() || regex || !stack.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "extended CSS selector has an unclosed quote or delimiter",
            input.len().saturating_sub(1),
            input.len(),
        ));
    }
    let (branch_start, branch_end) = trim_range(input, start, input.len());
    if branch_start == branch_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "extended CSS selector branch cannot be empty",
            start,
            input.len(),
        ));
    }
    ranges.push((branch_start, branch_end));
    Ok(ranges)
}

fn pseudo_role(name: &str, functional: bool) -> Option<PseudoRole> {
    Some(match name {
        "has" | "-abp-has" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::Has)),
        "not" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::Not)),
        "contains" | "has-text" | "-abp-contains" => {
            PseudoRole::Operator(Some(ExtendedCssOperatorKind::Contains))
        }
        "if" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::If)),
        "if-not" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::IfNot)),
        "matches-attr" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::MatchesAttribute)),
        "matches-property" | "matches-prop" => {
            PseudoRole::Operator(Some(ExtendedCssOperatorKind::MatchesProperty))
        }
        "-abp-properties" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::Properties)),
        "matches-css" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::MatchesCss)),
        "matches-css-before" => {
            PseudoRole::Operator(Some(ExtendedCssOperatorKind::MatchesCssBefore))
        }
        "matches-css-after" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::MatchesCssAfter)),
        "matches-media" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::MatchesMedia)),
        "matches-path" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::MatchesPath)),
        "min-text-length" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::MinTextLength)),
        "others" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::Others)),
        "content" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::Content)),
        "shadow" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::Shadow)),
        "upward" | "nth-ancestor" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::Upward)),
        "watch-attr" | "watch-attrs" => {
            PseudoRole::Operator(Some(ExtendedCssOperatorKind::WatchAttribute))
        }
        "xpath" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::XPath)),
        "empty-trimmed" => PseudoRole::Operator(Some(ExtendedCssOperatorKind::EmptyTrimmed)),
        "remove" => PseudoRole::Action(ExtendedCssActionKind::Remove),
        "remove-attr" => PseudoRole::Action(ExtendedCssActionKind::RemoveAttribute),
        "remove-class" => PseudoRole::Action(ExtendedCssActionKind::RemoveClass),
        "style" => PseudoRole::Action(ExtendedCssActionKind::Style),
        _ if functional && !is_native_functional_pseudo(name) => PseudoRole::Operator(None),
        _ => return None,
    })
}

fn is_native_functional_pseudo(name: &str) -> bool {
    matches!(
        name,
        "dir"
            | "has-slotted"
            | "host"
            | "host-context"
            | "lang"
            | "nth-child"
            | "nth-last-child"
            | "nth-last-of-type"
            | "nth-of-type"
            | "slotted"
            | "state"
            | "where"
            | "is"
            | "any"
            | "any-link"
            | "-moz-any"
            | "-webkit-any"
    ) || name.starts_with("-webkit-")
        || name.starts_with("-moz-")
}

fn retained_value(
    semantic: &str,
    span_start: usize,
    span_end: usize,
    base_offset: usize,
    locations: bool,
    raw: bool,
) -> Result<crate::nodes::Value<String>, ParseError> {
    let mut value = crate::nodes::Value::new(semantic);
    if locations {
        value = value.with_span(source_span(base_offset, span_start, span_end)?);
    }
    if raw {
        value = value.with_raw(semantic);
    }
    Ok(value)
}

fn optional_span(
    base_offset: usize,
    start: usize,
    end: usize,
    include: bool,
) -> Result<Option<crate::nodes::SourceSpan>, ParseError> {
    include
        .then(|| source_span(base_offset, start, end))
        .transpose()
}

fn optional_raw(input: &str, start: usize, end: usize, include: bool) -> Option<String> {
    include.then(|| input[start..end].to_owned())
}

fn source_span(
    base_offset: usize,
    start: usize,
    end: usize,
) -> Result<crate::nodes::SourceSpan, ParseError> {
    let absolute_start = base_offset.checked_add(start).ok_or_else(|| {
        ParseError::new(
            ParseErrorKind::InvalidConfiguration,
            "source offset overflow",
        )
    })?;
    let absolute_end = base_offset.checked_add(end).ok_or_else(|| {
        ParseError::new(
            ParseErrorKind::InvalidConfiguration,
            "source offset overflow",
        )
    })?;
    crate::nodes::SourceSpan::new(absolute_start, absolute_end).map_err(|_| {
        ParseError::new(
            ParseErrorKind::InvalidConfiguration,
            "invalid parser source span",
        )
    })
}

fn can_start_regex(input: &str, index: usize, floor: usize, end: usize) -> bool {
    input.as_bytes()[floor..index]
        .iter()
        .rfind(|byte| !byte.is_ascii_whitespace())
        .is_none_or(|byte| matches!(*byte, b'(' | b',' | b'=' | b':'))
        && has_committed_regex_close(input, index + 1, end)
}

fn advance_regex(byte: u8, regex: &mut bool, in_class: &mut bool) {
    match (*in_class, byte) {
        (false, b'[') => *in_class = true,
        (true, b']') => *in_class = false,
        (false, b'/') => *regex = false,
        _ => {}
    }
}

const fn matching_open(close: u8) -> u8 {
    match close {
        b')' => b'(',
        b']' => b'[',
        b'}' => b'{',
        _ => b'?',
    }
}

fn close_delimiter(
    _close: u8,
    expected_open: u8,
    position: usize,
    stack: &mut Vec<(u8, usize)>,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    if stack.pop().is_none_or(|(open, _)| open != expected_open) {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "selector delimiters are mismatched",
            position,
            position + 1,
        ));
    }
    Ok(())
}

fn is_escaped(input: &str, position: usize) -> bool {
    input.as_bytes()[..position]
        .iter()
        .rev()
        .take_while(|byte| **byte == b'\\')
        .count()
        % 2
        == 1
}

fn trim_range(input: &str, start: usize, end: usize) -> (usize, usize) {
    let leading = input[start..end]
        .bytes()
        .take_while(u8::is_ascii_whitespace)
        .count();
    let trailing = input[start..end]
        .bytes()
        .rev()
        .take_while(u8::is_ascii_whitespace)
        .count();
    (start + leading, end - trailing)
}

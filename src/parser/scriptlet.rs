use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRuleSeparator, Domain, DomainList, DomainListSeparator, Modifier,
    ModifierList, Parameter, ParameterList, QuoteKind, RawSource, RuleMetadata, ScriptletArgument,
    ScriptletInjectionRule, ScriptletInjectionRuleBody, SourceSpan, Value,
};
use crate::tokenizer::{TokenKind, tokenize};
use crate::utils::{
    find_next_unquoted_unescaped_non_regex_byte, is_escaped_at, unescape_single_escaped_occurrences,
};

use super::ParserOptions;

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
            parse_adguard_body(input, body_start, body_end, options, offsetter)?,
        ),
        CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ElementHidingException => (
            AdblockSyntax::UBlockOrigin,
            parse_ubo_body(input, body_start, body_end, options, offsetter)?,
        ),
        CosmeticRuleSeparator::AdblockPlusSnippet
        | CosmeticRuleSeparator::AdblockPlusSnippetException => (
            AdblockSyntax::AdblockPlus,
            parse_abp_body(input, body_start, body_end, options, offsetter)?,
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

pub(super) fn reject_line_break(input: &str, offsetter: Offsetter) -> Result<(), ParseError> {
    if let Some(index) = input
        .as_bytes()
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n' | b'\x0c'))
    {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "a scriptlet rule cannot contain a line ending",
            index,
            index + 1,
        ));
    }
    Ok(())
}

pub(super) fn reject_comment(input: &str, offsetter: Offsetter) -> Result<(), ParseError> {
    if is_comment_rule(input) {
        let start = input
            .as_bytes()
            .iter()
            .position(|byte| !is_space_or_tab(*byte))
            .unwrap_or(input.len());
        return Err(offsetter.error(
            ParseErrorKind::UnsupportedSyntax,
            "comments are outside the scriptlet parser's supported syntax",
            start,
            (start + 1).min(input.len()),
        ));
    }
    Ok(())
}

pub(super) fn is_comment_rule(input: &str) -> bool {
    let start = input
        .as_bytes()
        .iter()
        .position(|byte| !is_space_or_tab(*byte))
        .unwrap_or(input.len());
    if input.as_bytes().get(start) == Some(&b'!') {
        return true;
    }
    if input.as_bytes().get(start) != Some(&b'#') {
        return false;
    }
    const COSMETIC_PREFIXES: &[&str] = &[
        "#@$?#", "#@$#", "#@%#", "#@?#", "#@#", "#$?#", "#%#", "#$#", "#?#", "##", "$@$", "$$",
    ];
    !COSMETIC_PREFIXES
        .iter()
        .any(|prefix| input[start..].starts_with(prefix))
}

pub(super) fn find_cosmetic_separator(input: &str) -> Option<(usize, usize, &str)> {
    let mut search_start = 0;
    while search_start < input.len() {
        let token = tokenize(&input[search_start..]).find(|token| {
            matches!(
                token.kind,
                TokenKind::CosmeticSeparator | TokenKind::AllowlistCosmeticSeparator
            )
        })?;
        let start = search_start + token.span.start();
        let end = search_start + token.span.end();
        let marker = input.as_bytes()[start];
        if find_next_unquoted_unescaped_non_regex_byte(input, marker, start) == Some(start) {
            return Some((start, end, &input[start..end]));
        }

        search_start = end;
    }
    None
}

pub(crate) fn is_cosmetic_rule(input: &str) -> bool {
    find_cosmetic_separator(input).is_some()
}

pub(super) fn trimmed_range(input: &str, start: usize, end: usize) -> (usize, usize) {
    let trimmed_start = input.as_bytes()[start..end]
        .iter()
        .position(|byte| !is_space_or_tab(*byte))
        .map_or(end, |index| start + index);
    let trimmed_end = input.as_bytes()[start..end]
        .iter()
        .rposition(|byte| !is_space_or_tab(*byte))
        .map_or(trimmed_start, |index| start + index + 1);
    (trimmed_start, trimmed_end)
}

fn is_space_or_tab(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

pub(super) fn parse_cosmetic_pattern(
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

fn parse_domains(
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

fn parse_domain_marker(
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

fn parse_modifiers(
    input: &str,
    open: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ModifierList, ParseError> {
    let inner_start = open + 2;
    let inner_end = end - 1;
    if trimmed_range(input, inner_start, inner_end).0 == inner_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "cosmetic modifier list cannot be empty",
            inner_start,
            inner_end,
        ));
    }

    let delimiters = separator_positions(input, b',', inner_start, inner_end, false);
    let mut children = Vec::new();
    let mut piece_start = inner_start;
    for separator in delimiters.into_iter().chain(std::iter::once(inner_end)) {
        let (modifier_start, modifier_end) = trimmed_range(input, piece_start, separator);
        if modifier_start == modifier_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "cosmetic modifier list contains an empty modifier",
                piece_start,
                separator,
            ));
        }
        children.push(parse_modifier(
            input,
            modifier_start,
            modifier_end,
            options,
            offsetter,
        )?);
        piece_start = separator + 1;
    }

    let mut list = ModifierList::new(children);
    if options.include_locations {
        list = list.with_span(offsetter.span(open, end)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[open..end]);
    }
    Ok(list)
}

fn parse_modifier(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Modifier, ParseError> {
    let (exception, mut name_start) = if input.as_bytes()[start] == b'~' {
        (true, start + 1)
    } else {
        (false, start)
    };
    if name_start >= end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "cosmetic modifier is missing its name",
            start,
            end,
        ));
    }
    if input.as_bytes()[name_start] == b'~' {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "cosmetic modifier cannot start with two negation markers",
            name_start,
            name_start + 1,
        ));
    }
    if is_space_or_tab(input.as_bytes()[name_start]) {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "whitespace is not allowed after a modifier negation marker",
            start,
            name_start + 1,
        ));
    }

    let equals = find_next_unquoted_unescaped_non_regex_byte(input, b'=', name_start)
        .filter(|position| *position < end);
    let name_end = equals.unwrap_or(end);
    while name_start < name_end && is_space_or_tab(input.as_bytes()[name_start]) {
        name_start += 1;
    }
    if name_start == name_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "cosmetic modifier is missing its name",
            start,
            end,
        ));
    }
    if input[name_start..name_end].bytes().any(is_space_or_tab) {
        return Err(offsetter.error(
            ParseErrorKind::UnexpectedToken,
            "whitespace is not allowed in a cosmetic modifier name",
            name_start,
            name_end,
        ));
    }

    let mut name = Value::new(&input[name_start..name_end]);
    if options.include_raw {
        name = name.with_raw(&input[name_start..name_end]);
    }
    if options.include_locations {
        name = name.with_span(offsetter.span(name_start, name_end)?);
    }

    let mut modifier = Modifier {
        name,
        value: None,
        exception,
        span: None,
        raw: None,
    };
    if let Some(equals) = equals {
        let value_start = equals + 1;
        if value_start >= end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "cosmetic modifier is missing its value",
                value_start,
                end,
            ));
        }
        if is_space_or_tab(input.as_bytes()[value_start]) {
            return Err(offsetter.error(
                ParseErrorKind::UnexpectedToken,
                "whitespace is not allowed at the start of a modifier value",
                equals,
                value_start + 1,
            ));
        }
        let mut value = Value::new(&input[value_start..end]);
        if options.include_raw {
            value = value.with_raw(&input[value_start..end]);
        }
        if options.include_locations {
            value = value.with_span(offsetter.span(value_start, end)?);
        }
        modifier.value = Some(value);
    }
    if options.include_locations {
        modifier.span = Some(offsetter.span(start, end)?);
    }
    if options.include_raw {
        modifier.raw = Some(input[start..end].to_owned());
    }
    Ok(modifier)
}

fn misplaced_modifier_start(input: &str, start: usize, end: usize) -> Option<usize> {
    let mut cursor = start;
    while let Some(position) = find_next_unquoted_unescaped_non_regex_byte(input, b'[', cursor)
        .filter(|index| *index < end)
    {
        if input.as_bytes().get(position + 1) == Some(&b'$') {
            return Some(position);
        }
        cursor = position + 1;
    }
    None
}

fn parse_adguard_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletInjectionRuleBody, ParseError> {
    const PREFIX: &str = "//scriptlet(";
    if !input[body_start..body_end].starts_with(PREFIX) {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "AdGuard scriptlet body must start with //scriptlet(",
            body_start,
            body_start.min(input.len()),
        ));
    }
    let open = body_start + PREFIX.len() - 1;
    let close = final_closing_parenthesis(input, open, body_end, "AdGuard", offsetter)?;
    validate_call_inner_delimiters(input, open + 1, close, offsetter)?;

    let inside_start = open + 1;
    let separators = separator_positions(input, b',', inside_start, close, true);
    let mut children = Vec::new();
    let (content_start, content_end) = trimmed_range(input, inside_start, close);
    let mut expected_quote = None;
    if content_start != content_end {
        let mut piece_start = inside_start;
        for separator in separators.into_iter().chain(std::iter::once(close)) {
            let (start, end) = trimmed_range(input, piece_start, separator);
            if start == end {
                return Err(offsetter.error(
                    ParseErrorKind::ExpectedToken,
                    "AdGuard scriptlet parameters must all be quoted",
                    piece_start,
                    separator,
                ));
            }
            let argument =
                parse_quoted_argument(input, start, end, true, None, options, offsetter)?;
            if let Some(quote) = expected_quote
                && quote != argument.quote
            {
                return Err(offsetter.error(
                    ParseErrorKind::InvalidSyntax,
                    "AdGuard scriptlet parameters must use one quote kind",
                    start,
                    end,
                ));
            }
            expected_quote = Some(argument.quote);
            children.push(Parameter::Value(argument));
            piece_start = separator + 1;
        }
    }

    let calls = parameter_list(input, open + 1, close, children, options, offsetter)?
        .into_iter()
        .collect();
    make_body(input, body_start, body_end, calls, options, offsetter)
}

fn parse_ubo_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletInjectionRuleBody, ParseError> {
    let prefix = if input[body_start..body_end].starts_with("+js(") {
        "+js("
    } else if input[body_start..body_end].starts_with("script:inject(") {
        "script:inject("
    } else {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "uBlock scriptlet body must use +js(...) or script:inject(...)",
            body_start,
            input.len(),
        ));
    };
    let open = body_start + prefix.len() - 1;
    let close = final_closing_parenthesis(input, open, body_end, "uBlock", offsetter)?;
    validate_call_inner_delimiters(input, open + 1, close, offsetter)?;

    let inside_start = open + 1;
    let mut children = Vec::new();
    let (content_start, content_end) = trimmed_range(input, inside_start, close);
    if content_start != content_end {
        let separators = separator_positions(input, b',', inside_start, close, true);
        let parameter_count = separators.len() + 1;
        let mut piece_start = inside_start;
        for (index, separator) in separators
            .into_iter()
            .chain(std::iter::once(close))
            .enumerate()
        {
            let (start, end) = trimmed_range(input, piece_start, separator);
            if start == end {
                if index == 0 {
                    return Err(offsetter.error(
                        ParseErrorKind::ExpectedToken,
                        "a nonempty uBlock scriptlet list requires a first name",
                        piece_start,
                        separator,
                    ));
                }
                children.push(Parameter::empty(
                    options
                        .include_locations
                        .then(|| offsetter.span(start, start))
                        .transpose()?,
                    index + 1 == parameter_count,
                ));
            } else {
                let argument =
                    parse_quoted_argument(input, start, end, false, Some(','), options, offsetter)?;
                children.push(Parameter::Value(argument));
            }
            piece_start = separator + 1;
        }
    }

    let calls = parameter_list(input, open + 1, close, children, options, offsetter)?
        .into_iter()
        .collect();
    make_body(input, body_start, body_end, calls, options, offsetter)
}

fn parse_abp_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletInjectionRuleBody, ParseError> {
    if body_start == body_end {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "Adblock Plus snippet body cannot be empty",
            body_start,
            body_end,
        ));
    }

    let semicolons = separator_positions(input, b';', body_start, body_end, false);
    let mut ranges = Vec::new();
    let mut call_start = body_start;
    for semicolon in semicolons {
        ranges.push((call_start, semicolon));
        call_start = semicolon + 1;
    }
    ranges.push((call_start, body_end));

    if ranges
        .last()
        .is_some_and(|(start, end)| trimmed_range(input, *start, *end).0 == *end)
    {
        ranges.pop();
    }

    let mut calls = Vec::new();
    for (start, end) in ranges {
        let (call_start, call_end) = trimmed_range(input, start, end);
        if call_start == call_end {
            return Err(offsetter.error(
                ParseErrorKind::ExpectedToken,
                "Adblock Plus snippet body contains an empty call",
                start,
                end,
            ));
        }
        calls.push(parse_abp_call(
            input, call_start, call_end, options, offsetter,
        )?);
    }
    if calls.is_empty() {
        return Err(offsetter.error(
            ParseErrorKind::ExpectedToken,
            "Adblock Plus snippet body cannot contain only a trailing semicolon",
            body_start,
            body_end,
        ));
    }

    make_body(input, body_start, body_end, calls, options, offsetter)
}

fn parse_abp_call(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ParameterList, ParseError> {
    let bytes = input.as_bytes();
    let mut children = Vec::new();
    let mut token_start = None;
    let mut quote: Option<(u8, usize)> = None;
    let mut index = start;

    while index < end {
        let byte = bytes[index];
        if let Some((open_quote, _)) = quote {
            if byte == open_quote && !is_escaped_at(input, index) {
                quote = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') && !is_escaped_at(input, index) {
            token_start.get_or_insert(index);
            quote = Some((byte, index));
            index += 1;
            continue;
        }
        let escaped_space = byte == b' ' && is_escaped_at(input, index);
        if byte.is_ascii_whitespace() && !escaped_space {
            if let Some(parameter_start) = token_start.take() {
                children.push(Parameter::Value(parse_abp_argument(
                    input,
                    parameter_start,
                    index,
                    options,
                    offsetter,
                )?));
            }
        } else {
            token_start.get_or_insert(index);
        }
        index += 1;
    }
    if let Some((_, open_at)) = quote {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "Adblock Plus snippet quote is not closed",
            open_at,
            open_at + 1,
        ));
    }
    if let Some(parameter_start) = token_start {
        children.push(Parameter::Value(parse_abp_argument(
            input,
            parameter_start,
            end,
            options,
            offsetter,
        )?));
    }

    let mut list = ParameterList::new(children);
    if options.include_locations {
        list = list.with_span(offsetter.span(start, end)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[start..end]);
    }
    Ok(list)
}

fn parse_abp_argument(
    input: &str,
    start: usize,
    end: usize,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletArgument, ParseError> {
    parse_quoted_argument(input, start, end, false, Some(' '), options, offsetter)
}

fn parse_quoted_argument(
    input: &str,
    start: usize,
    end: usize,
    require_quotes: bool,
    decode_escaped: Option<char>,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletArgument, ParseError> {
    let raw = &input[start..end];
    let first_quote = raw.as_bytes().first().copied();
    let quote = match first_quote {
        Some(b'\'') => QuoteKind::Single,
        Some(b'"') => QuoteKind::Double,
        Some(b'`') if !require_quotes => QuoteKind::Backtick,
        _ => QuoteKind::Unquoted,
    };
    if require_quotes && quote == QuoteKind::Unquoted {
        return Err(offsetter.error(
            ParseErrorKind::InvalidSyntax,
            "AdGuard scriptlet parameter must be single- or double-quoted",
            start,
            end,
        ));
    }
    let value = if quote == QuoteKind::Unquoted {
        decode_escaped.map_or_else(
            || raw.to_owned(),
            |character| unescape_single_escaped_occurrences(raw, character).into_owned(),
        )
    } else {
        if end - start < 2 || raw.as_bytes()[end - start - 1] != raw.as_bytes()[0] {
            return Err(offsetter.error(
                ParseErrorKind::UnbalancedDelimiter,
                "scriptlet parameter quote is not closed",
                start,
                start + 1,
            ));
        }
        let closing = raw.len() - 1;
        if (1..closing)
            .any(|index| raw.as_bytes()[index] == raw.as_bytes()[0] && !is_escaped_at(raw, index))
        {
            return Err(offsetter.error(
                ParseErrorKind::InvalidSyntax,
                "scriptlet parameter closes its quote before the end of the parameter",
                start,
                end,
            ));
        }
        let inner = &raw[1..closing];
        match decode_escaped {
            Some(character) => decode_quoted(
                &unescape_single_escaped_occurrences(inner, character),
                raw.as_bytes()[0],
            ),
            None => decode_quoted(inner, raw.as_bytes()[0]),
        }
    };

    let mut argument = ScriptletArgument::new(value, quote);
    if options.include_raw {
        argument = argument.with_raw(raw);
    }
    if options.include_locations {
        argument = argument.with_span(offsetter.span(start, end)?);
    }
    Ok(argument)
}

fn decode_quoted(input: &str, quote: u8) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' && index + 1 < bytes.len() && bytes[index + 1] == quote {
            output.push(char::from(bytes[index + 1]));
            index += 2;
            continue;
        }
        let character = input[index..]
            .chars()
            .next()
            .expect("index is a UTF-8 boundary in a byte scan");
        output.push(character);
        index += character.len_utf8();
    }
    output
}

fn final_closing_parenthesis(
    input: &str,
    open: usize,
    body_end: usize,
    syntax: &str,
    offsetter: Offsetter,
) -> Result<usize, ParseError> {
    if body_end <= open + 1 {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            format!("{syntax} scriptlet call is missing ')'"),
            open,
            open + 1,
        ));
    }

    let close = body_end - 1;
    if input.as_bytes()[close] != b')' || is_escaped_at(input, close) {
        let prior_close = crate::utils::find_next_unquoted_unescaped_byte(input, b')', open + 1);
        if let Some(position) = prior_close.filter(|position| *position < close) {
            return Err(offsetter.error(
                ParseErrorKind::UnexpectedToken,
                format!("unexpected suffix after {syntax} scriptlet call"),
                position + 1,
                body_end,
            ));
        }
        validate_call_inner_delimiters(input, open + 1, body_end, offsetter)?;
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            format!("{syntax} scriptlet call is missing an unescaped final ')'"),
            close,
            close + 1,
        ));
    }
    Ok(close)
}

fn validate_call_inner_delimiters(
    input: &str,
    start: usize,
    end: usize,
    offsetter: Offsetter,
) -> Result<(), ParseError> {
    let mut quote = None;
    for (index, byte) in input
        .as_bytes()
        .iter()
        .copied()
        .enumerate()
        .take(end)
        .skip(start)
    {
        if is_escaped_at(input, index) {
            continue;
        }
        match (quote, byte) {
            (Some((current, _)), candidate) if candidate == current => quote = None,
            (Some(_), _) => {}
            (None, b'\'' | b'"' | b'`') => quote = Some((byte, index)),
            (None, _) => {}
        }
    }
    if let Some((_, index)) = quote {
        return Err(offsetter.error(
            ParseErrorKind::UnbalancedDelimiter,
            "scriptlet parameter quote is not closed",
            index,
            index + 1,
        ));
    }
    Ok(())
}

fn parameter_list(
    input: &str,
    inside_start: usize,
    close: usize,
    children: Vec<Parameter>,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<Option<ParameterList>, ParseError> {
    if children.is_empty() {
        return Ok(None);
    }
    let mut list = ParameterList::new(children);
    if options.include_locations {
        list = list.with_span(offsetter.span(inside_start, close)?);
    }
    if options.include_raw {
        list = list.with_raw(&input[inside_start..close]);
    }
    Ok(Some(list))
}

fn separator_positions(
    input: &str,
    separator: u8,
    start: usize,
    end: usize,
    honor_quote_only: bool,
) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut cursor = start;
    while let Some(position) = if honor_quote_only {
        crate::utils::find_next_unquoted_unescaped_byte(input, separator, cursor)
    } else {
        find_next_unquoted_unescaped_non_regex_byte(input, separator, cursor)
    } {
        if position >= end {
            break;
        }
        positions.push(position);
        cursor = position + 1;
    }
    positions
}

fn make_body(
    input: &str,
    body_start: usize,
    body_end: usize,
    children: Vec<ParameterList>,
    options: &ParserOptions,
    offsetter: Offsetter,
) -> Result<ScriptletInjectionRuleBody, ParseError> {
    let mut body = ScriptletInjectionRuleBody::new(children);
    if options.include_locations {
        body = body.with_span(offsetter.span(body_start, body_end)?);
    }
    if options.include_raw {
        body = body.with_raw(&input[body_start..body_end]);
    }
    Ok(body)
}

pub(super) fn looks_like_ubo_scriptlet(body: &str) -> bool {
    body.starts_with("+js")
        || body.starts_with("script:inject")
        || body.starts_with("script:inject(")
}

pub(super) fn looks_like_css_injection(body: &str) -> bool {
    let body = body.trim_matches(|character: char| matches!(character, ' ' | '\t'));
    let bytes = body.as_bytes();
    let mut quote = None;
    let mut nested = Vec::new();
    let mut outer_open = None;
    for (index, byte) in body.as_bytes().iter().copied().enumerate() {
        if is_escaped_at(body, index) {
            continue;
        }
        if let Some(current) = quote {
            if byte == current {
                quote = None;
            }
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            continue;
        }
        match byte {
            b'(' | b'[' | b'{' => {
                if byte == b'{' && nested.is_empty() {
                    outer_open = Some(index);
                }
                nested.push(byte);
            }
            b')' => {
                if nested.pop() != Some(b'(') {
                    return false;
                }
            }
            b']' => {
                if nested.pop() != Some(b'[') {
                    return false;
                }
            }
            b'}' => {
                if nested.pop() != Some(b'{') {
                    return false;
                }
                if nested.is_empty()
                    && outer_open.is_some()
                    && bytes[index + 1..]
                        .iter()
                        .all(|remaining| matches!(remaining, b' ' | b'\t'))
                {
                    return quote.is_none();
                }
            }
            _ => {}
        }
    }
    false
}

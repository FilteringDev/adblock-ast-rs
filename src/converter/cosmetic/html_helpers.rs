use crate::errors::{ConversionError, ConversionErrorKind};
use crate::nodes::{
    AdblockProduct, AdblockSyntax, CosmeticRule, CosmeticRuleSeparator, HtmlFilteringRule,
    Parameter, ParameterList, PseudoClassArgument, QuoteKind, Rule, ScriptletArgument,
    ScriptletInjectionRule, ScriptletInjectionRuleBody, SelectorList, SimpleSelector, Value,
};

use super::super::orchestration::ConversionOptions;
use super::super::scriptlet::convert_scriptlet;
use super::super::shared::error_at;

pub(super) fn convert_wblock_html(
    rule: &HtmlFilteringRule,
    options: &ConversionOptions,
) -> Result<Vec<Rule>, ConversionError> {
    if rule.metadata.syntax != AdblockSyntax::UBlockOrigin
        || rule.exception
        || rule.modifiers.is_some()
        || rule.domains.children.is_empty()
        || rule
            .domains
            .children
            .iter()
            .any(|domain| domain.exception || domain.value.value.contains('*'))
    {
        return Err(wblock_html_error(rule));
    }
    let selector = rule
        .body
        .parsed_selector
        .as_ref()
        .ok_or_else(|| wblock_html_error(rule))?;
    let [complex] = selector.children.as_slice() else {
        return Err(wblock_html_error(rule));
    };
    let [compound] = complex.compounds.as_slice() else {
        return Err(wblock_html_error(rule));
    };
    if complex.leading_combinator.is_some() || !complex.combinators.is_empty() {
        return Err(wblock_html_error(rule));
    }
    let [
        SimpleSelector::Type(element),
        SimpleSelector::PseudoClass(pseudo),
    ] = compound.children.as_slice()
    else {
        return Err(wblock_html_error(rule));
    };
    if element.value != "script"
        || element.raw.as_deref().is_some_and(|raw| raw.contains('\\'))
        || pseudo.name.value != "has-text"
        || pseudo
            .name
            .raw
            .as_deref()
            .is_some_and(|raw| raw.contains('\\'))
    {
        return Err(wblock_html_error(rule));
    }
    let Some(PseudoClassArgument::Raw(argument)) = &pseudo.argument else {
        return Err(wblock_html_error(rule));
    };
    let (text, preserve_edge_whitespace) = wblock_scriptlet_text_argument(argument)?;
    let call = ParameterList::new(vec![
        Parameter::Value(ScriptletArgument::new(
            "remove-node-text",
            QuoteKind::Unquoted,
        )),
        Parameter::Value(ScriptletArgument::new("script", QuoteKind::Unquoted)),
        Parameter::Value(ScriptletArgument::new(text, QuoteKind::Unquoted)),
    ]);
    let mut metadata = rule.metadata.clone();
    metadata.set_syntax(AdblockSyntax::UBlockOrigin);
    let scriptlet = ScriptletInjectionRule {
        metadata,
        modifiers: None,
        domains: rule.domains.clone(),
        separator: Value::new(CosmeticRuleSeparator::ElementHiding),
        exception: false,
        body: ScriptletInjectionRuleBody::new(vec![call]),
    };
    let mut converted = convert_scriptlet(&scriptlet, options)?;
    for rule in &mut converted {
        let Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) = rule else {
            continue;
        };
        let Some(Parameter::Value(name)) = scriptlet
            .body
            .children
            .first_mut()
            .and_then(|call| call.children.first_mut())
        else {
            continue;
        };
        name.value = "remove-node-text".to_owned();
        name.quote = QuoteKind::Unquoted;
        name.raw = None;
        name.span = None;
        if preserve_edge_whitespace {
            let Some(Parameter::Value(text_match)) = scriptlet
                .body
                .children
                .first_mut()
                .and_then(|call| call.children.get_mut(2))
            else {
                continue;
            };
            text_match.quote = QuoteKind::Single;
            text_match.raw = None;
            text_match.span = None;
        }
    }
    Ok(converted)
}

fn wblock_html_error(rule: &HtmlFilteringRule) -> ConversionError {
    error_at(
        ConversionErrorKind::UnsupportedSyntax,
        "wBlock HTML conversion is limited to exact positive domain-scoped script:has-text(...) lowering",
        rule.body.span.or(rule.metadata.span),
    )
}

fn wblock_scriptlet_text_argument(
    argument: &Value<String>,
) -> Result<(String, bool), ConversionError> {
    let trimmed = argument.value.trim();
    if trimmed.is_empty()
        || argument
            .value
            .bytes()
            .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
        || argument.value.contains([',', '(', ')'])
    {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            "wBlock script:has-text lowering requires one safely delimitable text argument",
            argument.span,
        ));
    }
    if matches!(trimmed.as_bytes().first(), Some(b'\'' | b'"')) {
        let quote = trimmed.as_bytes()[0];
        if trimmed.len() < 2 || trimmed.as_bytes().last() != Some(&quote) {
            return Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                "wBlock script:has-text quoted argument is not closed",
                argument.span,
            ));
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        if inner.is_empty() || inner.contains([',', '(', ')']) {
            return Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                "wBlock script:has-text quoted argument is not safely representable",
                argument.span,
            ));
        }
        if inner.contains('\\') {
            return Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                "wBlock script:has-text quoted escape sequences are not admitted",
                argument.span,
            ));
        }
        return Ok((escape_regex_literal(inner), inner.trim() != inner));
    }
    if trimmed.starts_with('/') {
        let analysis = crate::validator::regex::analyze_regex(
            trimmed,
            crate::regex::RegexContext::ProceduralSelector,
            crate::regex::RegexProfile::ecmascript_legacy(),
        );
        if analysis.is_present() {
            return Ok((trimmed.to_owned(), false));
        }
        if trimmed.ends_with('/') {
            return Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                "wBlock script:has-text regular expression is malformed or unsupported",
                argument.span,
            ));
        }
    }
    Ok((escape_regex_literal(trimmed), false))
}

fn escape_regex_literal(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(
            character,
            '\\' | '^'
                | '$'
                | '.'
                | '*'
                | '+'
                | '?'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '|'
                | '/'
        ) {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

pub(super) fn adguard_markup_tag_content_noop(
    rule: &HtmlFilteringRule,
    options: &ConversionOptions,
) -> bool {
    if rule.metadata.syntax != AdblockSyntax::AdGuard
        || options.target.product() != AdblockProduct::AdGuard
    {
        return false;
    }
    rule.body.parsed_selector.as_ref().map_or_else(
        || unstructured_markup_tag_content_noop(&rule.body.selector.value),
        structured_markup_tag_content_noop,
    )
}

fn structured_markup_tag_content_noop(selector: &SelectorList) -> bool {
    let (valid, found) = structured_markup_tag_content_noop_state(selector);
    valid && found
}

fn structured_markup_tag_content_noop_state(selector: &SelectorList) -> (bool, bool) {
    let mut found = false;
    for complex in &selector.children {
        for compound in &complex.compounds {
            for simple in &compound.children {
                match simple {
                    SimpleSelector::Attribute(attribute)
                        if attribute.name.value == "tag-content" =>
                    {
                        let Ok(value) =
                            super::convert_adguard_html_attribute_value(attribute, "tag-content")
                        else {
                            return (false, found);
                        };
                        let markup = value.contains(['<', '>']);
                        found |= markup;
                        if !markup {
                            return (false, found);
                        }
                    }
                    SimpleSelector::Attribute(attribute)
                        if matches!(
                            attribute.name.value.to_ascii_lowercase().as_str(),
                            "wildcard" | "min-length" | "max-length"
                        ) =>
                    {
                        return (false, found);
                    }
                    SimpleSelector::PseudoClass(pseudo) => {
                        if matches!(
                            pseudo.name.value.to_ascii_lowercase().as_str(),
                            "contains" | "-abp-contains" | "has-text" | "min-text-length"
                        ) {
                            return (false, found);
                        }
                        if let Some(PseudoClassArgument::SelectorList(nested)) = &pseudo.argument {
                            let (valid, nested_found) =
                                structured_markup_tag_content_noop_state(nested);
                            found |= nested_found;
                            if !valid {
                                return (false, found);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    (true, found)
}

fn unstructured_markup_tag_content_noop(selector: &str) -> bool {
    const MARKER: &str = "[tag-content";
    const OTHER_SPECIAL: &[&str] = &[
        ":contains",
        ":-abp-contains",
        ":has-text",
        ":min-text-length",
        "[wildcard",
        "[min-length",
        "[max-length",
    ];
    let lower = selector.to_ascii_lowercase();
    if OTHER_SPECIAL.iter().any(|marker| lower.contains(marker)) {
        return false;
    }
    let mut search = 0;
    let mut found = false;
    let mut parsed = 0;
    let mut all_markup = true;
    while let Some(relative) = selector[search..].find(MARKER) {
        let start = search + relative;
        let mut cursor = start + MARKER.len();
        while selector
            .as_bytes()
            .get(cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            cursor += 1;
        }
        if selector.as_bytes().get(cursor) != Some(&b'=') {
            return false;
        }
        cursor += 1;
        while selector
            .as_bytes()
            .get(cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            cursor += 1;
        }
        let Some(quote @ (b'\'' | b'"')) = selector.as_bytes().get(cursor).copied() else {
            return false;
        };
        cursor += 1;
        let value_start = cursor;
        let mut value_end = None;
        while cursor < selector.len() {
            match selector.as_bytes()[cursor] {
                b'\\' => cursor = (cursor + 2).min(selector.len()),
                byte if byte == quote => {
                    value_end = Some(cursor);
                    cursor += 1;
                    break;
                }
                _ => cursor += 1,
            }
        }
        let Some(value_end) = value_end else {
            return false;
        };
        let markup = selector[value_start..value_end].contains(['<', '>']);
        found |= markup;
        all_markup &= markup;
        while selector
            .as_bytes()
            .get(cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            cursor += 1;
        }
        if selector.as_bytes().get(cursor) != Some(&b']') {
            return false;
        }
        parsed += 1;
        search = cursor + 1;
    }
    found && all_markup && parsed > 0 && lower.matches("[tag-content").count() == parsed
}

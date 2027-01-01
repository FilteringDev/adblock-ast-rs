mod html_helpers;

use crate::errors::{ConversionError, ConversionErrorKind};
use crate::nodes::{
    AdblockProduct, AdblockSyntax, AttributeSelector, AttributeSelectorOperator, CosmeticRule,
    CosmeticRuleSeparator, CssInjectionRule, DomainList, ElementHidingRule, HtmlFilteringRule,
    ModifierList, PseudoClassArgument, PseudoClassSelector, Rule, SelectorList, SimpleSelector,
    Value,
};

use super::orchestration::ConversionOptions;
use super::scriptlet::convert_scriptlet;
use super::shared::{append_modifier_domains, clone_domains, error_at, semantic_modifier};

pub(super) fn convert_cosmetic(
    cosmetic: &CosmeticRule,
    options: &ConversionOptions,
) -> Result<Vec<Rule>, ConversionError> {
    match cosmetic {
        CosmeticRule::Scriptlet(rule) => convert_scriptlet(rule, options),
        CosmeticRule::ElementHiding(rule) => convert_element(rule, options)
            .map(|rule| vec![Rule::Cosmetic(CosmeticRule::ElementHiding(rule))]),
        CosmeticRule::CssInjection(rule) => convert_css(rule, options)
            .map(|rule| vec![Rule::Cosmetic(CosmeticRule::CssInjection(rule))]),
        CosmeticRule::HtmlFiltering(rule) => convert_html(rule, options),
        CosmeticRule::JsInjection(rule) => {
            if options.target.product() == AdblockProduct::WBlock
                && !options.target.is_wblock_content_blocker()
                && !rule.exception
                && (!options.filter_list_trusted || !options.trusted_resource_eligible)
            {
                return Err(error_at(
                    ConversionErrorKind::InvalidConfiguration,
                    "wBlock raw JavaScript conversion requires trusted filter-list and trusted-resource eligibility",
                    rule.metadata.span,
                ));
            }
            Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                "raw JavaScript injection has no proven target conversion",
                cosmetic.metadata().span,
            ))
        }
    }
}

fn convert_element(
    rule: &ElementHidingRule,
    options: &ConversionOptions,
) -> Result<ElementHidingRule, ConversionError> {
    if rule.metadata.syntax == AdblockSyntax::Common {
        return Ok(rule.clone());
    }
    let mut output = rule.clone();
    let (modifiers, domains) = convert_cosmetic_modifiers(
        rule.modifiers.as_ref(),
        &rule.domains,
        options,
        false,
        rule.metadata.span,
    )?;
    output.modifiers = modifiers;
    output.domains = domains;
    output.metadata.set_syntax(if output.modifiers.is_some() {
        options.target_syntax()
    } else {
        AdblockSyntax::Common
    });
    output.separator = Value::new(exception_separator(
        options.target_syntax(),
        rule.exception,
        matches!(
            rule.separator.value,
            CosmeticRuleSeparator::ExtendedCssElementHiding
                | CosmeticRuleSeparator::ExtendedCssElementHidingException
        ),
    ));
    Ok(output)
}

fn convert_css(
    rule: &CssInjectionRule,
    options: &ConversionOptions,
) -> Result<CssInjectionRule, ConversionError> {
    let mut output = rule.clone();
    let (modifiers, domains) = convert_cosmetic_modifiers(
        rule.modifiers.as_ref(),
        &rule.domains,
        options,
        true,
        rule.metadata.span,
    )?;
    output.modifiers = modifiers;
    output.domains = domains;
    output.metadata.set_syntax(options.target_syntax());
    let extended = matches!(
        rule.separator.value,
        CosmeticRuleSeparator::ExtendedCssElementHiding
            | CosmeticRuleSeparator::ExtendedCssElementHidingException
            | CosmeticRuleSeparator::AdGuardExtendedCssInjection
            | CosmeticRuleSeparator::AdGuardExtendedCssInjectionException
    );
    output.separator = Value::new(
        match (options.target_output_product(), rule.exception, extended) {
            (AdblockProduct::AdGuard, false, false) => CosmeticRuleSeparator::AdGuardCssInjection,
            (AdblockProduct::AdGuard, true, false) => {
                CosmeticRuleSeparator::AdGuardCssInjectionException
            }
            (AdblockProduct::AdGuard, false, true) => {
                CosmeticRuleSeparator::AdGuardExtendedCssInjection
            }
            (AdblockProduct::AdGuard, true, true) => {
                CosmeticRuleSeparator::AdGuardExtendedCssInjectionException
            }
            (_, false, true) => CosmeticRuleSeparator::ExtendedCssElementHiding,
            (_, true, true) => CosmeticRuleSeparator::ExtendedCssElementHidingException,
            (_, false, false) => CosmeticRuleSeparator::ElementHiding,
            (_, true, false) => CosmeticRuleSeparator::ElementHidingException,
        },
    );
    Ok(output)
}

fn convert_html(
    rule: &HtmlFilteringRule,
    options: &ConversionOptions,
) -> Result<Vec<Rule>, ConversionError> {
    if options.target_output_product() == AdblockProduct::Brave {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            "Brave does not support HTML filtering rules",
            rule.metadata.span,
        ));
    }
    if options.target_output_product() == AdblockProduct::AdblockPlus {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            "Adblock Plus does not represent HTML filtering rules",
            rule.metadata.span,
        ));
    }
    if options.target.product() == AdblockProduct::WBlock {
        return html_helpers::convert_wblock_html(rule, options);
    }
    if html_helpers::adguard_markup_tag_content_noop(rule, options) {
        return Ok(vec![Rule::Cosmetic(CosmeticRule::HtmlFiltering(
            rule.clone(),
        ))]);
    }
    if contains_special_html_syntax(rule) {
        let Some(selector) = rule.body.parsed_selector.as_ref() else {
            return Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                "special HTML selectors require structured opt-in parsing before conversion",
                rule.body.span.or(rule.metadata.span),
            ));
        };
        let mut selector = selector.clone();
        convert_html_text_selectors(&mut selector, rule.metadata.syntax, options)?;
        let mut output = rule.clone();
        output.body.parsed_selector = Some(selector);
        output.body.selector = Value::new(String::new());
        return finish_html_conversion(rule, output, options)
            .map(|rule| vec![Rule::Cosmetic(CosmeticRule::HtmlFiltering(rule))]);
    }
    finish_html_conversion(rule, rule.clone(), options)
        .map(|rule| vec![Rule::Cosmetic(CosmeticRule::HtmlFiltering(rule))])
}

fn finish_html_conversion(
    rule: &HtmlFilteringRule,
    mut output: HtmlFilteringRule,
    options: &ConversionOptions,
) -> Result<HtmlFilteringRule, ConversionError> {
    let (modifiers, domains) = convert_cosmetic_modifiers(
        rule.modifiers.as_ref(),
        &rule.domains,
        options,
        true,
        rule.metadata.span,
    )?;
    output.modifiers = modifiers;
    output.domains = domains;
    output.metadata.set_syntax(options.target_syntax());
    output.separator = Value::new(match (options.target_output_product(), rule.exception) {
        (AdblockProduct::AdGuard, false) => CosmeticRuleSeparator::HtmlFiltering,
        (AdblockProduct::AdGuard, true) => CosmeticRuleSeparator::HtmlFilteringException,
        (_, false) => CosmeticRuleSeparator::ElementHiding,
        (_, true) => CosmeticRuleSeparator::ElementHidingException,
    });
    if output.body.parsed_selector.is_some() {
        output.body.selector = Value::new(String::new());
    }
    Ok(output)
}

pub(super) fn contains_special_html_syntax(rule: &HtmlFilteringRule) -> bool {
    const SPECIAL: &[&str] = &[
        ":contains",
        ":-abp-contains",
        ":has-text",
        ":min-text-length",
        "[tag-content",
        "[wildcard",
        "[min-length",
        "[max-length",
    ];
    if rule.body.parsed_selector.is_none() {
        let selector = rule.body.selector.value.to_ascii_lowercase();
        return SPECIAL.iter().any(|marker| selector.contains(marker))
            || (selector.contains('\\') && (selector.contains(':') || selector.contains('[')));
    }
    rule.body
        .parsed_selector
        .as_ref()
        .is_some_and(selector_has_special)
}

fn selector_has_special(selector: &SelectorList) -> bool {
    selector.children.iter().any(|complex| {
        complex.compounds.iter().any(|compound| {
            compound.children.iter().any(|simple| match simple {
                SimpleSelector::Attribute(attribute) => matches!(
                    attribute.name.value.to_ascii_lowercase().as_str(),
                    "tag-content" | "wildcard" | "min-length" | "max-length"
                ),
                SimpleSelector::PseudoClass(pseudo) => {
                    matches!(
                        pseudo.name.value.to_ascii_lowercase().as_str(),
                        "contains" | "-abp-contains" | "has-text" | "min-text-length"
                    ) || pseudo
                        .argument
                        .as_ref()
                        .is_some_and(|argument| match argument {
                            PseudoClassArgument::SelectorList(selector) => {
                                selector_has_special(selector)
                            }
                            PseudoClassArgument::Raw(_) => false,
                        })
                }
                _ => false,
            })
        })
    })
}

fn convert_html_text_selectors(
    selector: &mut SelectorList,
    source_syntax: AdblockSyntax,
    options: &ConversionOptions,
) -> Result<(), ConversionError> {
    for complex in &mut selector.children {
        for compound in &mut complex.compounds {
            let mut output = Vec::with_capacity(compound.children.len() + 1);
            let mut minimum = None;
            let mut maximum = None;
            for mut simple in std::mem::take(&mut compound.children) {
                match simple {
                    SimpleSelector::Attribute(ref attribute)
                        if is_adguard_html_special_attribute(&attribute.name.value) =>
                    {
                        if source_syntax != AdblockSyntax::AdGuard {
                            return Err(error_at(
                                ConversionErrorKind::UnsupportedSyntax,
                                "special HTML attributes require AdGuard source syntax",
                                attribute.span,
                            ));
                        }
                        match attribute.name.value.as_str() {
                            "wildcard" => {
                                return Err(error_at(
                                    ConversionErrorKind::UnsupportedSyntax,
                                    "HTML wildcard selectors have no proven conversion",
                                    attribute.span,
                                ));
                            }
                            "tag-content" => {
                                let value =
                                    convert_adguard_html_attribute_value(attribute, "tag-content")?;
                                if value.contains(['<', '>']) {
                                    return Err(error_at(
                                        ConversionErrorKind::UnsupportedSyntax,
                                        "markup tag-content conversion is lossy across this bridge",
                                        attribute.span,
                                    ));
                                }
                                let name = match options.target.product() {
                                    AdblockProduct::AdGuard => "contains",
                                    AdblockProduct::UBlockOrigin => "has-text",
                                    _ => {
                                        return Err(error_at(
                                            ConversionErrorKind::UnsupportedSyntax,
                                            format!(
                                                "tag-content has no proven {} conversion",
                                                options.target.product().as_str()
                                            ),
                                            attribute.span,
                                        ));
                                    }
                                };
                                let value = tag_content_pseudo_argument(value, attribute.span)?;
                                output.push(SimpleSelector::PseudoClass(raw_pseudo(name, value)));
                            }
                            "min-length" => {
                                store_html_length(
                                    &mut minimum,
                                    convert_adguard_html_length(attribute, "min-length")?,
                                    attribute.span,
                                )?;
                            }
                            "max-length" => {
                                store_html_length(
                                    &mut maximum,
                                    convert_adguard_html_length(attribute, "max-length")?,
                                    attribute.span,
                                )?;
                            }
                            _ => {
                                return Err(error_at(
                                    ConversionErrorKind::UnsupportedSyntax,
                                    format!(
                                        "special HTML attribute spelling {:?} is not admitted",
                                        attribute.name.value
                                    ),
                                    attribute.name.span.or(attribute.span),
                                ));
                            }
                        }
                    }
                    SimpleSelector::PseudoClass(ref mut pseudo) => {
                        if matches!(
                            pseudo.name.value.to_ascii_lowercase().as_str(),
                            "has-text" | "contains" | "-abp-contains" | "min-text-length"
                        ) {
                            convert_html_text_pseudo(pseudo, source_syntax, options)?;
                        }
                        if let Some(PseudoClassArgument::SelectorList(nested)) =
                            &mut pseudo.argument
                        {
                            convert_html_text_selectors(nested, source_syntax, options)?;
                        }
                        output.push(simple);
                    }
                    _ => output.push(simple),
                }
            }
            if minimum
                .zip(maximum)
                .is_some_and(|(minimum, maximum)| minimum.0 > maximum.0)
            {
                return Err(error_at(
                    ConversionErrorKind::UnsupportedSyntax,
                    "HTML minimum length cannot exceed maximum length",
                    minimum
                        .and_then(|(_, span)| span)
                        .or(maximum.and_then(|(_, span)| span))
                        .or(compound.span),
                ));
            }
            match options.target.product() {
                AdblockProduct::AdGuard if minimum.is_some() || maximum.is_some() => {
                    output.push(SimpleSelector::PseudoClass(raw_pseudo(
                        "contains",
                        adguard_length_regex(
                            minimum.map(|value| value.0),
                            maximum.map(|value| value.0),
                        ),
                    )));
                }
                AdblockProduct::UBlockOrigin => {
                    if maximum.is_some() {
                        return Err(error_at(
                            ConversionErrorKind::UnsupportedSyntax,
                            "uBlock Origin cannot preserve an HTML maximum-length constraint",
                            maximum.and_then(|(_, span)| span).or(compound.span),
                        ));
                    }
                    if let Some((minimum, _)) = minimum {
                        output.push(SimpleSelector::PseudoClass(raw_pseudo(
                            "min-text-length",
                            minimum.to_string(),
                        )));
                    }
                }
                _ => {}
            }
            if output.is_empty() {
                output.push(SimpleSelector::Universal {
                    span: None,
                    raw: None,
                });
            }
            compound.children = output;
            compound.raw = None;
            compound.span = None;
        }
    }
    Ok(())
}

fn is_adguard_html_special_attribute(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "tag-content" | "wildcard" | "min-length" | "max-length"
    )
}

fn raw_pseudo(name: &str, argument: String) -> PseudoClassSelector {
    let mut pseudo = PseudoClassSelector::new(name);
    pseudo.argument = Some(PseudoClassArgument::Raw(Value::new(argument)));
    pseudo
}

fn convert_adguard_html_attribute_value(
    attribute: &AttributeSelector,
    name: &str,
) -> Result<String, ConversionError> {
    if attribute
        .name
        .raw
        .as_deref()
        .is_some_and(|raw| raw.contains('\\'))
    {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            format!("{name} escaped spelling is not admitted for conversion"),
            attribute.name.span.or(attribute.span),
        ));
    }
    if attribute
        .operator
        .as_ref()
        .is_some_and(|operator| operator.value != AttributeSelectorOperator::Equals)
        || attribute.operator.is_none()
        || attribute.value.is_none()
        || attribute.case.is_some()
    {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            format!("{name} requires one exact quoted or unquoted value"),
            attribute.span,
        ));
    }
    let value = &attribute
        .value
        .as_ref()
        .expect("attribute value was checked")
        .value
        .value;
    if value.is_empty() || value.bytes().all(|byte| byte.is_ascii_whitespace()) {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            format!("{name} requires a non-empty value"),
            attribute.span,
        ));
    }
    Ok(value.clone())
}

fn convert_adguard_html_length(
    attribute: &AttributeSelector,
    name: &str,
) -> Result<u64, ConversionError> {
    let value = convert_adguard_html_attribute_value(attribute, name)?;
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            format!("{name} requires a non-negative decimal integer"),
            attribute.span,
        ));
    }
    trimmed.parse().map_err(|_| {
        error_at(
            ConversionErrorKind::UnsupportedSyntax,
            format!("{name} is outside the supported integer range"),
            attribute.span,
        )
    })
}

fn tag_content_pseudo_argument(
    value: String,
    span: Option<crate::nodes::SourceSpan>,
) -> Result<String, ConversionError> {
    let quote = value.trim() != value
        || (value.starts_with('/')
            && crate::validator::regex::analyze_regex(
                &value,
                crate::regex::RegexContext::ProceduralSelector,
                crate::regex::RegexProfile::ecmascript_legacy(),
            )
            .is_present());
    if !quote {
        return Ok(value);
    }
    if value
        .bytes()
        .any(|byte| matches!(byte, 0 | b'\r' | b'\n' | b'"' | b'\\'))
    {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            "tag-content value cannot be safely quoted as a literal text pseudo-class argument",
            span,
        ));
    }
    Ok(format!("\"{value}\""))
}

fn store_html_length(
    target: &mut Option<(u64, Option<crate::nodes::SourceSpan>)>,
    value: u64,
    span: Option<crate::nodes::SourceSpan>,
) -> Result<(), ConversionError> {
    if target.is_some() {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            "duplicate HTML length constraints are not converted",
            span,
        ));
    }
    *target = Some((value, span));
    Ok(())
}

fn adguard_length_regex(minimum: Option<u64>, maximum: Option<u64>) -> String {
    let minimum = minimum.unwrap_or(0);
    let range = maximum.map_or_else(
        || format!("{minimum},"),
        |maximum| format!("{minimum},{maximum}"),
    );
    format!("/^(?=.{{{range}}}$).*/s")
}

fn convert_html_text_pseudo(
    pseudo: &mut crate::nodes::PseudoClassSelector,
    source_syntax: AdblockSyntax,
    options: &ConversionOptions,
) -> Result<(), ConversionError> {
    let name = pseudo.name.value.as_str();
    let Some(PseudoClassArgument::Raw(argument)) = &pseudo.argument else {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            "HTML text pseudo-classes require a raw functional argument",
            pseudo.span.or(pseudo.name.span),
        ));
    };
    if argument.value.is_empty() {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            "HTML text pseudo-classes require a non-empty argument",
            argument.span.or(pseudo.span),
        ));
    }
    let target_product = options.target.product();
    let target_name = match (source_syntax, target_product, name) {
        (AdblockSyntax::UBlockOrigin, AdblockProduct::UBlockOrigin, "has-text") => "has-text",
        (AdblockSyntax::UBlockOrigin, AdblockProduct::UBlockOrigin, "contains") => "has-text",
        (AdblockSyntax::UBlockOrigin, AdblockProduct::AdGuard, "has-text" | "contains") => {
            "contains"
        }
        (AdblockSyntax::AdGuard, AdblockProduct::AdGuard, "has-text") => "contains",
        (AdblockSyntax::AdGuard, AdblockProduct::AdGuard, "contains" | "-abp-contains") => name,
        (AdblockSyntax::AdGuard, AdblockProduct::UBlockOrigin, "contains") => {
            validate_ubo_html_text_argument(pseudo)?;
            "has-text"
        }
        _ => {
            return Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                format!(
                    "HTML filtering pseudo-class {name:?} has no proven {:?}-to-{} conversion",
                    source_syntax,
                    target_product.as_str()
                ),
                pseudo.span.or(pseudo.name.span),
            ));
        }
    };
    if pseudo.name.value != target_name {
        pseudo.name.value = target_name.to_owned();
        pseudo.name.raw = None;
        pseudo.name.span = None;
        pseudo.span = None;
        pseudo.raw = None;
    }
    Ok(())
}

fn validate_ubo_html_text_argument(
    pseudo: &crate::nodes::PseudoClassSelector,
) -> Result<(), ConversionError> {
    let Some(PseudoClassArgument::Raw(argument)) = &pseudo.argument else {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            "uBlock Origin HTML text arguments must be raw functional arguments",
            pseudo.span.or(pseudo.name.span),
        ));
    };
    if !ubo_html_text_argument_supported(&argument.value) {
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            format!(
                "AdGuard HTML text argument {:?} is rejected by uBlock Origin",
                argument.value
            ),
            argument.span.or(pseudo.span),
        ));
    }
    Ok(())
}

fn ubo_html_text_argument_supported(argument: &str) -> bool {
    if argument.is_empty() {
        return false;
    }
    let bytes = argument.as_bytes();
    let quote = bytes[0];
    if !matches!(quote, b'\'' | b'"') {
        return true;
    }

    let mut index = 1;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == quote {
            index += 1;
            break;
        }
        if byte == b'\\' {
            index += 1;
            if index == bytes.len() {
                break;
            }
        }
        index += 1;
    }
    index == bytes.len()
}

fn exception_separator(
    syntax: AdblockSyntax,
    exception: bool,
    extended: bool,
) -> CosmeticRuleSeparator {
    use CosmeticRuleSeparator as S;
    match (syntax, exception, extended) {
        (AdblockSyntax::AdGuard, false, true) => S::ExtendedCssElementHiding,
        (AdblockSyntax::AdGuard, true, true) => S::ExtendedCssElementHidingException,
        (_, false, true) => S::ExtendedCssElementHiding,
        (_, true, true) => S::ExtendedCssElementHidingException,
        (_, false, false) => S::ElementHiding,
        (_, true, false) => S::ElementHidingException,
    }
}

pub(super) fn convert_cosmetic_modifiers(
    source: Option<&ModifierList>,
    domains: &DomainList,
    options: &ConversionOptions,
    _body_conversion: bool,
    span: Option<crate::nodes::SourceSpan>,
) -> Result<(Option<ModifierList>, DomainList), ConversionError> {
    let Some(source) = source else {
        return Ok((None, clone_domains(domains)));
    };
    if options.target_output_product() == AdblockProduct::AdblockPlus {
        return Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            "Adblock Plus does not support cosmetic rule modifiers",
            source.span.or(span),
        ));
    }
    match options.target_output_product() {
        AdblockProduct::AdGuard => {
            if source.children.len() != 1 {
                return Err(error_at(
                    ConversionErrorKind::IncompatibleModifier,
                    "AdGuard conversion supports only the uBlock matches-path bridge",
                    source.span,
                ));
            }
            let modifier = &source.children[0];
            if modifier.name.value != "matches-path" {
                return Err(error_at(
                    ConversionErrorKind::IncompatibleModifier,
                    "the cosmetic modifier has no proven AdGuard bridge",
                    modifier.name.span.or(modifier.span),
                ));
            }
            let Some(value) = &modifier.value else {
                return Err(error_at(
                    ConversionErrorKind::IncompatibleModifier,
                    "matches-path requires a value",
                    modifier.span,
                ));
            };
            Ok((
                Some(ModifierList::new(vec![semantic_modifier(
                    "path",
                    Some(&value.value),
                    modifier.exception,
                )])),
                clone_domains(domains),
            ))
        }
        AdblockProduct::UBlockOrigin
        | AdblockProduct::WBlock
        | AdblockProduct::Brave
        | AdblockProduct::Firefox => {
            let mut output_modifiers = Vec::new();
            let mut output_domains = clone_domains(domains);
            for modifier in &source.children {
                match (modifier.name.value.as_str(), modifier.value.as_ref()) {
                    ("domain", Some(value)) => {
                        append_modifier_domains(&mut output_domains, &value.value, modifier.span)?;
                    }
                    ("path", value) => {
                        let value = value.map(|value| value.value.as_str()).unwrap_or("/^/$/");
                        output_modifiers.push(semantic_modifier(
                            "matches-path",
                            Some(value),
                            modifier.exception,
                        ));
                    }
                    _ => {
                        return Err(error_at(
                            ConversionErrorKind::IncompatibleModifier,
                            format!(
                                "cosmetic modifier {:?} has no proven uBlock Origin bridge",
                                modifier.name.value
                            ),
                            modifier.span,
                        ));
                    }
                }
            }
            if output_modifiers.len() > 1 {
                return Err(error_at(
                    ConversionErrorKind::IncompatibleModifier,
                    "uBlock Origin supports at most one matches-path modifier",
                    source.span,
                ));
            }
            Ok((
                (!output_modifiers.is_empty()).then(|| ModifierList::new(output_modifiers)),
                output_domains,
            ))
        }
        AdblockProduct::AdblockPlus => Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            "Adblock Plus does not support cosmetic rule modifiers",
            source.span.or(span),
        )),
    }
}

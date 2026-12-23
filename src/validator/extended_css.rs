use super::ValidationOptions;
use super::cosmetic;
use super::diagnostics::{ValidationResult, push_error};
use super::dispatch::{invalid_options, validate_registry_feature};
use super::regex_inputs::validate_typed_procedural_regex;
use crate::compatibility_tables::{
    ExtendedCssArgumentShape, ExtendedCssCapability, ExtendedCssPlacement, FeatureSupport,
    SyntaxFeature, extended_css_action, extended_css_action_by_kind, extended_css_operator,
    extended_css_operator_by_kind, extended_css_platform_dialect,
};
use crate::errors::ValidationErrorKind;
use crate::nodes::{
    AdblockProduct, CosmeticRuleSeparator, ExtendedCssAction, ExtendedCssActionKind,
    ExtendedCssArgument, ExtendedCssArgumentValue, ExtendedCssDialect, ExtendedCssOperator,
    ExtendedCssPattern, ExtendedCssPatternKind, ExtendedCssRule, ExtendedCssSelector,
    ExtendedCssSelectorComponent, ExtendedCssSelectorList, QuoteKind, SourceSpan,
};

/// Validates one already parsed or constructed extended-CSS rule.
#[derive(Copy, Clone, Debug, Default)]
pub struct ExtendedCssValidator;

impl ExtendedCssValidator {
    /// Validates semantic structure and selected-platform support without
    /// reparsing source text.
    #[must_use]
    pub fn validate(rule: &ExtendedCssRule, options: &ValidationOptions) -> ValidationResult {
        validate_extended_css_rule(rule, options)
    }
}

/// Validates one already parsed or constructed extended-CSS rule.
///
/// The validator consumes the owned model and never regenerates source text to
/// infer syntax. Diagnostics are ordered by selector/component/argument
/// traversal and retain the narrowest available AST source span.
#[must_use]
pub fn validate_extended_css_rule(
    rule: &ExtendedCssRule,
    options: &ValidationOptions,
) -> ValidationResult {
    let mut result = ValidationResult::default();
    if invalid_options(options, &mut result) {
        return result;
    }
    if !options.platform.accepts_syntax(rule.metadata.syntax) {
        push_error(
            &mut result,
            ValidationErrorKind::UnsupportedPlatform,
            format!(
                "{} extended-CSS syntax is not accepted by target platform {}",
                rule.metadata.syntax.as_str(),
                options.target
            ),
            rule.metadata.span,
        );
    }
    validate_separator(rule, &mut result);
    cosmetic::validate_selector_support(
        rule.metadata.syntax,
        options,
        rule.body.span.or(rule.metadata.span),
        &mut result,
    );
    cosmetic::validate_cosmetic_common(
        rule.metadata.syntax,
        true,
        rule.modifiers.as_ref().map(|list| list.children.as_slice()),
        &rule.domains,
        rule.exception,
        separator_is_exception(rule.separator.value),
        options,
        rule.metadata.span,
        &mut result,
    );
    cosmetic::validate_abp_positive_domain(
        &rule.domains,
        rule.exception,
        options,
        rule.metadata.span,
        "extended-CSS rule",
        &mut result,
    );
    validate_consumer_selector_scope(rule, options, &mut result);
    validate_body(rule, options, &mut result);
    let dialect = if rule.dialect == ExtendedCssDialect::Common {
        extended_css_platform_dialect(options.platform)
    } else {
        rule.dialect
    };
    validate_abp_action_bodies(rule, dialect, &mut result);
    if let Some(action) = rule.body.selector.first_nested_action() {
        push_error(
            &mut result,
            ValidationErrorKind::InvalidValue,
            "extended-CSS action cannot appear below a structural operator",
            action.span.or(rule.body.span),
        );
    }
    validate_selector_list(&rule.body.selector, dialect, options, 0, &mut result);
    result
}

fn validate_consumer_selector_scope(
    rule: &ExtendedCssRule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    let procedural = rule.body.selector.children.iter().any(|branch| {
        branch
            .components
            .iter()
            .any(|component| !matches!(component, ExtendedCssSelectorComponent::Css(_)))
    }) || rule.body.media_query.is_some()
        || rule
            .body
            .declarations
            .as_ref()
            .is_some_and(|declarations| !declarations.value.trim().is_empty());
    if !procedural {
        return;
    }
    let product = options.platform.product();
    let has_domains = !rule.domains.children.is_empty();
    let has_positive_domain = rule.domains.children.iter().any(|domain| !domain.exception);
    let error = if product == AdblockProduct::Brave && !has_domains {
        Some("Brave procedural and action filters require a hostname constraint")
    } else if product == AdblockProduct::Brave && rule.body.selector.children.len() > 1 {
        Some("Brave does not support selector lists containing procedural operators")
    } else if product == AdblockProduct::WBlock && !rule.exception && !has_positive_domain {
        Some("wBlock procedural and action filters require an active hostname")
    } else {
        None
    };
    if let Some(message) = error {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            message,
            rule.domains
                .span
                .or(rule.body.selector.span)
                .or(rule.body.span)
                .or(rule.metadata.span),
        );
    }
}

fn validate_separator(rule: &ExtendedCssRule, result: &mut ValidationResult) {
    if !matches!(
        rule.separator.value,
        CosmeticRuleSeparator::ElementHiding
            | CosmeticRuleSeparator::ElementHidingException
            | CosmeticRuleSeparator::ExtendedCssElementHiding
            | CosmeticRuleSeparator::ExtendedCssElementHidingException
            | CosmeticRuleSeparator::AdGuardExtendedCssInjection
            | CosmeticRuleSeparator::AdGuardExtendedCssInjectionException
            | CosmeticRuleSeparator::AdGuardCssInjection
            | CosmeticRuleSeparator::AdGuardCssInjectionException
    ) {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "separator {:?} is not valid for extended CSS",
                rule.separator.value.as_str()
            ),
            rule.separator.span.or(rule.metadata.span),
        );
    }
    if rule.exception != separator_is_exception(rule.separator.value) {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "extended-CSS exception state does not match its separator",
            rule.separator.span.or(rule.metadata.span),
        );
    }
}

fn validate_body(
    rule: &ExtendedCssRule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    if let Some(media) = &rule.body.media_query
        && media.value.trim().is_empty()
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "extended-CSS media query cannot be empty",
            media.span.or(rule.body.span),
        );
    }
    if let Some(declarations) = &rule.body.declarations
        && declarations.value.trim().is_empty()
        && !selector_has_action(&rule.body.selector, ExtendedCssActionKind::Remove)
        && rule.body.media_query.is_none()
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "extended-CSS declaration body cannot be empty",
            declarations.span.or(rule.body.span),
        );
    }
    if rule
        .body
        .declarations
        .as_ref()
        .is_some_and(|value| !value.value.is_empty())
        && selector_has_action(&rule.body.selector, ExtendedCssActionKind::Style)
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "declaration body cannot duplicate a selector style action",
            rule.body
                .declarations
                .as_ref()
                .and_then(|value| value.span)
                .or(rule.body.span),
        );
    }
    if options.platform.product() == crate::nodes::AdblockProduct::AdblockPlus
        && let Some(declarations) = &rule.body.declarations
        && !declarations.value.is_empty()
        && declarations
            .value
            .split(';')
            .filter_map(|declaration| declaration.split_once(':').map(|pair| pair.0))
            .any(|name| name.trim() == "remove")
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "Adblock Plus removal requires the exact 'remove:true;' literal",
            declarations.span.or(rule.body.span),
        );
    }
}

fn validate_abp_action_bodies(
    rule: &ExtendedCssRule,
    dialect: ExtendedCssDialect,
    result: &mut ValidationResult,
) {
    for branch in &rule.body.selector.children {
        for component in &branch.components {
            let ExtendedCssSelectorComponent::Action(action) = component else {
                continue;
            };
            let capability = action
                .kind
                .map(extended_css_action_by_kind)
                .or_else(|| extended_css_action(&action.name.value));
            let Some(capability) = capability else {
                continue;
            };
            if !capability.requires_braced_body(dialect) {
                continue;
            }
            let is_braced_remove = capability.canonical_name == "remove"
                && rule
                    .body
                    .declarations
                    .as_ref()
                    .is_some_and(|declarations| declarations.value.trim().is_empty());
            if !is_braced_remove {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!(
                        "Adblock Plus action {:?} requires a braced cosmetic body",
                        action.name.value
                    ),
                    action.span.or(rule.body.span),
                );
            }
        }
    }
}

fn validate_selector_list(
    selector: &ExtendedCssSelectorList,
    dialect: ExtendedCssDialect,
    options: &ValidationOptions,
    depth: usize,
    result: &mut ValidationResult,
) {
    if depth > crate::parser::MAX_EXTENDED_CSS_DEPTH_CAPACITY {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "extended-CSS selector nesting exceeds the admitted depth",
            selector.span,
        );
        return;
    }
    if selector.children.is_empty() {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "extended-CSS selector list cannot be empty",
            selector.span,
        );
        return;
    }
    for branch in &selector.children {
        validate_selector(branch, dialect, options, depth + 1, result);
    }
}

fn validate_selector(
    selector: &ExtendedCssSelector,
    dialect: ExtendedCssDialect,
    options: &ValidationOptions,
    depth: usize,
    result: &mut ValidationResult,
) {
    if selector.components.is_empty() {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "extended-CSS selector branch cannot be empty",
            selector.span,
        );
        return;
    }
    let actions: Vec<_> = selector
        .components
        .iter()
        .enumerate()
        .filter_map(|(index, component)| match component {
            ExtendedCssSelectorComponent::Action(action) => Some((index, action)),
            _ => None,
        })
        .collect();
    if actions.len() > 1
        || actions
            .first()
            .is_some_and(|(index, _)| *index != selector.components.len() - 1)
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "extended-CSS selector actions must be unique and final",
            actions
                .first()
                .and_then(|(_, action)| action.span)
                .or(selector.span),
        );
    }
    for (index, component) in selector.components.iter().enumerate() {
        match component {
            ExtendedCssSelectorComponent::Css(css) => {
                if css.children.is_empty() {
                    push_error(
                        result,
                        ValidationErrorKind::InvalidValue,
                        "native CSS selector segment cannot be empty",
                        css.span.or(selector.span),
                    );
                }
            }
            ExtendedCssSelectorComponent::Operator(operator) => {
                validate_operator(operator, index, dialect, options, depth, result)
            }
            ExtendedCssSelectorComponent::Action(action) => {
                validate_action(action, dialect, options, depth, result)
            }
        }
    }
}

fn validate_operator(
    operator: &ExtendedCssOperator,
    index: usize,
    dialect: ExtendedCssDialect,
    options: &ValidationOptions,
    depth: usize,
    result: &mut ValidationResult,
) {
    let capability = if let Some(kind) = operator.kind {
        let capability = extended_css_operator_by_kind(kind);
        if !capability.matches_name(&operator.name.value) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "operator spelling {:?} is incompatible with canonical kind {:?}",
                    operator.name.value, capability.canonical_name
                ),
                operator.span.or(operator.name.span),
            );
        }
        Some(capability)
    } else {
        extended_css_operator(&operator.name.value)
    };
    let Some(capability) = capability else {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!("extended-CSS operator {:?} is unknown", operator.name.value),
            operator.span.or(operator.name.span),
        );
        return;
    };
    if options.target.is_built_in() {
        validate_source_dialect(
            capability,
            dialect,
            "operator",
            &operator.name.value,
            operator.span,
            result,
        );
        if !capability.admits_source_name(dialect, &operator.name.value) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "operator spelling {:?} is not admitted by dialect {dialect:?}",
                    operator.name.value
                ),
                operator.span.or(operator.name.span),
            );
        }
    }
    validate_registry_feature(
        options,
        SyntaxFeature::extended_css_operator(operator.name.value.as_str()),
        ValidationErrorKind::UnsupportedPlatform,
        operator.span.or(operator.name.span),
        result,
    );
    if capability.placement == ExtendedCssPlacement::Prefix && index != 0 {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "extended-CSS operator {:?} must prefix its selector branch",
                operator.name.value
            ),
            operator.span,
        );
    }
    validate_argument(
        capability,
        operator.argument.as_ref(),
        operator.kind,
        dialect,
        options,
        depth,
        operator.span,
        result,
    );
}

fn validate_action(
    action: &ExtendedCssAction,
    dialect: ExtendedCssDialect,
    options: &ValidationOptions,
    depth: usize,
    result: &mut ValidationResult,
) {
    let capability = if let Some(kind) = action.kind {
        let capability = extended_css_action_by_kind(kind);
        if !capability.matches_name(&action.name.value) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "action spelling {:?} is incompatible with canonical kind {:?}",
                    action.name.value, capability.canonical_name
                ),
                action.span.or(action.name.span),
            );
        }
        Some(capability)
    } else {
        extended_css_action(&action.name.value)
    };
    let Some(capability) = capability else {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!("extended-CSS action {:?} is unknown", action.name.value),
            action.span.or(action.name.span),
        );
        return;
    };
    if options.target.is_built_in() {
        validate_source_dialect(
            capability,
            dialect,
            "action",
            &action.name.value,
            action.span,
            result,
        );
    }
    validate_registry_feature(
        options,
        SyntaxFeature::extended_css_action(action.name.value.as_str()),
        ValidationErrorKind::UnsupportedPlatform,
        action.span.or(action.name.span),
        result,
    );
    validate_argument(
        capability,
        action.argument.as_ref(),
        None,
        dialect,
        options,
        depth,
        action.span,
        result,
    );
}

#[allow(clippy::too_many_arguments)]
fn validate_argument(
    capability: &ExtendedCssCapability,
    argument: Option<&ExtendedCssArgument>,
    operator: Option<crate::nodes::ExtendedCssOperatorKind>,
    dialect: ExtendedCssDialect,
    options: &ValidationOptions,
    depth: usize,
    fallback_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let Some(argument) = argument else {
        if capability.argument_required {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "extended-CSS construct {:?} requires an argument",
                    capability.canonical_name
                ),
                fallback_span,
            );
        }
        return;
    };
    if capability.argument == ExtendedCssArgumentShape::None
        && !matches!(
            &argument.value,
            ExtendedCssArgumentValue::Raw(value) if value.value.trim().is_empty()
        )
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "extended-CSS construct {:?} does not accept an argument",
                capability.canonical_name
            ),
            argument.span.or(fallback_span),
        );
    } else if !argument_shape_matches(capability.argument, &argument.value) {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "argument shape for {:?} does not match {:?}",
                capability.canonical_name, capability.argument
            ),
            argument.span.or(fallback_span),
        );
    }
    if capability.argument == ExtendedCssArgumentShape::Raw
        && !capability.allows_empty_argument(dialect)
        && matches!(
            &argument.value,
            ExtendedCssArgumentValue::Raw(value) if value.value.trim().is_empty()
        )
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "argument for {:?} cannot be empty",
                capability.canonical_name
            ),
            argument.span.or(fallback_span),
        );
    }
    validate_argument_value(
        capability, argument, operator, dialect, options, depth, result,
    );
}

fn argument_shape_matches(
    shape: ExtendedCssArgumentShape,
    value: &ExtendedCssArgumentValue,
) -> bool {
    match shape {
        ExtendedCssArgumentShape::None => {
            matches!(value, ExtendedCssArgumentValue::Raw(value) if value.value.trim().is_empty())
        }
        ExtendedCssArgumentShape::Selector => {
            matches!(value, ExtendedCssArgumentValue::Selector(_))
        }
        ExtendedCssArgumentShape::Pattern => {
            matches!(value, ExtendedCssArgumentValue::Pattern(_))
        }
        ExtendedCssArgumentShape::Integer => {
            matches!(value, ExtendedCssArgumentValue::Integer(_))
        }
        ExtendedCssArgumentShape::IntegerOrSelector => {
            matches!(
                value,
                ExtendedCssArgumentValue::Integer(_) | ExtendedCssArgumentValue::Selector(_)
            )
        }
        ExtendedCssArgumentShape::NameValue => {
            matches!(value, ExtendedCssArgumentValue::NameValue { .. })
        }
        ExtendedCssArgumentShape::CssPropertyPattern => {
            matches!(value, ExtendedCssArgumentValue::CssProperty { .. })
        }
        ExtendedCssArgumentShape::Raw => matches!(value, ExtendedCssArgumentValue::Raw(_)),
    }
}

fn validate_argument_value(
    capability: &ExtendedCssCapability,
    argument: &ExtendedCssArgument,
    operator: Option<crate::nodes::ExtendedCssOperatorKind>,
    dialect: ExtendedCssDialect,
    options: &ValidationOptions,
    depth: usize,
    result: &mut ValidationResult,
) {
    let consumer_dialect = if options.platform.product() == crate::nodes::AdblockProduct::Brave {
        ExtendedCssDialect::Brave
    } else {
        dialect
    };
    match &argument.value {
        ExtendedCssArgumentValue::Selector(selector) => {
            validate_selector_list(selector, dialect, options, depth, result)
        }
        ExtendedCssArgumentValue::Pattern(pattern) => {
            let exact = argument.raw.as_deref().unwrap_or(&pattern.value.value);
            let forbids_prefix =
                capability.forbids_quoted_or_regex_argument_prefix(consumer_dialect);
            let accepted_whitespace_prefix = forbids_prefix
                && exact
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_whitespace);
            if !accepted_whitespace_prefix {
                validate_pattern(
                    pattern,
                    capability.allows_empty_argument(dialect),
                    options,
                    result,
                );
            }
            if forbids_prefix
                && matches!(
                    exact.as_bytes().first(),
                    Some(b'/') | Some(b'\'') | Some(b'"')
                )
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!(
                        "Brave action {:?} does not accept quoted or regex arguments",
                        capability.canonical_name
                    ),
                    pattern.value.span.or(argument.span),
                );
            }
        }
        ExtendedCssArgumentValue::Integer(value) => {
            if operator == Some(crate::nodes::ExtendedCssOperatorKind::Upward)
                && !(1..=255).contains(&value.value)
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "upward distance must be between 1 and 255",
                    value.span.or(argument.span),
                );
            }
        }
        ExtendedCssArgumentValue::NameValue { name, value } => {
            if name.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "extended-CSS name/value argument name cannot be empty",
                    name.span.or(argument.span),
                );
            }
            if let Some(value) = value {
                validate_argument_value(capability, value, None, dialect, options, depth, result);
            }
        }
        ExtendedCssArgumentValue::CssProperty { property, pattern } => {
            if property.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "extended-CSS CSS-property name cannot be empty",
                    property.span.or(argument.span),
                );
            }
            validate_pattern(pattern, false, options, result);
        }
        ExtendedCssArgumentValue::Raw(value) => {
            if value
                .value
                .bytes()
                .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "extended-CSS raw argument contains NUL or a line break",
                    value.span.or(argument.span),
                );
            }
            if capability.requires_safe_style_declarations(consumer_dialect) {
                validate_safe_style_declarations(
                    &value.value,
                    value.span,
                    consumer_dialect,
                    argument.span,
                    result,
                );
            }
        }
    }
}

fn validate_pattern(
    pattern: &ExtendedCssPattern,
    empty_allowed: bool,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    if pattern.value.value.is_empty()
        && !(empty_allowed
            && pattern.kind == ExtendedCssPatternKind::Literal
            && pattern.quote != QuoteKind::Unquoted)
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "extended-CSS pattern cannot be empty",
            pattern.value.span,
        );
        return;
    }
    if pattern.kind == ExtendedCssPatternKind::Regex {
        let flags = pattern
            .flags
            .as_ref()
            .map_or("", |flags| flags.value.as_str());
        let mut input = String::from("/");
        input.push_str(&pattern.value.value);
        input.push('/');
        input.push_str(flags);
        validate_typed_procedural_regex(&input, options, pattern.value.span, result);
    } else if pattern.flags.is_some() {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "non-regex extended-CSS pattern cannot carry regex flags",
            pattern
                .flags
                .as_ref()
                .and_then(|flags| flags.span)
                .or(pattern.value.span),
        );
    }
}

pub(super) fn validate_safe_style_declarations(
    declarations: &str,
    span: Option<SourceSpan>,
    dialect: ExtendedCssDialect,
    fallback_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let lower = declarations.to_ascii_lowercase();
    let has_line_comment = declarations
        .match_indices('/')
        .any(|(index, _)| declarations[index + 1..].trim_start().starts_with('/'));
    if lower.contains("image-set(")
        || lower.contains("url(")
        || lower.contains('\\')
        || lower.contains("/*")
        || (dialect != ExtendedCssDialect::Brave && has_line_comment)
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "{} style declarations contain unsafe image-set(), url(), backslash, or comment syntax",
                match dialect {
                    ExtendedCssDialect::Brave => "Brave",
                    _ => "uBlock Origin",
                }
            ),
            span.or(fallback_span),
        );
    }
}

fn validate_source_dialect(
    capability: &ExtendedCssCapability,
    dialect: ExtendedCssDialect,
    kind: &str,
    name: &str,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    if dialect == ExtendedCssDialect::Common {
        return;
    }
    match capability.support(dialect) {
        FeatureSupport::Supported => {}
        FeatureSupport::Removed => push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!("{kind} {name:?} was removed from dialect {dialect:?}"),
            span,
        ),
        FeatureSupport::Unsupported | FeatureSupport::Unknown | FeatureSupport::Deprecated => {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                format!("{kind} {name:?} is not supported by dialect {dialect:?}"),
                span,
            )
        }
    }
}

fn selector_has_action(selector: &ExtendedCssSelectorList, kind: ExtendedCssActionKind) -> bool {
    selector.children.iter().any(|branch| {
        matches!(
            branch.components.last(),
            Some(ExtendedCssSelectorComponent::Action(action)) if action.kind == Some(kind)
        )
    })
}

const fn separator_is_exception(separator: CosmeticRuleSeparator) -> bool {
    matches!(
        separator,
        CosmeticRuleSeparator::ElementHidingException
            | CosmeticRuleSeparator::ExtendedCssElementHidingException
            | CosmeticRuleSeparator::AdGuardExtendedCssInjectionException
            | CosmeticRuleSeparator::AdGuardCssInjectionException
    )
}

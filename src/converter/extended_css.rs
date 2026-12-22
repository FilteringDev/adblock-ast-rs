use crate::compatibility_tables::{
    FeatureSupport, SyntaxFeature, extended_css_action, extended_css_action_by_kind,
    extended_css_operator, extended_css_operator_by_kind, extended_css_platform_dialect,
};
use crate::errors::{ConversionError, ConversionErrorKind};
use crate::generator::generate_extended_css_rule;
use crate::nodes::{
    AdblockProduct, AdblockSyntax, ExtendedCssAction, ExtendedCssActionKind, ExtendedCssArgument,
    ExtendedCssArgumentValue, ExtendedCssDialect, ExtendedCssOperator, ExtendedCssRule,
    ExtendedCssSelectorComponent, Value,
};
use crate::parser::ExtendedCssParser;
use crate::validator::validate_extended_css_rule;

use super::ConversionOptions;
use super::cosmetic::convert_cosmetic_modifiers;

/// Owned result of converting one structured extended-CSS rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssConversionResult {
    /// Converted owned rule.
    pub rule: ExtendedCssRule,
    /// Whether semantic AST values changed.
    pub converted: bool,
    /// Product dialect used by the source model.
    pub source_dialect: ExtendedCssDialect,
    /// Product dialect represented by the target platform.
    pub target_dialect: ExtendedCssDialect,
}

/// Converts structured extended-CSS rules without reparsing or source I/O.
#[derive(Copy, Clone, Debug, Default)]
pub struct ExtendedCssConverter;

impl ExtendedCssConverter {
    /// Converts an already parsed or constructed extended-CSS rule.
    ///
    /// Unknown operators, semantic target mismatches, and lossy body/action
    /// transformations fail closed. The output is validated and generated as a
    /// final invariant but the input value is never mutated.
    ///
    /// # Errors
    ///
    /// Returns a typed error for invalid options, unavailable targets,
    /// undefined support, unsupported constructs, or target validation failure.
    pub fn convert(
        &self,
        rule: &ExtendedCssRule,
        options: &ConversionOptions,
    ) -> Result<ExtendedCssConversionResult, ConversionError> {
        convert_extended_css_rule(rule, options)
    }

    /// Parses, converts, and generates raw extended-CSS text.
    ///
    /// # Errors
    ///
    /// Returns parse, conversion, or generation failures as typed conversion
    /// errors.
    pub fn convert_text(
        &self,
        input: &str,
        options: &ConversionOptions,
    ) -> Result<String, ConversionError> {
        let rule = ExtendedCssParser
            .parse(input)
            .map_err(conversion_error_from_parse)?;
        let result = self.convert(&rule, options)?;
        generate_extended_css_rule(&result.rule).map_err(conversion_error_from_generation)
    }
}

/// Converts one owned extended-CSS rule to an explicitly selected target.
///
/// # Errors
///
/// Returns a typed conversion or target-validation error.
pub fn convert_extended_css_rule(
    rule: &ExtendedCssRule,
    options: &ConversionOptions,
) -> Result<ExtendedCssConversionResult, ConversionError> {
    validate_conversion_options(options)?;
    if let Some(action) = rule.body.selector.first_nested_action() {
        return Err(error_at(
            ConversionErrorKind::InvalidRule,
            "extended-CSS action cannot appear below a structural operator",
            action.span.or(rule.body.span),
        ));
    }
    let target_dialect = extended_css_platform_dialect(options.target);
    if rule.metadata.syntax == options.target_syntax() && rule.dialect == target_dialect {
        let validation = validate_extended_css_rule(rule, &options.validation());
        if let Some(error) = validation.errors.into_iter().next() {
            let message = error.to_string();
            return Err(match error.span().or(rule.metadata.span) {
                Some(span) => {
                    ConversionError::at(ConversionErrorKind::UnsupportedExtendedCss, message, span)
                }
                None => ConversionError::new(ConversionErrorKind::UnsupportedExtendedCss, message),
            });
        }
        generate_extended_css_rule(rule).map_err(conversion_error_from_generation)?;
        return Ok(ExtendedCssConversionResult {
            rule: rule.clone(),
            converted: false,
            source_dialect: rule.dialect,
            target_dialect,
        });
    }
    let mut output = rule.clone();
    convert_body_actions(&mut output, target_dialect)?;
    convert_operators(&mut output, options, target_dialect)?;
    let (modifiers, domains) = convert_cosmetic_modifiers(
        rule.modifiers.as_ref(),
        &rule.domains,
        options,
        true,
        rule.metadata.span,
    )?;
    output.modifiers = modifiers;
    output.domains = domains;
    let selector_uses_extended_syntax = selector_uses_extended_syntax(&output.body.selector);
    let output_syntax = if output.body.declarations.is_none()
        && !selector_uses_extended_syntax
        && options.target_output_product() == AdblockProduct::AdGuard
    {
        AdblockSyntax::Common
    } else {
        options.target_syntax()
    };
    output.metadata.set_syntax(output_syntax);
    output.dialect = target_dialect;
    let separator = target_separator(
        output.exception,
        options.target_output_product(),
        output.body.declarations.is_some(),
        selector_uses_extended_syntax,
        output_syntax,
    );
    if output.separator.value != separator {
        output.separator = Value::new(separator);
    }

    let converted = output != *rule;
    if converted {
        output.metadata.span = None;
        output.metadata.raw = None;
    }
    let validation = validate_extended_css_rule(&output, &options.validation());
    if !validation.is_valid() {
        let error = validation
            .errors
            .into_iter()
            .next()
            .expect("invalid validation has an error");
        let message = error.to_string();
        return Err(match error.span().or(rule.metadata.span) {
            Some(span) => {
                ConversionError::at(ConversionErrorKind::UnsupportedExtendedCss, message, span)
            }
            None => ConversionError::new(ConversionErrorKind::UnsupportedExtendedCss, message),
        });
    }
    generate_extended_css_rule(&output).map_err(conversion_error_from_generation)?;
    Ok(ExtendedCssConversionResult {
        rule: output,
        converted,
        source_dialect: rule.dialect,
        target_dialect,
    })
}

fn validate_conversion_options(options: &ConversionOptions) -> Result<(), ConversionError> {
    let specific = options
        .registry
        .specific_platform(options.platform.clone())
        .map_err(|error| {
            ConversionError::new(
                ConversionErrorKind::InvalidConfiguration,
                format!("invalid conversion platform: {error}"),
            )
        })?;
    if specific != options.target {
        return Err(ConversionError::new(
            ConversionErrorKind::InvalidConfiguration,
            format!(
                "target {} does not resolve to compatibility platform {}",
                options.platform,
                options.target.as_str()
            ),
        ));
    }
    if !specific.availability().is_available() {
        return Err(ConversionError::new(
            ConversionErrorKind::UnsupportedSyntax,
            format!("target platform {} is unavailable", options.platform),
        ));
    }
    Ok(())
}

fn convert_operators(
    rule: &mut ExtendedCssRule,
    options: &ConversionOptions,
    target_dialect: ExtendedCssDialect,
) -> Result<(), ConversionError> {
    convert_selector_list(&mut rule.body.selector, options, target_dialect)
}

fn convert_selector_list(
    selector: &mut crate::nodes::ExtendedCssSelectorList,
    options: &ConversionOptions,
    target_dialect: ExtendedCssDialect,
) -> Result<(), ConversionError> {
    for branch in &mut selector.children {
        for component in &mut branch.components {
            match component {
                ExtendedCssSelectorComponent::Operator(operator) => {
                    if let Some(argument) = &mut operator.argument
                        && let ExtendedCssArgumentValue::Selector(nested) = &mut argument.value
                    {
                        convert_selector_list(nested, options, target_dialect)?;
                    }
                    convert_operator(operator, options, target_dialect)?;
                }
                ExtendedCssSelectorComponent::Action(action) => convert_action(action, options)?,
                ExtendedCssSelectorComponent::Css(_) => {}
            }
        }
    }
    Ok(())
}

fn convert_operator(
    operator: &mut ExtendedCssOperator,
    options: &ConversionOptions,
    target_dialect: ExtendedCssDialect,
) -> Result<(), ConversionError> {
    let capability = if let Some(kind) = operator.kind {
        let capability = extended_css_operator_by_kind(kind);
        if !capability.matches_name(&operator.name.value) {
            return Err(error_at(
                ConversionErrorKind::InvalidRule,
                format!(
                    "operator spelling {:?} is incompatible with canonical kind {:?}",
                    operator.name.value, capability.canonical_name
                ),
                operator.span.or(operator.name.span),
            ));
        }
        capability
    } else {
        extended_css_operator(&operator.name.value).ok_or_else(|| {
            conversion_error(
                ConversionErrorKind::UnsupportedExtendedCss,
                format!("unknown extended-CSS operator {:?}", operator.name.value),
                operator.span.or(operator.name.span),
            )
        })?
    };
    let target_name = target_operator_spelling(capability, target_dialect);
    validate_target_feature(
        options,
        SyntaxFeature::extended_css_operator(target_name),
        "operator",
        target_name,
        operator.span,
    )?;
    if capability.support(target_dialect) == FeatureSupport::Removed {
        return Err(error_at(
            ConversionErrorKind::UnsupportedExtendedCss,
            format!(
                "operator {:?} was removed from target dialect {target_dialect:?}",
                capability.canonical_name
            ),
            operator.span,
        ));
    }
    if operator.name.value != target_name {
        operator.name.value = target_name.to_owned();
        operator.name.span = None;
        operator.name.raw = None;
        operator.span = None;
        operator.raw = None;
    }
    Ok(())
}

fn convert_action(
    action: &mut ExtendedCssAction,
    options: &ConversionOptions,
) -> Result<(), ConversionError> {
    let capability = if let Some(kind) = action.kind {
        let capability = extended_css_action_by_kind(kind);
        if !capability.matches_name(&action.name.value) {
            return Err(error_at(
                ConversionErrorKind::InvalidRule,
                format!(
                    "action spelling {:?} is incompatible with canonical kind {:?}",
                    action.name.value, capability.canonical_name
                ),
                action.span.or(action.name.span),
            ));
        }
        capability
    } else {
        extended_css_action(&action.name.value).ok_or_else(|| {
            conversion_error(
                ConversionErrorKind::UnsupportedExtendedCss,
                format!("unknown extended-CSS action {:?}", action.name.value),
                action.span.or(action.name.span),
            )
        })?
    };
    validate_target_feature(
        options,
        SyntaxFeature::extended_css_action(capability.canonical_name),
        "action",
        capability.canonical_name,
        action.span,
    )?;
    if action.name.value != capability.canonical_name {
        action.name.value = capability.canonical_name.to_owned();
        action.name.span = None;
        action.name.raw = None;
        action.span = None;
        action.raw = None;
    }
    Ok(())
}

fn convert_body_actions(
    rule: &mut ExtendedCssRule,
    target_dialect: ExtendedCssDialect,
) -> Result<(), ConversionError> {
    let braced_target = matches!(
        target_dialect,
        ExtendedCssDialect::AdGuard | ExtendedCssDialect::AdblockPlus
    );
    if braced_target {
        extract_shared_style_action(rule)?;
        if target_dialect == ExtendedCssDialect::AdblockPlus
            && shared_action(rule, ExtendedCssActionKind::Remove)
        {
            rule.body
                .declarations
                .get_or_insert_with(|| Value::new(""))
                .value
                .clear();
        }
        return Ok(());
    }

    if let Some(declarations) = rule.body.declarations.take() {
        if declarations.value.trim().is_empty() {
            if !shared_action(rule, ExtendedCssActionKind::Remove) {
                return Err(error_at(
                    ConversionErrorKind::UnsupportedExtendedCss,
                    "empty declaration body has no equivalent procedural action",
                    declarations.span.or(rule.body.span),
                ));
            }
        } else {
            let action = ExtendedCssAction::new("style")
                .with_kind(ExtendedCssActionKind::Style)
                .with_argument(ExtendedCssArgument::new(ExtendedCssArgumentValue::Raw(
                    declarations,
                )));
            append_action_to_every_branch(rule, action);
        }
    }
    Ok(())
}

fn extract_shared_style_action(rule: &mut ExtendedCssRule) -> Result<(), ConversionError> {
    let Some(argument) = shared_style_argument(rule)? else {
        return Ok(());
    };
    if rule
        .body
        .declarations
        .as_ref()
        .is_some_and(|declarations| !declarations.value.is_empty())
    {
        return Err(error_at(
            ConversionErrorKind::UnsupportedExtendedCss,
            "selector style action cannot be combined with existing declarations",
            argument.span.or(rule.body.span),
        ));
    }
    rule.body.declarations = Some(match argument.value {
        ExtendedCssArgumentValue::Raw(value) => value,
        _ => {
            return Err(error_at(
                ConversionErrorKind::UnsupportedExtendedCss,
                "target braced CSS requires a raw style declaration argument",
                argument.span,
            ));
        }
    });
    for branch in &mut rule.body.selector.children {
        branch.components.pop();
    }
    Ok(())
}

fn shared_style_argument(
    rule: &ExtendedCssRule,
) -> Result<Option<ExtendedCssArgument>, ConversionError> {
    let mut expected: Option<Option<ExtendedCssArgument>> = None;
    let mut saw_non_style = false;
    for branch in &rule.body.selector.children {
        let style = match branch.components.last() {
            Some(ExtendedCssSelectorComponent::Action(action))
                if action.kind == Some(ExtendedCssActionKind::Style) =>
            {
                action.argument.clone()
            }
            _ => None,
        };
        let is_style = matches!(
            branch.components.last(),
            Some(ExtendedCssSelectorComponent::Action(action))
                if action.kind == Some(ExtendedCssActionKind::Style)
        );
        if is_style && style.is_none() {
            return Err(error_at(
                ConversionErrorKind::UnsupportedExtendedCss,
                "style action requires declaration arguments",
                branch.span.or(rule.body.span),
            ));
        }
        if is_style && saw_non_style {
            return Err(error_at(
                ConversionErrorKind::UnsupportedExtendedCss,
                "braced CSS requires a style action on every selector branch",
                branch.span.or(rule.body.span),
            ));
        }
        if is_style && expected.is_none() {
            expected = Some(style);
        } else if is_style
            && expected.as_ref().is_some_and(|candidate| {
                candidate.as_ref().map(|value| &value.value)
                    != style.as_ref().map(|value| &value.value)
            })
        {
            return Err(error_at(
                ConversionErrorKind::UnsupportedExtendedCss,
                "braced CSS requires the same final style action on every selector branch",
                branch.span.or(rule.body.span),
            ));
        } else if !is_style && expected.is_some() {
            return Err(error_at(
                ConversionErrorKind::UnsupportedExtendedCss,
                "braced CSS requires a style action on every selector branch",
                branch.span.or(rule.body.span),
            ));
        } else if !is_style {
            saw_non_style = true;
        }
    }
    Ok(expected.flatten())
}

fn shared_action(rule: &ExtendedCssRule, kind: ExtendedCssActionKind) -> bool {
    !rule.body.selector.children.is_empty()
        && rule.body.selector.children.iter().all(|branch| {
            matches!(
                branch.components.last(),
                Some(ExtendedCssSelectorComponent::Action(action)) if action.kind == Some(kind)
            )
        })
}

fn append_action_to_every_branch(rule: &mut ExtendedCssRule, action: ExtendedCssAction) {
    for branch in &mut rule.body.selector.children {
        branch
            .components
            .push(ExtendedCssSelectorComponent::Action(action.clone()));
    }
}

fn validate_target_feature(
    options: &ConversionOptions,
    feature: SyntaxFeature,
    kind: &str,
    name: &str,
    span: Option<crate::nodes::SourceSpan>,
) -> Result<(), ConversionError> {
    match options
        .registry
        .concrete_support(options.platform.clone(), feature)
    {
        Ok(FeatureSupport::Supported | FeatureSupport::Deprecated) => Ok(()),
        Ok(FeatureSupport::Unsupported | FeatureSupport::Removed | FeatureSupport::Unknown) => {
            Err(error_at(
                ConversionErrorKind::UnsupportedExtendedCss,
                format!(
                    "{kind} {name:?} is not supported on target platform {}",
                    options.platform
                ),
                span,
            ))
        }
        Err(error) => Err(error_at(
            ConversionErrorKind::InvalidConfiguration,
            format!("cannot resolve extended-CSS conversion support: {error}"),
            span,
        )),
    }
}

fn target_operator_spelling(
    capability: &crate::compatibility_tables::ExtendedCssCapability,
    target: ExtendedCssDialect,
) -> &'static str {
    match (capability.canonical_name, target) {
        ("has", ExtendedCssDialect::AdblockPlus) => "-abp-has",
        ("has-text", ExtendedCssDialect::AdblockPlus) => "-abp-contains",
        ("matches-property", ExtendedCssDialect::UBlockOrigin | ExtendedCssDialect::WBlock) => {
            "matches-prop"
        }
        _ => capability.canonical_name,
    }
}

fn target_separator(
    exception: bool,
    product: AdblockProduct,
    braced: bool,
    extended_selector: bool,
    syntax: AdblockSyntax,
) -> crate::nodes::CosmeticRuleSeparator {
    use crate::nodes::CosmeticRuleSeparator as S;
    if !braced && !extended_selector {
        return if exception {
            S::ElementHidingException
        } else {
            S::ElementHiding
        };
    }
    match (product, syntax, exception, braced) {
        (AdblockProduct::AdGuard, AdblockSyntax::AdGuard, false, true) => {
            S::AdGuardExtendedCssInjection
        }
        (AdblockProduct::AdGuard, AdblockSyntax::AdGuard, true, true) => {
            S::AdGuardExtendedCssInjectionException
        }
        (_, _, false, _) => S::ExtendedCssElementHiding,
        (_, _, true, _) => S::ExtendedCssElementHidingException,
    }
}

fn selector_uses_extended_syntax(selector: &crate::nodes::ExtendedCssSelectorList) -> bool {
    selector.children.iter().any(|branch| {
        branch.components.iter().any(|component| {
            matches!(
                component,
                ExtendedCssSelectorComponent::Operator(_) | ExtendedCssSelectorComponent::Action(_)
            )
        })
    })
}

fn conversion_error_from_parse(error: crate::errors::ParseError) -> ConversionError {
    match error.span() {
        Some(span) => {
            ConversionError::at(ConversionErrorKind::InvalidRule, error.to_string(), span)
        }
        None => ConversionError::new(ConversionErrorKind::InvalidRule, error.to_string()),
    }
}

fn conversion_error_from_generation(error: crate::errors::GenerationError) -> ConversionError {
    match error.span() {
        Some(span) => {
            ConversionError::at(ConversionErrorKind::InvalidRule, error.to_string(), span)
        }
        None => ConversionError::new(ConversionErrorKind::InvalidRule, error.to_string()),
    }
}

fn error_at(
    kind: ConversionErrorKind,
    message: impl Into<String>,
    span: Option<crate::nodes::SourceSpan>,
) -> ConversionError {
    match span {
        Some(span) => ConversionError::at(kind, message, span),
        None => ConversionError::new(kind, message),
    }
}

fn conversion_error(
    kind: ConversionErrorKind,
    message: impl Into<String>,
    span: Option<crate::nodes::SourceSpan>,
) -> ConversionError {
    error_at(kind, message, span)
}

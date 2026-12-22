//! Compatibility dispatch for complete rules.

use crate::compatibility_tables::{FeatureSupport, RuleFamily, SyntaxFeature};
use crate::errors::{ValidationError, ValidationErrorKind};
use crate::nodes::{CosmeticRule, NetworkRule, Rule, RuleCategory, SourceSpan};

use super::comment;
use super::cosmetic;
use super::diagnostics::{
    ValidationResult, ValidationWarningKind, push_error, push_warning, validation_error,
};
use super::network;
use super::options::ValidationOptions;

pub(super) fn invalid_options(options: &ValidationOptions, result: &mut ValidationResult) -> bool {
    match options.registry.specific_platform(options.target.clone()) {
        Ok(specific) if specific != options.platform => {
            result.errors.push(ValidationError::new(
                ValidationErrorKind::InvalidConfiguration,
                format!(
                    "target platform {} does not resolve to compatibility platform {}",
                    options.target,
                    options.platform.as_str()
                ),
            ));
            return true;
        }
        Ok(specific) if !specific.availability().is_available() => {
            result.errors.push(ValidationError::new(
                ValidationErrorKind::UnsupportedPlatform,
                format!(
                    "target platform {} is unavailable and cannot be validated",
                    options.target
                ),
            ));
            return true;
        }
        Ok(_) => {}
        Err(error) => {
            result.errors.push(ValidationError::new(
                ValidationErrorKind::InvalidConfiguration,
                format!("invalid validation target: {error}"),
            ));
            return true;
        }
    }
    if options.jsonpath_assignment_allowed
        && (!options.filter_list_trusted || !options.trusted_resource_eligible)
    {
        result.errors.push(ValidationError::new(
            ValidationErrorKind::InvalidConfiguration,
            "JSONPath assignment permission requires trusted filter-list and trusted-resource eligibility",
        ));
        true
    } else {
        false
    }
}

fn rule_family_feature(rule: &Rule) -> Option<SyntaxFeature> {
    Some(SyntaxFeature::rule_family(match rule {
        Rule::Comment(_) => RuleFamily::Comment,
        Rule::Network(NetworkRule::Host(_)) => RuleFamily::Host,
        Rule::Network(_) => RuleFamily::Network,
        Rule::Cosmetic(CosmeticRule::Scriptlet(_)) => RuleFamily::ScriptletInjection,
        Rule::Cosmetic(CosmeticRule::ElementHiding(_)) => RuleFamily::ElementHiding,
        Rule::Cosmetic(CosmeticRule::CssInjection(_)) => RuleFamily::CssInjection,
        Rule::Cosmetic(CosmeticRule::HtmlFiltering(_)) => RuleFamily::HtmlFiltering,
        Rule::Cosmetic(CosmeticRule::JsInjection(_)) => RuleFamily::JsInjection,
        Rule::Raw(raw) => match raw.kind {
            RuleCategory::Network => RuleFamily::Network,
            RuleCategory::Cosmetic => RuleFamily::Cosmetic,
            RuleCategory::Comment => RuleFamily::Comment,
            RuleCategory::Empty | RuleCategory::Invalid | RuleCategory::Raw => return None,
        },
        Rule::Empty(_) | Rule::Invalid(_) => return None,
    }))
}

pub(super) fn validate_registry_feature(
    options: &ValidationOptions,
    feature: SyntaxFeature,
    error_kind: ValidationErrorKind,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) -> bool {
    match options.support(feature.clone()) {
        Ok(FeatureSupport::Supported) => true,
        Ok(FeatureSupport::Deprecated) => {
            if !options.target.is_built_in() {
                push_warning(
                    result,
                    ValidationWarningKind::Deprecated,
                    format!(
                        "{feature} is deprecated on custom platform {}",
                        options.target
                    ),
                    span,
                );
            }
            true
        }
        Ok(FeatureSupport::Removed | FeatureSupport::Unsupported | FeatureSupport::Unknown) => {
            let failed_stage = match &feature {
                SyntaxFeature::NetworkModifier(name) => {
                    options.modifier_support(name).ok().and_then(|support| {
                        support
                            .stages()
                            .iter()
                            .find(|stage| !stage.is_supported())
                            .map(|stage| stage.stage())
                    })
                }
                _ => None,
            };
            push_error(
                result,
                error_kind,
                if let Some(stage) = failed_stage {
                    format!(
                        "{feature} is not supported on target platform {} at {stage} stage",
                        options.target
                    )
                } else {
                    format!(
                        "{feature} is not supported on target platform {}",
                        options.target
                    )
                },
                span,
            );
            false
        }
        Err(error) => {
            push_error(
                result,
                error_kind,
                format!(
                    "support for {feature} is undefined on target platform {}: {error}",
                    options.target
                ),
                span,
            );
            false
        }
    }
}

pub(super) fn validate_rule_inner(
    rule: &Rule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    if !options.platform.accepts_syntax(rule.syntax()) {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!(
                "{} syntax is not valid for target platform {}",
                rule.syntax().as_str(),
                options.platform.as_str()
            ),
            rule.span(),
        );
        return;
    }
    if let Some(feature) = rule_family_feature(rule)
        && !validate_registry_feature(
            options,
            feature,
            ValidationErrorKind::UnsupportedPlatform,
            rule.span(),
            result,
        )
    {
        return;
    }
    if let Rule::Raw(raw) = rule
        && network::validate_raw_host(raw, options, result)
    {
        return;
    }
    if let Rule::Raw(_) = rule
        && (!options.target.is_built_in()
            || options.platform.product() == crate::nodes::AdblockProduct::WBlock)
    {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!(
                "target platform {} requires semantic inspection of intentionally raw rules",
                options.target
            ),
            rule.span(),
        );
        return;
    }
    match rule {
        Rule::Empty(_) | Rule::Raw(_) | Rule::Comment(_) => {
            if let Rule::Comment(comment) = rule {
                comment::validate(comment, result);
            }
        }
        Rule::Invalid(invalid) => result.errors.push(validation_error(
            ValidationErrorKind::InvalidValue,
            format!("rule is invalid: {}", invalid.error.message()),
            invalid.error.span().or(invalid.metadata.span),
        )),
        Rule::Network(network) => network::validate(network, options, result),
        Rule::Cosmetic(cosmetic) => cosmetic::validate(cosmetic, options, result),
    }
}

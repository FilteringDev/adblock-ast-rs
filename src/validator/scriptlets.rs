//! Scriptlet syntax, trust, and parameter contract validation.

use crate::compatibility_tables::{
    ArgumentRole, ScriptletData, SyntaxFeature, TrustGatedSyntax, scriptlet_value_constraint,
    scriptlets,
};
use crate::errors::ValidationErrorKind;
use crate::nodes::{
    AdblockProduct, AdblockSyntax, Parameter, QuoteKind, ScriptletInjectionRule, SourceSpan,
};
use crate::regex::RegexContext;

use super::diagnostics::{
    ValidationResult, ValidationWarningKind, lifecycle_message, push_error, push_warning,
};
use super::dispatch::validate_registry_feature;
use super::domains::has_abp_positive_domain;
use super::jsonpath::{
    JsonPathAnalysisState, JsonPathMode, JsonPathOperation, analyze_jsonpath_with_mode,
};
use super::modifiers::compatibility_lookup_platform;
use super::options::ValidationOptions;
use super::regex_inputs::{validate_jsonpath_inline_regexes, validate_regex_input};

pub(super) fn validate_scriptlet_syntax(
    rule: &ScriptletInjectionRule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) -> bool {
    use crate::nodes::AdblockProduct;
    use crate::nodes::CosmeticRuleSeparator as S;

    let required_product = match rule.separator.value {
        S::AdGuardScriptletInjection | S::AdGuardScriptletInjectionException => {
            AdblockProduct::AdGuard
        }
        S::ElementHiding | S::ElementHidingException => AdblockProduct::UBlockOrigin,
        S::AdblockPlusSnippet | S::AdblockPlusSnippetException => AdblockProduct::AdblockPlus,
        _ => return true,
    };
    if rule.metadata.syntax.product() != Some(required_product) {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "scriptlet separator {:?} requires {} syntax",
                rule.separator.value.as_str(),
                required_product.as_str()
            ),
            rule.separator.span.or(rule.metadata.span),
        );
        return false;
    }
    if !options.platform.accepts_syntax(rule.metadata.syntax) {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!(
                "{} scriptlet syntax is not valid for target platform {}",
                required_product.as_str(),
                options.platform.as_str()
            ),
            rule.metadata.span,
        );
        return false;
    }
    true
}

pub(super) fn validate_scriptlet(
    rule: &ScriptletInjectionRule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    if rule.metadata.syntax == AdblockSyntax::AdblockPlus
        && options.platform.product() == AdblockProduct::AdblockPlus
        && !rule.exception
        && !has_abp_positive_domain(&rule.domains)
        && !is_abp_monitoring_only(rule)
    {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            "Adblock Plus snippets require an active dotted or localhost domain unless monitoring-only",
            rule.domains.span.or(rule.body.span).or(rule.metadata.span),
        );
    }
    if rule.body.children.is_empty() {
        if rule.metadata.syntax == AdblockSyntax::AdblockPlus {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "Adblock Plus scriptlet rules require at least one call",
                rule.body.span.or(rule.metadata.span),
            );
        } else if !rule.exception {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "a blocking scriptlet rule must name a scriptlet",
                rule.body.span.or(rule.metadata.span),
            );
        }
        return;
    }
    if rule.body.children.len() > 1
        && matches!(
            rule.metadata.syntax,
            AdblockSyntax::AdGuard | AdblockSyntax::UBlockOrigin
        )
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "{} scriptlet rules support at most one call",
                rule.metadata.syntax.as_str()
            ),
            rule.body.span.or(rule.metadata.span),
        );
    }

    for call in &rule.body.children {
        if matches!(rule.metadata.syntax, AdblockSyntax::AdGuard)
            && call.children.iter().any(|parameter| {
                matches!(
                    parameter,
                    Parameter::Value(argument)
                        if matches!(argument.quote, QuoteKind::Unquoted | QuoteKind::Backtick)
                )
            })
        {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "AdGuard scriptlet arguments require single or double quotes",
                call.children
                    .iter()
                    .find_map(|parameter| match parameter {
                        Parameter::Value(argument)
                            if matches!(
                                argument.quote,
                                QuoteKind::Unquoted | QuoteKind::Backtick
                            ) =>
                        {
                            argument.span
                        }
                        _ => None,
                    })
                    .or(call.span)
                    .or(rule.body.span)
                    .or(rule.metadata.span),
            );
        }
        let Some(name) = call.children.first() else {
            if rule.metadata.syntax == AdblockSyntax::AdblockPlus || !rule.exception {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "a scriptlet call requires a first name",
                    call.span.or(rule.body.span).or(rule.metadata.span),
                );
            }
            continue;
        };
        let Parameter::Value(name_argument) = name else {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "a scriptlet call cannot begin with an empty parameter",
                parameter_span(name)
                    .or(call.span)
                    .or(rule.body.span)
                    .or(rule.metadata.span),
            );
            continue;
        };
        let name = name_argument.value.as_str();
        let base_span = name_argument
            .span
            .or(call.span)
            .or(rule.body.span)
            .or(rule.metadata.span);
        let table = scriptlets();
        if !validate_registry_feature(
            options,
            SyntaxFeature::scriptlet_injection(name),
            ValidationErrorKind::UnsupportedScriptlet,
            base_span,
            result,
        ) {
            continue;
        }
        if !table.exists_any(name) {
            push_error(
                result,
                if name.is_empty() {
                    ValidationErrorKind::InvalidValue
                } else {
                    ValidationErrorKind::UnsupportedScriptlet
                },
                format!("unknown scriptlet name {name:?}"),
                base_span,
            );
            continue;
        }
        let lookup_platform = compatibility_lookup_platform(
            table,
            name,
            options.platform,
            Some(rule.metadata.syntax),
        );
        let Some(data) = table.single(name, lookup_platform) else {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                format!(
                    "scriptlet {name:?} is not supported on {}",
                    options.platform.as_str()
                ),
                base_span,
            );
            continue;
        };
        if data.metadata.removed {
            push_error(
                result,
                ValidationErrorKind::UnsupportedScriptlet,
                lifecycle_message("scriptlet", name, &data.metadata),
                base_span,
            );
            continue;
        }
        if data.metadata.deprecated {
            push_warning(
                result,
                ValidationWarningKind::Deprecated,
                lifecycle_message("scriptlet", name, &data.metadata),
                base_span,
            );
        }
        if data.requires_trust {
            let trust_feature =
                SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::scriptlet(name));
            validate_registry_feature(
                options,
                trust_feature,
                ValidationErrorKind::TrustRequired,
                base_span,
                result,
            );
        }
        validate_scriptlet_trust(name, data, options, base_span, result);
        validate_scriptlet_parameters(
            call.children.as_slice(),
            data,
            rule.metadata.syntax,
            options,
            call.span.or(rule.body.span).or(rule.metadata.span),
            result,
        );
    }
}

fn is_abp_monitoring_only(rule: &ScriptletInjectionRule) -> bool {
    !rule.body.children.is_empty()
        && rule.body.children.iter().all(|call| {
            matches!(
                call.children.first(),
                Some(Parameter::Value(argument))
                    if argument.value.starts_with("log-if-") || argument.value == "race"
            )
        })
}

pub(super) fn validate_scriptlet_trust(
    name: &str,
    data: &ScriptletData,
    options: &ValidationOptions,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    if !data.requires_trust {
        return;
    }
    if !options.filter_list_trusted {
        push_error(
            result,
            ValidationErrorKind::TrustRequired,
            format!("scriptlet {name:?} requires a trusted filter-list context"),
            span,
        );
    }
    if !options.trusted_resource_eligible {
        push_error(
            result,
            ValidationErrorKind::TrustRequired,
            format!("scriptlet {name:?} requires trusted-resource eligibility"),
            span,
        );
    }
}

pub(super) fn validate_scriptlet_parameters(
    call: &[Parameter],
    data: &ScriptletData,
    syntax: AdblockSyntax,
    options: &ValidationOptions,
    call_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    if !data.parameters_known {
        return;
    }
    let supplied = &call[1..];
    let mode = trailing_jsonpath_mode(data, supplied);
    let extra_start = if data.parameters_variadic
        || matches!(
            data.metadata.name,
            "json-prune-fetch-response.js" | "json-prune-xhr-response.js"
        ) {
        supplied.len()
    } else {
        data.parameters.len() + usize::from(mode.is_some())
    };
    if supplied.len() > extra_start {
        for extra in &supplied[extra_start..] {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "scriptlet {:?} accepts at most {} parameter(s)",
                    data.metadata.name,
                    data.parameters.len()
                ),
                parameter_span(extra),
            );
        }
    }
    for (index, contract) in data.parameters.iter().enumerate() {
        let parameter = supplied.get(index);
        let value = parameter.and_then(|parameter| match parameter {
            Parameter::Value(argument) => Some(argument),
            Parameter::Empty { .. } => None,
        });
        let constraint = scriptlet_value_constraint(syntax, data.metadata.name, contract.name);
        if contract.required
            && value.is_none_or(|argument| {
                argument.value.is_empty()
                    && constraint.is_none_or(|constraint| !constraint.accepts(""))
            })
        {
            let message = if constraint.is_some_and(|constraint| constraint.accepts("")) {
                format!(
                    "scriptlet {:?} requires an explicit {} parameter",
                    data.metadata.name, contract.name
                )
            } else {
                format!(
                    "scriptlet {:?} requires a non-empty {} parameter",
                    data.metadata.name, contract.name
                )
            };
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                message,
                parameter.and_then(parameter_span).or(call_span),
            );
            continue;
        }
        let Some(argument) = value else {
            continue;
        };
        if let Some(constraint) = constraint
            && !constraint.accepts(&argument.value)
        {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "scriptlet {:?} parameter {} requires a {}",
                    data.metadata.name,
                    contract.name,
                    constraint.label()
                ),
                argument.span.or(call_span),
            );
        }
        if contract.role == ArgumentRole::RegularExpression {
            validate_regex_input(
                &argument.value,
                RegexContext::ScriptletArgument,
                options,
                argument.span.or(call_span),
                false,
                result,
            );
        }
        if matches!(
            contract.role,
            ArgumentRole::JsonPath | ArgumentRole::JsonPathNeedle
        ) {
            let Some(dialect) = contract.json_path_dialect else {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!(
                        "scriptlet {:?} lacks a JSONPath dialect for {}",
                        data.metadata.name, contract.name
                    ),
                    argument.span,
                );
                continue;
            };
            if !validate_registry_feature(
                options,
                SyntaxFeature::json_path_dialect(dialect),
                ValidationErrorKind::UnsupportedPlatform,
                argument.span.or(call_span),
                result,
            ) {
                continue;
            }
            let analysis = analyze_jsonpath_with_mode(
                &argument.value,
                argument.span,
                dialect,
                contract.role,
                mode.unwrap_or(JsonPathMode::Auto),
            );
            match analysis.state() {
                JsonPathAnalysisState::Supported => {}
                JsonPathAnalysisState::RecognizedUnsupported => push_warning(
                    result,
                    ValidationWarningKind::UnsupportedJsonPath,
                    analysis
                        .diagnostic()
                        .unwrap_or("recognized unsupported JSONPath construct"),
                    analysis.span(),
                ),
                JsonPathAnalysisState::Malformed => push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    analysis
                        .diagnostic()
                        .unwrap_or("malformed JSONPath expression"),
                    analysis.span(),
                ),
                JsonPathAnalysisState::NotJsonPath => push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "JSONPath metadata was applied to a non-JSONPath argument",
                    analysis.span(),
                ),
            }
            if analysis.requires_assignment_permission() {
                validate_registry_feature(
                    options,
                    SyntaxFeature::trust_gated_syntax(TrustGatedSyntax::json_path_assignment(
                        dialect,
                    )),
                    ValidationErrorKind::TrustRequired,
                    analysis.span(),
                    result,
                );
                if !options.filter_list_trusted
                    || !options.trusted_resource_eligible
                    || !options.jsonpath_assignment_allowed
                {
                    let operation = match analysis.operation() {
                        JsonPathOperation::Append => "append",
                        JsonPathOperation::Assignment => "assignment",
                        JsonPathOperation::Prune => "v2",
                        JsonPathOperation::None => "mutation",
                    };
                    push_error(
                        result,
                        ValidationErrorKind::TrustRequired,
                        format!(
                            "JSONPath {operation} requires trusted filter-list, trusted-resource, and assignment permission"
                        ),
                        analysis.span(),
                    );
                }
            }
            match (contract.role, analysis.state()) {
                (ArgumentRole::JsonPath, JsonPathAnalysisState::Supported)
                | (ArgumentRole::JsonPath, JsonPathAnalysisState::RecognizedUnsupported) => {
                    validate_jsonpath_inline_regexes(
                        &argument.value,
                        options,
                        argument.span.or(call_span),
                        result,
                    );
                }
                (
                    ArgumentRole::JsonPathNeedle,
                    JsonPathAnalysisState::Supported | JsonPathAnalysisState::RecognizedUnsupported,
                ) => {
                    validate_jsonpath_inline_regexes(
                        &argument.value,
                        options,
                        argument.span.or(call_span),
                        result,
                    );
                    validate_regex_input(
                        &argument.value,
                        RegexContext::JsonPathNeedle,
                        options,
                        argument.span.or(call_span),
                        false,
                        result,
                    );
                }
                _ => {}
            }
        }
    }
}

pub(super) fn trailing_jsonpath_mode(
    data: &ScriptletData,
    supplied: &[Parameter],
) -> Option<JsonPathMode> {
    if supplied.len() <= data.parameters.len() {
        return None;
    }
    let Parameter::Value(token) = supplied.get(data.parameters.len())? else {
        return None;
    };
    let has_adguard_jsonpath = data.parameters.iter().any(|parameter| {
        matches!(
            parameter.role,
            ArgumentRole::JsonPath | ArgumentRole::JsonPathNeedle
        ) && parameter.json_path_dialect
            == Some(crate::compatibility_tables::JsonPathDialect::AdGuard)
    });
    has_adguard_jsonpath
        .then(|| JsonPathMode::from_token(&token.value))
        .flatten()
}

pub(super) fn parameter_span(parameter: &Parameter) -> Option<SourceSpan> {
    match parameter {
        Parameter::Empty { span, .. } => *span,
        Parameter::Value(argument) => argument.span,
    }
}

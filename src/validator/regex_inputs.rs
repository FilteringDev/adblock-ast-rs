//! Validation for regex-bearing rule and modifier inputs.

use crate::errors::{ValidationError, ValidationErrorKind};
use crate::nodes::{AdblockProduct, DomainList, SourceSpan, Value};
use crate::regex::{CapabilitySupport, RegexContext, RegexProfile};

use crate::compatibility_tables::{
    RegexStageAvailability, extended_css_action, extended_css_operator,
};
use crate::nodes::ExtendedCssDialect;

use super::diagnostics::{ValidationResult, ValidationWarningKind, push_error, push_warning};
use super::options::ValidationOptions;
use super::regex::{
    RegexIssue, RegexIssueKind, RegexSpan, analyze_regex, procedural_action_arguments,
    procedural_regex_arguments,
};

pub(super) fn validate_regex_input(
    input: &str,
    context: RegexContext,
    options: &ValidationOptions,
    source_span: Option<SourceSpan>,
    exact_semantic_span: bool,
    result: &mut ValidationResult,
) -> bool {
    validate_regex_input_with_extraction(
        input,
        context,
        context,
        options,
        source_span,
        exact_semantic_span,
        result,
    )
}

pub(super) fn validate_typed_procedural_regex(
    input: &str,
    options: &ValidationOptions,
    source_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) -> bool {
    validate_regex_input_with_extraction(
        input,
        RegexContext::ProceduralSelector,
        RegexContext::ScriptletArgument,
        options,
        source_span,
        true,
        result,
    )
}

fn validate_regex_input_with_extraction(
    input: &str,
    context: RegexContext,
    extraction_context: RegexContext,
    options: &ValidationOptions,
    source_span: Option<SourceSpan>,
    exact_semantic_span: bool,
    result: &mut ValidationResult,
) -> bool {
    let extraction = analyze_regex(input, extraction_context, RegexProfile::ecmascript_legacy());
    if !extraction.is_present() {
        return false;
    }
    let resolved = match options.regex_behavior(context) {
        Ok(resolved) => resolved,
        Err(error) => {
            push_regex_error(
                result,
                ValidationErrorKind::InvalidConfiguration,
                format!("cannot resolve regular expression behavior for {context:?}: {error}"),
                extraction.span().and_then(|span| {
                    rebase_regex_span(source_span, span, input, exact_semantic_span)
                }),
                source_span,
            );
            return true;
        }
    };
    let Some(stages) = resolved.behavior().stages() else {
        push_regex_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!(
                "regular expressions in {context:?} are not supported on target platform {}",
                options.target
            ),
            extraction
                .span()
                .and_then(|span| rebase_regex_span(source_span, span, input, exact_semantic_span)),
            source_span,
        );
        return true;
    };
    if stages.is_empty() {
        push_regex_error(
            result,
            ValidationErrorKind::InvalidConfiguration,
            format!(
                "regular expression pipeline for {context:?} on target platform {} is empty",
                options.target
            ),
            source_span,
            source_span,
        );
        return true;
    }
    if let Some(opaque_stage) = stages.iter().find(|stage| stage.profile().is_opaque()) {
        for issue in extraction.issues().iter().filter(|issue| {
            issue.kind() != RegexIssueKind::InvalidEnvelope && is_intrinsic_regex_issue(issue, true)
        }) {
            map_regex_issue(
                issue,
                opaque_stage.stage(),
                context,
                input,
                source_span,
                exact_semantic_span,
                true,
                result,
            );
        }
    }
    for (stage_index, stage) in stages.iter().enumerate() {
        let analysis = analyze_regex(input, extraction_context, stage.profile());
        if !analysis.is_present() {
            push_regex_error(
                result,
                ValidationErrorKind::InvalidConfiguration,
                format!(
                    "regular expression pipeline stage {:?} did not recognize an admitted {context:?} literal",
                    stage.stage()
                ),
                source_span,
                source_span,
            );
            continue;
        }
        let mut rejected = false;
        for issue in analysis.issues() {
            map_regex_issue(
                issue,
                stage.stage(),
                context,
                input,
                source_span,
                exact_semantic_span,
                stage_index == 0,
                result,
            );
            rejected |= issue.is_error();
        }
        if rejected {
            break;
        }
        if stage.availability() == RegexStageAvailability::CapacityUnverified {
            push_warning(
                result,
                ValidationWarningKind::UnverifiedRegexCapacity,
                format!(
                    "regular expression in {context:?} passed static {:?} syntax checks, but native capacity and browser application are unverified",
                    stage.stage()
                ),
                analysis
                    .span()
                    .and_then(|span| {
                        rebase_regex_span(source_span, span, input, exact_semantic_span)
                    })
                    .or(source_span),
            );
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn map_regex_issue(
    issue: &RegexIssue,
    stage: crate::compatibility_tables::RegexStage,
    context: RegexContext,
    input: &str,
    source_span: Option<SourceSpan>,
    exact_semantic_span: bool,
    source_stage: bool,
    result: &mut ValidationResult,
) {
    let span = rebase_regex_span(source_span, issue.span(), input, exact_semantic_span);
    let structural = is_intrinsic_regex_issue(issue, source_stage);
    if structural {
        push_regex_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "regular expression in {context:?} was rejected by {:?}: {}",
                stage,
                issue.message()
            ),
            span,
            source_span,
        );
        return;
    }
    if issue.kind() == RegexIssueKind::OpaqueRegex
        || issue.support() == Some(CapabilitySupport::Unknown)
    {
        push_warning(
            result,
            ValidationWarningKind::UnverifiedRegex,
            format!(
                "regular expression in {context:?} is not fully verified by {:?}: {}",
                stage,
                issue.message()
            ),
            span.or(source_span),
        );
        return;
    }
    let kind = if issue.kind() == RegexIssueKind::InvalidFlag
        || issue.support() == Some(CapabilitySupport::Unsupported)
    {
        ValidationErrorKind::UnsupportedPlatform
    } else {
        push_warning(
            result,
            ValidationWarningKind::UnverifiedRegex,
            format!(
                "regular expression in {context:?} is not fully verified by {:?}: {}",
                stage,
                issue.message()
            ),
            span.or(source_span),
        );
        return;
    };
    push_regex_error(
        result,
        kind,
        format!(
            "regular expression in {context:?} was rejected by {:?}: {}",
            stage,
            issue.message()
        ),
        span,
        source_span,
    );
}

fn is_intrinsic_regex_issue(issue: &RegexIssue, source_stage: bool) -> bool {
    matches!(
        issue.kind(),
        RegexIssueKind::InvalidEnvelope
            | RegexIssueKind::UnclosedGroup
            | RegexIssueKind::UnexpectedClosingGroup
            | RegexIssueKind::UnclosedClass
            | RegexIssueKind::UnexpectedClosingClass
            | RegexIssueKind::UnexpectedClosingBrace
            | RegexIssueKind::MalformedClassRange
            | RegexIssueKind::DanglingEscape
            | RegexIssueKind::DuplicateFlag
            | RegexIssueKind::MalformedGroupName
    ) || matches!(issue.kind(), RegexIssueKind::InvalidFlag if source_stage)
        || matches!(
            issue.kind(),
            RegexIssueKind::MalformedQuantifier | RegexIssueKind::UnsupportedEscape
                if issue.support().is_none()
        )
}

fn rebase_regex_span(
    source_span: Option<SourceSpan>,
    relative: RegexSpan,
    input: &str,
    exact_semantic_span: bool,
) -> Option<SourceSpan> {
    let base = source_span?;
    if !exact_semantic_span || base.len() != input.len() || relative.end() > input.len() {
        return Some(base);
    }
    let start = base.start().checked_add(relative.start())?;
    let end = base.start().checked_add(relative.end())?;
    SourceSpan::new(start, end).ok()
}

pub(super) fn push_regex_error(
    result: &mut ValidationResult,
    kind: ValidationErrorKind,
    message: impl Into<String>,
    narrow_span: Option<SourceSpan>,
    fallback_span: Option<SourceSpan>,
) {
    let error = ValidationError::regex(kind, message);
    let error = narrow_span
        .or(fallback_span)
        .map_or(error.clone(), |span| error.with_span(span));
    result.errors.push(error);
}

pub(super) fn validate_procedural_selector(
    selector: &Value<String>,
    force_procedural: bool,
    domains: &DomainList,
    exception: bool,
    options: &ValidationOptions,
    fallback_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    validate_consumer_procedural_scope(
        selector,
        force_procedural,
        domains,
        exception,
        options,
        fallback_span,
        result,
    );
    if options.platform.product() == crate::nodes::AdblockProduct::Brave {
        validate_brave_procedural_actions(selector, fallback_span, result);
    }
    let arguments: Vec<super::regex::ProceduralRegexArgument> =
        procedural_regex_arguments(&selector.value);
    for argument in arguments {
        if options.platform.product() == crate::nodes::AdblockProduct::Brave
            && brave_action_prefix_accepts_literal_regex(selector, argument.start(), argument.end())
        {
            continue;
        }
        let input = &selector.value[argument.start()..argument.end()];
        let argument_span = selector
            .span
            .filter(|span| span.len() == selector.value.len())
            .and_then(|span| {
                let start = span.start().checked_add(argument.start())?;
                let end = span.start().checked_add(argument.end())?;
                SourceSpan::new(start, end).ok()
            })
            .or(selector.span)
            .or(fallback_span);
        validate_regex_input(
            input,
            RegexContext::ProceduralSelector,
            options,
            argument_span,
            true,
            result,
        );
    }
}

fn validate_consumer_procedural_scope(
    selector: &Value<String>,
    force_procedural: bool,
    domains: &DomainList,
    exception: bool,
    options: &ValidationOptions,
    fallback_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let (procedural, branches) = procedural_selector_shape(&selector.value);
    if !procedural && !force_procedural {
        return;
    }
    let product = options.platform.product();
    let has_domains = !domains.children.is_empty();
    let has_positive_domain = domains.children.iter().any(|domain| !domain.exception);
    let error = if product == AdblockProduct::Brave && !has_domains {
        Some("Brave procedural and action filters require a hostname constraint")
    } else if product == AdblockProduct::Brave && branches > 1 {
        Some("Brave does not support selector lists containing procedural operators")
    } else if product == AdblockProduct::WBlock && !exception && !has_positive_domain {
        Some("wBlock procedural and action filters require an active hostname")
    } else {
        None
    };
    if let Some(message) = error {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            message,
            domains.span.or(selector.span).or(fallback_span),
        );
    }
}

fn procedural_selector_shape(input: &str) -> (bool, usize) {
    let bytes = input.as_bytes();
    let mut procedural = false;
    let mut branches = 1;
    let mut index = 0;
    let mut parentheses = 0usize;
    let mut brackets = 0usize;
    let mut quote = None;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' {
            index += 2;
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
            index += 1;
            continue;
        }
        match byte {
            b'\'' | b'"' => quote = Some(byte),
            b'[' => brackets += 1,
            b']' => brackets = brackets.saturating_sub(1),
            b'(' => parentheses += 1,
            b')' => parentheses = parentheses.saturating_sub(1),
            b',' if parentheses == 0 && brackets == 0 => branches += 1,
            b':' if brackets == 0 => {
                let start = index + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_'))
                {
                    end += 1;
                }
                if end > start {
                    let name = &input[start..end];
                    procedural |= !matches!(name, "has" | "is" | "not")
                        && (extended_css_operator(name).is_some()
                            || extended_css_action(name).is_some());
                }
            }
            _ => {}
        }
        index += 1;
    }
    (procedural, branches)
}

fn brave_action_prefix_accepts_literal_regex(
    selector: &Value<String>,
    start: usize,
    end: usize,
) -> bool {
    procedural_action_arguments(&selector.value)
        .into_iter()
        .any(|action| {
            let raw = &selector.value[action.start()..action.end()];
            action.start() <= start
                && end <= action.end()
                && raw.as_bytes().first().is_some_and(u8::is_ascii_whitespace)
                && extended_css_action(action.name()).is_some_and(|capability| {
                    capability.forbids_quoted_or_regex_argument_prefix(ExtendedCssDialect::Brave)
                })
        })
}

fn validate_brave_procedural_actions(
    selector: &Value<String>,
    fallback_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    for argument in procedural_action_arguments(&selector.value) {
        let raw = &selector.value[argument.start()..argument.end()];
        let span = selector
            .span
            .filter(|span| span.len() == selector.value.len())
            .and_then(|span| {
                SourceSpan::new(
                    span.start().checked_add(argument.start())?,
                    span.start().checked_add(argument.end())?,
                )
                .ok()
            })
            .or(selector.span)
            .or(fallback_span);
        let Some(capability) = extended_css_action(argument.name()) else {
            continue;
        };
        if capability.forbids_quoted_or_regex_argument_prefix(ExtendedCssDialect::Brave)
            && matches!(
                raw.as_bytes().first(),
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
                span,
            );
        }
        if capability.requires_safe_style_declarations(ExtendedCssDialect::Brave) {
            super::extended_css::validate_safe_style_declarations(
                raw,
                span,
                ExtendedCssDialect::Brave,
                fallback_span,
                result,
            );
        }
    }
}

pub(super) fn validate_jsonpath_inline_regexes(
    input: &str,
    options: &ValidationOptions,
    source_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let mut offset = 0;
    while offset < input.len() {
        let suffix = &input[offset..];
        let detection = analyze_regex(
            suffix,
            RegexContext::JsonPathInline,
            RegexProfile::ecmascript_legacy(),
        );
        let Some(literal) = detection.span() else {
            return;
        };
        validate_regex_input(
            suffix,
            RegexContext::JsonPathInline,
            options,
            source_span,
            false,
            result,
        );
        let consumed = literal.end();
        if consumed == 0 {
            return;
        }
        offset += consumed;
    }
}

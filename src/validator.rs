//! Read-only compatibility validation for owned rule AST values.
//!
//! Validation never reparses source text and never mutates its input. It accepts
//! an already parsed [`Rule`] or [`FilterList`], consults the generated
//! compatibility tables for a concrete built-in or registered custom
//! [`Platform`], and returns ordered, owned diagnostics. Network/cosmetic
//! modifiers, redirects, scriptlets, selector/JSONPath dialects, and trust-gated
//! syntax are resolved through the explicitly supplied [`PlatformRegistry`].
//! Undefined support fails closed. Spans are copied from the narrowest
//! available AST value; when the AST has no locations, diagnostic spans are
//! `None`. Warnings (for example, deprecations) do not make a result invalid.

pub mod jsonpath;
pub mod regex;

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use crate::compatibility_tables::{
    ArgumentRole, CompatibilityMetadata, CompatibilityRecord, CompatibilityTable, FeatureSupport,
    ModifierData, ModifierValueValidator, Platform, PlatformQueryError, PlatformRegexBehavior,
    PlatformRegistry, RuleFamily, ScriptletData, SelectorDialect, SpecificPlatform, SyntaxFeature,
    TrustGatedSyntax, modifiers, scriptlets,
};
use crate::errors::{ValidationError, ValidationErrorKind};
use crate::nodes::{
    AdblockProduct, AdblockSyntax, CommentRule, CosmeticRule, CosmeticRuleSeparator,
    CssInjectionRule, DomainList, ElementHidingRule, FilterList, Modifier, NetworkRule, Parameter,
    QuoteKind, Rule, RuleCategory, ScriptletInjectionRule, SourceSpan, Value,
};
use crate::regex::RegexContext;
use crate::regex::{CapabilitySupport, RegexProfile};
use crate::utils::split_by_unquoted_unescaped_non_regex;

use self::jsonpath::{
    JsonPathAnalysisState, JsonPathMode, JsonPathOperation, analyze_jsonpath_with_mode,
};
use self::regex::{
    RegexIssue, RegexIssueKind, RegexSpan, analyze_regex, procedural_regex_arguments,
};

/// Validates one already parsed rule.
#[derive(Copy, Clone, Debug, Default)]
pub struct RuleValidator;

impl RuleValidator {
    /// Validates one rule without mutation or reparsing.
    #[must_use]
    pub fn validate(rule: &Rule, options: &ValidationOptions) -> ValidationResult {
        validate_rule(rule, options)
    }
}

/// Validates an already parsed complete filter list.
#[derive(Copy, Clone, Debug, Default)]
pub struct FilterListValidator;

impl FilterListValidator {
    /// Validates every rule in source order.
    #[must_use]
    pub fn validate(filter_list: &FilterList, options: &ValidationOptions) -> ValidationResult {
        validate_filter_list(filter_list, options)
    }
}

/// Validates independently constructed modifier nodes.
#[derive(Copy, Clone, Debug, Default)]
pub struct ModifierValidator;

impl ModifierValidator {
    /// Returns whether a modifier spelling exists in generated data.
    #[must_use]
    pub fn exists(modifier: &Modifier) -> bool {
        modifiers().has(&modifier.name.value)
    }

    /// Validates a modifier in the selected rule scope.
    #[must_use]
    pub fn validate(
        modifier: &Modifier,
        is_exception: bool,
        options: &ValidationOptions,
        scope: ModifierValidationScope,
    ) -> ValidationResult {
        let mut result = ValidationResult::default();
        if invalid_options(options, &mut result) {
            return result;
        }
        validate_modifiers(
            std::slice::from_ref(modifier),
            options,
            match scope {
                ModifierValidationScope::Network => ModifierScope::Network,
                ModifierValidationScope::Cosmetic => ModifierScope::Cosmetic,
            },
            is_exception,
            modifier.span,
            &mut result,
        );
        result
    }
}

/// Selects network or cosmetic support semantics for an independent modifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModifierValidationScope {
    /// A network filtering modifier.
    Network,
    /// A cosmetic filtering modifier.
    Cosmetic,
}

/// Owned validation context for one concrete adblock platform.
///
/// The three trust-related fields deliberately describe separate permissions:
/// the provenance of the filter list, whether trusted scriptlet resources may
/// be loaded, and whether JSONPath mutation syntax is admitted. Safe defaults
/// select AdGuard's Chrome extension with all three permissions disabled.
#[derive(Clone, Debug)]
pub struct ValidationOptions {
    /// Concrete compatibility target.
    pub platform: SpecificPlatform,
    /// Canonical public platform identity, including custom registry names.
    pub target: Platform,
    /// Immutable custom platform and support definitions.
    pub registry: Arc<PlatformRegistry>,
    /// Whether the input comes from a trusted filter-list context.
    pub filter_list_trusted: bool,
    /// Whether the selected environment is eligible to load trusted resources.
    pub trusted_resource_eligible: bool,
    /// Whether JSONPath assignment and `v2:` mutation mode are explicitly allowed.
    pub jsonpath_assignment_allowed: bool,
}

impl ValidationOptions {
    /// Creates safe options for `platform`.
    #[must_use]
    pub fn new(platform: SpecificPlatform) -> Self {
        Self {
            platform,
            target: Platform::from(platform),
            registry: Arc::new(PlatformRegistry::builtins()),
            filter_list_trusted: false,
            trusted_resource_eligible: false,
            jsonpath_assignment_allowed: false,
        }
    }

    /// Creates safe validation options for a built-in or registered custom
    /// concrete platform.
    ///
    /// # Errors
    ///
    /// Returns a typed platform query error for an unknown custom target.
    pub fn for_platform(
        platform: impl Into<Platform>,
        registry: Arc<PlatformRegistry>,
    ) -> Result<Self, PlatformQueryError> {
        let platform = platform.into();
        let specific = registry.specific_platform(platform.clone())?;
        Ok(Self {
            platform: specific,
            target: platform,
            registry,
            filter_list_trusted: false,
            trusted_resource_eligible: false,
            jsonpath_assignment_allowed: false,
        })
    }

    /// Resolves support for one independently tagged syntax feature.
    ///
    /// # Errors
    ///
    /// Returns a typed query error when the target is unregistered or support
    /// was not defined.
    pub fn support(
        &self,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<FeatureSupport, PlatformQueryError> {
        self.registry.concrete_support(self.target.clone(), feature)
    }

    /// Resolves the selected target's behavior for one regex-bearing context.
    ///
    /// # Errors
    ///
    /// Returns a typed query error when the target is unregistered or no
    /// explicit behavior was catalogued for the context.
    pub fn regex_behavior(
        &self,
        context: RegexContext,
    ) -> Result<PlatformRegexBehavior, PlatformQueryError> {
        self.registry
            .concrete_regex_behavior(self.target.clone(), context)
    }

    /// Sets the trusted filter-list context flag.
    #[must_use]
    pub fn with_filter_list_trusted(mut self, trusted: bool) -> Self {
        self.filter_list_trusted = trusted;
        self
    }

    /// Sets trusted-resource eligibility.
    #[must_use]
    pub fn with_trusted_resource_eligible(mut self, eligible: bool) -> Self {
        self.trusted_resource_eligible = eligible;
        self
    }

    /// Sets explicit JSONPath assignment permission.
    #[must_use]
    pub fn with_jsonpath_assignment_allowed(mut self, allowed: bool) -> Self {
        self.jsonpath_assignment_allowed = allowed;
        self
    }
}

impl PartialEq for ValidationOptions {
    fn eq(&self, other: &Self) -> bool {
        self.platform == other.platform
            && self.target == other.target
            && self.filter_list_trusted == other.filter_list_trusted
            && self.trusted_resource_eligible == other.trusted_resource_eligible
            && self.jsonpath_assignment_allowed == other.jsonpath_assignment_allowed
            && self.registry == other.registry
    }
}

impl Eq for ValidationOptions {}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self::new(SpecificPlatform::AdgExtChrome)
    }
}

/// Machine-readable reason for a non-fatal validation diagnostic.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValidationWarningKind {
    /// A compatible entry is deprecated and should be replaced.
    Deprecated,
    /// A copied syntax format cannot be checked without its source regex engine.
    UnverifiedModifierValue,
    /// A JSONPath construct is recognized but outside the supported analyzer subset.
    UnsupportedJsonPath,
    /// A regex profile intentionally leaves syntax or support unverified.
    UnverifiedRegex,
}

/// A non-fatal compatibility or confidence diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationWarning {
    kind: ValidationWarningKind,
    message: String,
    span: Option<SourceSpan>,
}

impl ValidationWarning {
    /// Creates a warning without a source range.
    #[must_use]
    pub fn new(kind: ValidationWarningKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
        }
    }

    /// Creates a warning at a narrow source range.
    #[must_use]
    pub fn at(kind: ValidationWarningKind, message: impl Into<String>, span: SourceSpan) -> Self {
        Self::new(kind, message).with_span(span)
    }

    /// Associates a source range with this warning.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Returns the warning classification.
    #[must_use]
    pub const fn kind(&self) -> ValidationWarningKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the associated narrow range, if source locations were retained.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }
}

impl fmt::Display for ValidationWarning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(span) = self.span {
            write!(
                formatter,
                "{} (bytes {}..{})",
                self.message,
                span.start(),
                span.end()
            )
        } else {
            formatter.write_str(&self.message)
        }
    }
}

/// Ordered validation errors and non-fatal warnings.
///
/// `is_valid` only considers `errors`; warnings never make a value invalid.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidationResult {
    /// Errors in AST/filter-list traversal order.
    pub errors: Vec<ValidationError>,
    /// Warnings in AST/filter-list traversal order.
    pub warnings: Vec<ValidationWarning>,
}

impl ValidationResult {
    /// Returns whether validation produced no errors.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }

    /// Returns whether validation produced at least one warning.
    #[must_use]
    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }

    /// Returns a slice of ordered validation errors.
    #[must_use]
    pub fn errors(&self) -> &[ValidationError] {
        &self.errors
    }

    /// Returns a slice of ordered validation warnings.
    #[must_use]
    pub fn warnings(&self) -> &[ValidationWarning] {
        &self.warnings
    }
}

/// Validates one already-parsed rule without mutation or reparsing.
///
/// The return value contains every independently actionable diagnostic in AST
/// order. Error and warning spans come only from retained AST locations.
/// Scriptlet scope is read from the AST: an absent call/name is accepted only
/// on an intentional exception rule, where both global and domain-restricted
/// scopes are represented directly by that rule. A present quoted empty name is
/// still a name value and is therefore not treated as the exception sentinel.
#[must_use]
pub fn validate_rule(rule: &Rule, options: &ValidationOptions) -> ValidationResult {
    let mut result = ValidationResult::default();
    if invalid_options(options, &mut result) {
        return result;
    }
    validate_rule_inner(rule, options, &mut result);
    result
}

/// Validates an already-built filter list without mutation or reparsing.
///
/// Per-rule diagnostics are concatenated in `FilterList::rules` order. Missing
/// raw text or source locations do not affect validation and yield no spans.
#[must_use]
pub fn validate_filter_list(
    filter_list: &FilterList,
    options: &ValidationOptions,
) -> ValidationResult {
    let mut result = ValidationResult::default();
    if invalid_options(options, &mut result) {
        return result;
    }
    for rule in &filter_list.children {
        validate_rule_inner(rule, options, &mut result);
    }
    result
}

fn invalid_options(options: &ValidationOptions, result: &mut ValidationResult) -> bool {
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

fn validate_regex_input(
    input: &str,
    context: RegexContext,
    options: &ValidationOptions,
    source_span: Option<SourceSpan>,
    exact_semantic_span: bool,
    result: &mut ValidationResult,
) -> bool {
    let extraction = analyze_regex(input, context, RegexProfile::ecmascript_legacy());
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
        let analysis = analyze_regex(input, context, stage.profile());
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

fn push_regex_error(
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

fn validate_procedural_selector(
    selector: &Value<String>,
    options: &ValidationOptions,
    fallback_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    for argument in procedural_regex_arguments(&selector.value) {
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

fn validate_jsonpath_inline_regexes(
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

fn validate_registry_feature(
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
            push_error(
                result,
                error_kind,
                format!(
                    "{feature} is not supported on target platform {}",
                    options.target
                ),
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

fn validate_rule_inner(rule: &Rule, options: &ValidationOptions, result: &mut ValidationResult) {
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
    if matches!(rule, Rule::Raw(_)) && !options.target.is_built_in() {
        push_error(
            result,
            ValidationErrorKind::UnsupportedPlatform,
            format!(
                "custom platform {} cannot validate an intentionally unparsed rule",
                options.target
            ),
            rule.span(),
        );
        return;
    }
    match rule {
        Rule::Empty(_) | Rule::Raw(_) | Rule::Comment(_) => {
            if let Rule::Comment(comment) = rule {
                validate_comment(comment, result);
            }
        }
        Rule::Invalid(invalid) => result.errors.push(validation_error(
            ValidationErrorKind::InvalidValue,
            format!("rule is invalid: {}", invalid.error.message()),
            invalid.error.span().or(invalid.metadata.span),
        )),
        Rule::Network(NetworkRule::Basic(network)) => {
            if crate::validator::regex::is_committed_network_regex(&network.pattern.value) {
                validate_regex_input(
                    &network.pattern.value,
                    RegexContext::NetworkPattern,
                    options,
                    network.pattern.span.or(network.metadata.span),
                    true,
                    result,
                );
            }
            if network.pattern.value.trim().is_empty()
                && network
                    .modifiers
                    .as_ref()
                    .is_none_or(|list| list.children.is_empty())
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "network pattern must not be empty",
                    network.pattern.span.or(network.metadata.span),
                );
            }
            if let Some(list) = &network.modifiers {
                if list.children.is_empty() {
                    push_error(
                        result,
                        ValidationErrorKind::InvalidValue,
                        "modifier list must not be empty",
                        list.span.or(network.metadata.span),
                    );
                } else {
                    validate_modifiers(
                        &list.children,
                        options,
                        ModifierScope::Network,
                        network.exception,
                        network.metadata.span,
                        result,
                    );
                }
            }
        }
        Rule::Network(NetworkRule::Host(host)) => {
            if host.ip.value.parse::<IpAddr>().is_err() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!("invalid hosts-file IP address {:?}", host.ip.value),
                    host.ip.span.or(host.metadata.span),
                );
            }
            if host.hostnames.children.is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "hosts rule requires at least one hostname",
                    host.hostnames.span.or(host.metadata.span),
                );
            }
            for hostname in &host.hostnames.children {
                if !valid_host_name(hostname.value.as_str()) {
                    push_error(
                        result,
                        ValidationErrorKind::InvalidValue,
                        format!("invalid hostname {:?}", hostname.value),
                        hostname.span.or(host.metadata.span),
                    );
                }
            }
        }
        Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) => {
            validate_separator_kind(
                "scriptlet",
                scriptlet.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::AdGuardScriptletInjection,
                    crate::nodes::CosmeticRuleSeparator::AdGuardScriptletInjectionException,
                    crate::nodes::CosmeticRuleSeparator::ElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ElementHidingException,
                    crate::nodes::CosmeticRuleSeparator::AdblockPlusSnippet,
                    crate::nodes::CosmeticRuleSeparator::AdblockPlusSnippetException,
                ],
                scriptlet.separator.span,
                scriptlet.metadata.span,
                result,
            );
            validate_cosmetic_common(
                scriptlet.metadata.syntax,
                false,
                scriptlet
                    .modifiers
                    .as_ref()
                    .map(|list| list.children.as_slice()),
                &scriptlet.domains,
                scriptlet.exception,
                separator_is_exception(scriptlet.separator.value),
                options,
                scriptlet.metadata.span,
                result,
            );
            if validate_scriptlet_syntax(scriptlet, options, result) {
                validate_scriptlet(scriptlet, options, result);
            }
        }
        Rule::Cosmetic(CosmeticRule::ElementHiding(element)) => {
            validate_selector_support(
                element.metadata.syntax,
                options,
                element
                    .body
                    .selector
                    .span
                    .or(element.body.span)
                    .or(element.metadata.span),
                result,
            );
            validate_cosmetic_product(
                element.metadata.syntax,
                element
                    .modifiers
                    .as_ref()
                    .is_some_and(|list| !list.children.is_empty()),
                None,
                "element-hiding",
                options,
                element.separator.span.or(element.metadata.span),
                result,
            );
            validate_separator_kind(
                "element-hiding",
                element.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::ElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ElementHidingException,
                    crate::nodes::CosmeticRuleSeparator::ExtendedCssElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ExtendedCssElementHidingException,
                ],
                element.separator.span,
                element.metadata.span,
                result,
            );
            validate_cosmetic_common(
                element.metadata.syntax,
                true,
                element
                    .modifiers
                    .as_ref()
                    .map(|list| list.children.as_slice()),
                &element.domains,
                element.exception,
                separator_is_exception(element.separator.value),
                options,
                element.metadata.span,
                result,
            );
            validate_element_separator(element, result);
            validate_procedural_selector(
                &element.body.selector,
                options,
                element.body.span.or(element.metadata.span),
                result,
            );
            if element.body.selector.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "element-hiding selector must not be empty",
                    element.body.selector.span.or(element.body.span),
                );
            }
        }
        Rule::Cosmetic(CosmeticRule::CssInjection(css)) => {
            validate_selector_support(
                css.metadata.syntax,
                options,
                css.body
                    .selector
                    .span
                    .or(css.body.span)
                    .or(css.metadata.span),
                result,
            );
            let required_product = match css.separator.value {
                crate::nodes::CosmeticRuleSeparator::AdGuardCssInjection
                | crate::nodes::CosmeticRuleSeparator::AdGuardCssInjectionException
                | crate::nodes::CosmeticRuleSeparator::AdGuardExtendedCssInjection
                | crate::nodes::CosmeticRuleSeparator::AdGuardExtendedCssInjectionException => {
                    Some(crate::nodes::AdblockProduct::AdGuard)
                }
                _ => None,
            };
            validate_cosmetic_product(
                css.metadata.syntax,
                css.modifiers
                    .as_ref()
                    .is_some_and(|list| !list.children.is_empty()),
                required_product,
                "CSS-injection",
                options,
                css.separator.span.or(css.metadata.span),
                result,
            );
            validate_separator_kind(
                "CSS-injection",
                css.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::ElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ElementHidingException,
                    crate::nodes::CosmeticRuleSeparator::ExtendedCssElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ExtendedCssElementHidingException,
                    crate::nodes::CosmeticRuleSeparator::AdGuardExtendedCssInjection,
                    crate::nodes::CosmeticRuleSeparator::AdGuardExtendedCssInjectionException,
                    crate::nodes::CosmeticRuleSeparator::AdGuardCssInjection,
                    crate::nodes::CosmeticRuleSeparator::AdGuardCssInjectionException,
                ],
                css.separator.span,
                css.metadata.span,
                result,
            );
            validate_cosmetic_common(
                css.metadata.syntax,
                true,
                css.modifiers.as_ref().map(|list| list.children.as_slice()),
                &css.domains,
                css.exception,
                separator_is_exception(css.separator.value),
                options,
                css.metadata.span,
                result,
            );
            validate_css_separator(css, result);
            validate_procedural_selector(
                &css.body.selector,
                options,
                css.body.span.or(css.metadata.span),
                result,
            );
            if css.body.selector.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "CSS selector must not be empty",
                    css.body.selector.span.or(css.body.span),
                );
            }
            if let Some(media_query) = &css.body.media_query
                && media_query.value.trim().is_empty()
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "CSS media query must not be empty",
                    media_query.span.or(css.body.span).or(css.metadata.span),
                );
            }
            if !css.body.remove
                && css.body.declarations.value.trim().is_empty()
                && !(css.metadata.syntax == AdblockSyntax::UBlockOrigin
                    && css.body.media_query.is_some())
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "CSS injection declarations must not be empty",
                    css.body.declarations.span.or(css.body.span),
                );
            }
            if css.body.remove && !css.body.declarations.value.is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "CSS removal action cannot also contain declarations",
                    css.body.declarations.span.or(css.body.span),
                );
            }
        }
        Rule::Cosmetic(CosmeticRule::HtmlFiltering(html)) => {
            let required_product = match html.separator.value {
                crate::nodes::CosmeticRuleSeparator::HtmlFiltering
                | crate::nodes::CosmeticRuleSeparator::HtmlFilteringException => {
                    Some(crate::nodes::AdblockProduct::AdGuard)
                }
                crate::nodes::CosmeticRuleSeparator::ElementHiding
                | crate::nodes::CosmeticRuleSeparator::ElementHidingException => {
                    Some(crate::nodes::AdblockProduct::UBlockOrigin)
                }
                _ => None,
            };
            validate_cosmetic_product(
                html.metadata.syntax,
                html.modifiers
                    .as_ref()
                    .is_some_and(|list| !list.children.is_empty()),
                required_product,
                "HTML-filtering",
                options,
                html.separator.span.or(html.metadata.span),
                result,
            );
            validate_separator_kind(
                "HTML-filtering",
                html.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::HtmlFiltering,
                    crate::nodes::CosmeticRuleSeparator::HtmlFilteringException,
                    crate::nodes::CosmeticRuleSeparator::ElementHiding,
                    crate::nodes::CosmeticRuleSeparator::ElementHidingException,
                ],
                html.separator.span,
                html.metadata.span,
                result,
            );
            validate_cosmetic_common(
                html.metadata.syntax,
                true,
                html.modifiers.as_ref().map(|list| list.children.as_slice()),
                &html.domains,
                html.exception,
                separator_is_exception(html.separator.value),
                options,
                html.metadata.span,
                result,
            );
            if let Some(selector) = &html.body.parsed_selector {
                if let Err(error) = crate::generator::generate_selector_list(selector) {
                    push_error(
                        result,
                        ValidationErrorKind::InvalidValue,
                        error.message(),
                        error
                            .span()
                            .or(selector.span)
                            .or(html.body.selector.span)
                            .or(html.body.span)
                            .or(html.metadata.span),
                    );
                }
            } else if html.body.selector.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "HTML-filtering selector must not be empty",
                    html.body
                        .selector
                        .span
                        .or(html.body.span)
                        .or(html.metadata.span),
                );
            }
            validate_procedural_selector(
                &html.body.selector,
                options,
                html.body.span.or(html.metadata.span),
                result,
            );
        }
        Rule::Cosmetic(CosmeticRule::JsInjection(js)) => {
            validate_cosmetic_product(
                js.metadata.syntax,
                js.modifiers
                    .as_ref()
                    .is_some_and(|list| !list.children.is_empty()),
                Some(crate::nodes::AdblockProduct::AdGuard),
                "JavaScript-injection",
                options,
                js.separator.span.or(js.metadata.span),
                result,
            );
            validate_separator_kind(
                "JavaScript-injection",
                js.separator.value,
                &[
                    crate::nodes::CosmeticRuleSeparator::AdGuardScriptletInjection,
                    crate::nodes::CosmeticRuleSeparator::AdGuardScriptletInjectionException,
                ],
                js.separator.span,
                js.metadata.span,
                result,
            );
            validate_cosmetic_common(
                js.metadata.syntax,
                false,
                js.modifiers.as_ref().map(|list| list.children.as_slice()),
                &js.domains,
                js.exception,
                separator_is_exception(js.separator.value),
                options,
                js.metadata.span,
                result,
            );
            if js.body.value.trim().is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "JavaScript body must not be empty",
                    js.body.span.or(js.metadata.span),
                );
            }
        }
    }
}

fn validate_comment(comment: &CommentRule, result: &mut ValidationResult) {
    let (message, span) = match comment {
        CommentRule::Simple(_) => return,
        CommentRule::Metadata(rule) => (
            rule.header.value.is_empty(),
            rule.header.span.or(rule.metadata.span),
        ),
        CommentRule::PreProcessor(rule) => (
            rule.name.value.is_empty(),
            rule.name.span.or(rule.metadata.span),
        ),
        CommentRule::Config(rule) => (
            rule.command.value.is_empty(),
            rule.command.span.or(rule.metadata.span),
        ),
        CommentRule::Hint(rule) if rule.hints.is_empty() => (true, rule.metadata.span),
        CommentRule::Hint(rule) => {
            if let Some(hint) = rule.hints.iter().find(|hint| hint.name.value.is_empty()) {
                (true, hint.name.span.or(rule.metadata.span))
            } else {
                return;
            }
        }
        CommentRule::Agent(rule) if rule.agents.is_empty() => (true, rule.metadata.span),
        CommentRule::Agent(rule) => {
            if let Some(agent) = rule
                .agents
                .iter()
                .find(|agent| agent.adblock.value.is_empty())
            {
                (true, agent.adblock.span.or(rule.metadata.span))
            } else {
                return;
            }
        }
    };
    if message {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "comment requires a non-empty semantic discriminator",
            span,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_cosmetic_common(
    syntax: AdblockSyntax,
    allow_ubo_matches_path: bool,
    modifiers: Option<&[Modifier]>,
    domains: &DomainList,
    exception: bool,
    separator_exception: bool,
    options: &ValidationOptions,
    rule_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    if exception != separator_exception {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "cosmetic exception state does not match its separator",
            rule_span,
        );
    }
    for domain in &domains.children {
        let regex = crate::validator::regex::is_committed_network_regex(&domain.value.value)
            && validate_regex_input(
                &domain.value.value,
                RegexContext::CosmeticDomainItem,
                options,
                domain.value.span.or(domains.span).or(rule_span),
                true,
                result,
            );
        if !regex && !valid_domain(&domain.value.value) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!("invalid cosmetic domain {:?}", domain.value.value),
                domain.value.span.or(domains.span).or(rule_span),
            );
        }
    }
    if let Some(modifiers) = modifiers {
        let span = modifiers
            .first()
            .and_then(|modifier| modifier.span.or(modifier.name.span))
            .or(rule_span);
        if modifiers.is_empty() {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "modifier list must not be empty",
                span,
            );
        } else if syntax == AdblockSyntax::AdGuard {
            validate_modifiers(
                modifiers,
                options,
                ModifierScope::Cosmetic,
                exception,
                rule_span,
                result,
            );
        } else if syntax == AdblockSyntax::UBlockOrigin && allow_ubo_matches_path {
            if modifiers.len() != 1 {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "uBlock Origin cosmetic rules support one matches-path modifier",
                    span,
                );
                return;
            }
            let modifier = &modifiers[0];
            if !validate_registry_feature(
                options,
                SyntaxFeature::cosmetic_modifier(modifier.name.value.as_str()),
                ValidationErrorKind::UnsupportedPlatform,
                modifier.name.span.or(modifier.span).or(span),
                result,
            ) {
                return;
            }
            if modifier.name.value != "matches-path" {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "uBlock Origin cosmetic modifiers must be matches-path",
                    modifier.name.span.or(modifier.span).or(span),
                );
            } else if modifier
                .value
                .as_ref()
                .is_none_or(|value| value.value.is_empty())
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "uBlock Origin matches-path modifier requires a non-empty value",
                    modifier.span.or(span),
                );
            } else if let Some(value) = &modifier.value {
                validate_regex_input(
                    &value.value,
                    RegexContext::MatchesPath,
                    options,
                    value.span.or(modifier.span).or(span),
                    true,
                    result,
                );
            }
        } else {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "cosmetic modifiers are incompatible with this syntax",
                span,
            );
        }
    }
}

fn validate_scriptlet_syntax(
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

fn validate_element_separator(rule: &ElementHidingRule, result: &mut ValidationResult) {
    if rule.metadata.syntax == AdblockSyntax::AdGuard && rule.modifiers.is_none() {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "AdGuard element hiding requires cosmetic modifiers",
            rule.separator.span.or(rule.metadata.span),
        );
    }
    let compatible = matches!(
        (rule.metadata.syntax, rule.exception, rule.separator.value),
        (
            AdblockSyntax::Common,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::Common,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        ) | (
            AdblockSyntax::UBlockOrigin,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::UBlockOrigin,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        ) | (
            AdblockSyntax::AdGuard,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::AdGuard,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        )
    );
    if !compatible {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "element-hiding separator is incompatible with syntax or exception state",
            rule.separator.span.or(rule.metadata.span),
        );
    }
}

fn validate_css_separator(rule: &CssInjectionRule, result: &mut ValidationResult) {
    if rule.metadata.syntax == AdblockSyntax::AdGuard
        && rule.modifiers.is_none()
        && matches!(
            rule.separator.value,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ElementHidingException
        )
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "AdGuard CSS injection with a normal separator requires modifiers",
            rule.separator.span.or(rule.metadata.span),
        );
    }
    let compatible = matches!(
        (rule.metadata.syntax, rule.exception, rule.separator.value),
        (
            AdblockSyntax::AdGuard,
            false,
            CosmeticRuleSeparator::AdGuardCssInjection
                | CosmeticRuleSeparator::AdGuardExtendedCssInjection
                | CosmeticRuleSeparator::ElementHiding,
        ) | (
            AdblockSyntax::AdGuard,
            true,
            CosmeticRuleSeparator::AdGuardCssInjectionException
                | CosmeticRuleSeparator::AdGuardExtendedCssInjectionException
                | CosmeticRuleSeparator::ElementHidingException,
        ) | (
            AdblockSyntax::UBlockOrigin,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::UBlockOrigin,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        ) | (
            AdblockSyntax::AdblockPlus,
            false,
            CosmeticRuleSeparator::ElementHiding | CosmeticRuleSeparator::ExtendedCssElementHiding,
        ) | (
            AdblockSyntax::AdblockPlus,
            true,
            CosmeticRuleSeparator::ElementHidingException
                | CosmeticRuleSeparator::ExtendedCssElementHidingException,
        )
    );
    if !compatible {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "CSS separator is incompatible with syntax or exception state",
            rule.separator.span.or(rule.metadata.span),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_cosmetic_product(
    syntax: crate::nodes::AdblockSyntax,
    has_modifiers: bool,
    required_product: Option<crate::nodes::AdblockProduct>,
    kind: &str,
    options: &ValidationOptions,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) -> bool {
    if let Some(required_product) = required_product {
        if syntax.product() != Some(required_product) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "{kind} separator requires {} syntax",
                    required_product.as_str()
                ),
                span,
            );
            return false;
        }
        if !options.platform.accepts_syntax(syntax) {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                format!(
                    "{kind} syntax is not valid for target platform {}",
                    options.platform.as_str()
                ),
                span,
            );
            return false;
        }
    } else if syntax == crate::nodes::AdblockSyntax::Common
        && (has_modifiers || kind == "CSS-injection")
    {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!("{kind} AST cannot use Common syntax in this form"),
            span,
        );
        return false;
    }
    true
}

fn separator_is_exception(separator: crate::nodes::CosmeticRuleSeparator) -> bool {
    use crate::nodes::CosmeticRuleSeparator as S;
    matches!(
        separator,
        S::ElementHidingException
            | S::ExtendedCssElementHidingException
            | S::AdGuardExtendedCssInjectionException
            | S::AdGuardCssInjectionException
            | S::AdGuardScriptletInjectionException
            | S::AdblockPlusSnippetException
            | S::HtmlFilteringException
    )
}

fn validate_selector_support(
    syntax: AdblockSyntax,
    options: &ValidationOptions,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let dialect = match syntax {
        AdblockSyntax::Common => SelectorDialect::CommonCss,
        AdblockSyntax::AdGuard => SelectorDialect::AdGuard,
        AdblockSyntax::UBlockOrigin => SelectorDialect::UBlockOrigin,
        AdblockSyntax::AdblockPlus => SelectorDialect::AdblockPlus,
    };
    validate_registry_feature(
        options,
        SyntaxFeature::selector_dialect(dialect),
        ValidationErrorKind::UnsupportedPlatform,
        span,
        result,
    );
}

fn validate_separator_kind(
    kind: &str,
    separator: crate::nodes::CosmeticRuleSeparator,
    allowed: &[crate::nodes::CosmeticRuleSeparator],
    separator_span: Option<SourceSpan>,
    rule_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    if !allowed.contains(&separator) {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "separator {:?} is not valid for a {kind} rule",
                separator.as_str()
            ),
            separator_span.or(rule_span),
        );
    }
}

#[derive(Copy, Clone, Debug)]
enum ModifierScope {
    Network,
    Cosmetic,
}

fn compatibility_lookup_platform<T: CompatibilityRecord + 'static>(
    table: &CompatibilityTable<T>,
    name: &str,
    target: SpecificPlatform,
    preferred_syntax: Option<AdblockSyntax>,
) -> SpecificPlatform {
    if target.product() != AdblockProduct::WBlock {
        return target;
    }
    let preferred = preferred_syntax
        .and_then(AdblockSyntax::product)
        .and_then(|product| match product {
            AdblockProduct::AdGuard => Some(SpecificPlatform::AdgExtChrome),
            AdblockProduct::UBlockOrigin => Some(SpecificPlatform::UboExtChrome),
            AdblockProduct::AdblockPlus => Some(SpecificPlatform::AbpExtChrome),
            AdblockProduct::WBlock => None,
        });
    preferred
        .into_iter()
        .chain([
            SpecificPlatform::UboExtChrome,
            SpecificPlatform::AdgExtChrome,
            SpecificPlatform::AbpExtChrome,
        ])
        .find(|platform| table.exists(name, platform.mask()))
        .unwrap_or(target)
}

fn validate_modifiers(
    list: &[Modifier],
    options: &ValidationOptions,
    scope: ModifierScope,
    rule_exception: bool,
    rule_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    #[derive(Copy, Clone)]
    struct ResolvedModifier<'a> {
        modifier: &'a Modifier,
        data: &'a ModifierData,
        identity: &'static str,
    }

    let mut resolved = Vec::new();
    for modifier in list {
        let source_name = modifier.name.value.as_str();
        let table = modifiers();
        if source_name.is_empty() {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "modifier name must not be empty",
                modifier.name.span.or(modifier.span).or(rule_span),
            );
            continue;
        }
        if matches!(scope, ModifierScope::Cosmetic)
            && source_name == "matches-path"
            && options.platform.accepts_syntax(AdblockSyntax::UBlockOrigin)
        {
            if !validate_registry_feature(
                options,
                SyntaxFeature::cosmetic_modifier(source_name),
                ValidationErrorKind::UnsupportedPlatform,
                modifier.name.span.or(modifier.span).or(rule_span),
                result,
            ) {
                continue;
            }
            if modifier
                .value
                .as_ref()
                .is_none_or(|value| value.value.is_empty())
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    "uBlock Origin matches-path modifier requires a non-empty value",
                    modifier.span.or(modifier.name.span).or(rule_span),
                );
            } else if let Some(value) = &modifier.value {
                validate_regex_input(
                    &value.value,
                    RegexContext::MatchesPath,
                    options,
                    value
                        .span
                        .or(modifier.span)
                        .or(modifier.name.span)
                        .or(rule_span),
                    true,
                    result,
                );
            }
            continue;
        }
        let Some(source_row) = table.row(source_name) else {
            push_error(
                result,
                ValidationErrorKind::UnknownModifier,
                format!("unknown modifier {source_name:?}"),
                modifier.name.span.or(modifier.span).or(rule_span),
            );
            continue;
        };
        let feature = match scope {
            ModifierScope::Network => SyntaxFeature::network_modifier(source_name),
            ModifierScope::Cosmetic => SyntaxFeature::cosmetic_modifier(source_name),
        };
        if !validate_registry_feature(
            options,
            feature,
            ValidationErrorKind::UnsupportedPlatform,
            modifier.name.span.or(modifier.span).or(rule_span),
            result,
        ) {
            continue;
        }
        let mut lookup_name = source_name.to_owned();
        let mut negation_consumed_by_alias = false;
        if modifier.exception {
            for logical_name in std::iter::once(source_name).chain(
                source_row
                    .names
                    .iter()
                    .copied()
                    .filter(|name| *name != source_name),
            ) {
                let encoded_alias = format!("~{logical_name}");
                let alias_platform =
                    compatibility_lookup_platform(table, &encoded_alias, options.platform, None);
                if table.exists(&encoded_alias, alias_platform.mask()) {
                    lookup_name = encoded_alias;
                    negation_consumed_by_alias = true;
                    break;
                }
            }
        }
        let row = if negation_consumed_by_alias {
            table
                .row(&lookup_name)
                .expect("negated alias exists by compatibility lookup")
        } else {
            source_row
        };
        let lookup_platform =
            compatibility_lookup_platform(table, &lookup_name, options.platform, None);
        let Some(data) = table.single(&lookup_name, lookup_platform) else {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                format!(
                    "modifier {source_name:?} is not supported on {}",
                    options.platform.as_str()
                ),
                modifier.name.span.or(modifier.span).or(rule_span),
            );
            continue;
        };
        if !table.exists(&lookup_name, lookup_platform.mask()) {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                format!(
                    "modifier spelling {source_name:?} is not available on {}",
                    options.platform.as_str()
                ),
                modifier.name.span.or(modifier.span).or(rule_span),
            );
            continue;
        }
        if data.metadata.removed {
            lifecycle_error(
                "modifier",
                source_name,
                &data.metadata,
                modifier,
                result,
                rule_span,
            );
            continue;
        }
        if data.metadata.deprecated {
            lifecycle_warning(
                "modifier",
                source_name,
                &data.metadata,
                modifier.name.span.or(modifier.span).or(rule_span),
                result,
            );
        }
        validate_modifier_shape(
            modifier,
            data,
            negation_consumed_by_alias,
            rule_exception,
            options,
            rule_span,
            result,
        );
        resolved.push(ResolvedModifier {
            modifier,
            data,
            identity: row.identity,
        });
    }

    for right_index in 0..resolved.len() {
        let right = resolved[right_index];
        for left in &resolved[..right_index] {
            let duplicate = left.identity == right.identity;
            if duplicate {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!("duplicate modifier {:?}", right.data.metadata.name),
                    right
                        .modifier
                        .span
                        .or(right.modifier.name.span)
                        .or(rule_span),
                );
                continue;
            }
            if modifiers_conflict(left.data, right.identity)
                || modifiers_conflict(right.data, left.identity)
            {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!(
                        "modifiers {:?} and {:?} conflict",
                        left.data.metadata.name, right.data.metadata.name
                    ),
                    right
                        .modifier
                        .span
                        .or(right.modifier.name.span)
                        .or(left.modifier.span)
                        .or(rule_span),
                );
            }
        }
    }
}

fn modifiers_conflict(data: &ModifierData, other_identity: &str) -> bool {
    let listed = data.conflicts.iter().any(|conflict| {
        modifiers()
            .row(conflict)
            .is_some_and(|row| row.identity == other_identity)
    });
    if data.inverse_conflicts {
        !listed
    } else {
        listed
    }
}

fn validate_modifier_shape(
    modifier: &Modifier,
    data: &ModifierData,
    negation_consumed_by_alias: bool,
    rule_exception: bool,
    options: &ValidationOptions,
    rule_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let span = modifier.span.or(modifier.name.span).or(rule_span);
    if modifier.exception && !negation_consumed_by_alias && !data.negatable {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!("modifier {:?} cannot be negated", modifier.name.value),
            span,
        );
    }
    if data.block_only && rule_exception {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!("modifier {:?} is block-only", modifier.name.value),
            span,
        );
    }
    if data.exception_only && !rule_exception {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!("modifier {:?} is exception-only", modifier.name.value),
            span,
        );
    }
    match &modifier.value {
        Some(value) => {
            if !data.assignable {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!("modifier {:?} does not accept a value", modifier.name.value),
                    value.span.or(span),
                );
                return;
            }
            if value.value.is_empty() {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!(
                        "modifier {:?} requires a non-empty value",
                        modifier.name.value
                    ),
                    value.span.or(span),
                );
                return;
            }
            validate_modifier_value(modifier, data, value, options, result, rule_span);
            if matches!(modifier.name.value.as_str(), "redirect" | "redirect-rule") {
                let _ = validate_registry_feature(
                    options,
                    SyntaxFeature::redirect(
                        crate::compatibility_tables::normalize_redirect_name(&value.value)
                            .into_owned(),
                    ),
                    ValidationErrorKind::UnsupportedPlatform,
                    value.span.or(span),
                    result,
                );
            }
        }
        None => {
            if data.assignable && !modifier_value_may_be_omitted(data, rule_exception) {
                push_error(
                    result,
                    ValidationErrorKind::InvalidValue,
                    format!(
                        "modifier {:?} requires an assigned value",
                        modifier.name.value
                    ),
                    span,
                );
            }
        }
    }
}

const fn modifier_value_may_be_omitted(data: &ModifierData, rule_exception: bool) -> bool {
    data.value_optional && (!data.value_optional_exception_only || rule_exception)
}

fn validate_modifier_value(
    modifier: &Modifier,
    data: &ModifierData,
    value: &Value<String>,
    options: &ValidationOptions,
    result: &mut ValidationResult,
    rule_span: Option<SourceSpan>,
) {
    let span = value
        .span
        .or(modifier.span)
        .or(modifier.name.span)
        .or(rule_span);
    if data.value_validator == Some(ModifierValueValidator::PipeSeparatedDomains) {
        validate_domain_modifier_value(
            &value.value,
            value.span.or(modifier.span).or(rule_span),
            options,
            result,
        );
        return;
    }
    if let Some(context) = modifier_regex_context(&modifier.name.value) {
        if context == RegexContext::ReplaceValue
            && options.platform.product() == AdblockProduct::UBlockOrigin
            && (value.value.starts_with("json:") || value.value.starts_with("jsonl:"))
        {
            let payload = value
                .value
                .strip_prefix("json:")
                .or_else(|| value.value.strip_prefix("jsonl:"))
                .expect("recognized JSON replacement prefix");
            validate_jsonpath_inline_regexes(payload, options, span, result);
            return;
        }
        if context == RegexContext::UrlTransformValue {
            validate_urltransform_modifier(&value.value, options, span, result);
            return;
        }
        let present = validate_regex_input(&value.value, context, options, span, true, result);
        if !present
            && matches!(
                context,
                RegexContext::ReplaceValue | RegexContext::UrlTransformValue
            )
        {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "modifier {:?} requires a slash-delimited substitution regular expression",
                    modifier.name.value
                ),
                span,
            );
        }
        return;
    }
    let valid = if let Some(validator) = data.value_validator {
        match validator {
            ModifierValueValidator::Regexp => validate_regex_input(
                &value.value,
                RegexContext::NetworkPattern,
                options,
                span,
                true,
                result,
            ),
            _ => validate_known_modifier_value(validator, &value.value),
        }
    } else if data.value_format.is_some() {
        result.warnings.push(ValidationWarning::new(
            ValidationWarningKind::UnverifiedModifierValue,
            format!(
                "modifier {:?} value uses copied regex syntax and was not fully validated",
                modifier.name.value
            )
            .to_string(),
        ));
        if let Some(span) = span {
            let warning = result.warnings.last_mut().expect("warning was just pushed");
            warning.span = Some(span);
        }
        true
    } else {
        true
    };
    if !valid {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            format!(
                "invalid value {:?} for modifier {:?}",
                value.value, modifier.name.value
            ),
            span,
        );
    }
}

fn validate_urltransform_modifier(
    value: &str,
    options: &ValidationOptions,
    source_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let mut cursor = 0;
    while cursor < value.len() {
        let segment_start = cursor;
        let segment_end = if value.as_bytes().get(cursor) == Some(&b'/') {
            let Some(pattern_end) = urltransform_slash(value, cursor + 1, true) else {
                let incomplete = &value[cursor..];
                validate_urltransform_segment(incomplete, cursor, options, source_span, result);
                return;
            };
            let Some(replacement_end) = urltransform_slash(value, pattern_end + 1, false) else {
                let incomplete = &value[cursor..];
                validate_urltransform_segment(incomplete, cursor, options, source_span, result);
                return;
            };
            let mut end = replacement_end + 1;
            while value
                .as_bytes()
                .get(end)
                .is_some_and(u8::is_ascii_alphabetic)
            {
                end += 1;
            }
            end
        } else {
            value[cursor..]
                .find('|')
                .map_or(value.len(), |relative| cursor + relative)
        };
        let segment = &value[segment_start..segment_end];
        if segment.is_empty() {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "URL transform pipeline contains an empty segment",
                urltransform_segment_span(source_span, segment_start, segment_end, value.len()),
            );
        } else if matches!(segment, "b64" | "pct") {
            if options
                .regex_behavior(RegexContext::UrlTransformValue)
                .is_ok_and(|behavior| {
                    behavior.behavior().stages().is_some_and(|stages| {
                        stages.iter().any(|stage| {
                            stage.stage()
                                == crate::compatibility_tables::RegexStage::DeclarativeNetwork
                        })
                    })
                })
            {
                push_regex_error(
                    result,
                    ValidationErrorKind::UnsupportedPlatform,
                    format!(
                        "URL transform operation {segment:?} is not representable in a declarative-network pipeline"
                    ),
                    urltransform_segment_span(source_span, segment_start, segment_end, value.len()),
                    source_span,
                );
            }
        } else if segment.starts_with('/') {
            validate_urltransform_segment(segment, segment_start, options, source_span, result);
        } else {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!("unknown URL transform pipeline operation {segment:?}"),
                urltransform_segment_span(source_span, segment_start, segment_end, value.len()),
            );
        }
        if segment_end == value.len() {
            return;
        }
        if value.as_bytes().get(segment_end) != Some(&b'|') {
            let bad_end = value[segment_end..]
                .find('|')
                .map_or(value.len(), |relative| segment_end + relative);
            validate_urltransform_segment(
                &value[segment_start..bad_end],
                segment_start,
                options,
                source_span,
                result,
            );
            cursor = bad_end + usize::from(bad_end < value.len());
            continue;
        }
        cursor = segment_end + 1;
    }
}

fn validate_urltransform_segment(
    segment: &str,
    offset: usize,
    options: &ValidationOptions,
    source_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    let segment_span = source_span.and_then(|span| {
        let start = span.start().checked_add(offset)?;
        let end = start.checked_add(segment.len())?;
        SourceSpan::new(start, end).ok()
    });
    let present = validate_regex_input(
        segment,
        RegexContext::UrlTransformValue,
        options,
        segment_span.or(source_span),
        segment_span.is_some(),
        result,
    );
    if !present {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "URL transform substitution requires a slash-delimited regular expression",
            segment_span.or(source_span),
        );
    }
}

fn urltransform_segment_span(
    source_span: Option<SourceSpan>,
    start: usize,
    end: usize,
    input_len: usize,
) -> Option<SourceSpan> {
    source_span
        .filter(|span| span.len() == input_len)
        .and_then(|span| {
            let start = span.start().checked_add(start)?;
            let end = span.start().checked_add(end)?;
            SourceSpan::new(start, end).ok()
        })
}

fn urltransform_slash(input: &str, mut index: usize, honor_class: bool) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut in_class = false;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 1;
            if index < bytes.len() {
                index += urltransform_char_width(input, index);
            }
            continue;
        }
        match bytes[index] {
            b'[' if honor_class && !in_class => in_class = true,
            b']' if honor_class && in_class => in_class = false,
            b'/' if !in_class => return Some(index),
            _ => {}
        }
        index += urltransform_char_width(input, index);
    }
    None
}

fn urltransform_char_width(input: &str, index: usize) -> usize {
    input[index..].chars().next().map_or(1, char::len_utf8)
}

fn modifier_regex_context(name: &str) -> Option<RegexContext> {
    Some(match name {
        "header" => RegexContext::HeaderValue,
        "hls" => RegexContext::HlsValue,
        "removeparam" => RegexContext::RemoveParamValue,
        "replace" => RegexContext::ReplaceValue,
        "urltransform" => RegexContext::UrlTransformValue,
        _ => return None,
    })
}

fn validate_domain_modifier_value(
    value: &str,
    source_span: Option<SourceSpan>,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
    let mut offset = 0;
    for raw_item in split_by_unquoted_unescaped_non_regex(value, b'|') {
        let item_offset = offset;
        offset += raw_item.len() + 1;
        let (exception, item) = raw_item
            .strip_prefix('~')
            .map_or((false, raw_item), |item| (true, item));
        let marker_offset = usize::from(exception);
        let item_span = source_span
            .filter(|span| span.len() == value.len())
            .and_then(|span| {
                let start = span.start().checked_add(item_offset + marker_offset)?;
                let end = start.checked_add(item.len())?;
                SourceSpan::new(start, end).ok()
            })
            .or(source_span);
        if item.is_empty() {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                "domain modifier contains an empty item",
                item_span,
            );
            continue;
        }
        if crate::validator::regex::is_committed_network_regex(item) {
            validate_regex_input(
                item,
                RegexContext::DomainItem,
                options,
                item_span,
                true,
                result,
            );
        } else if !valid_modifier_domain(item, true) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!("invalid domain modifier item {raw_item:?}"),
                item_span,
            );
        }
    }
}

fn validate_known_modifier_value(kind: ModifierValueValidator, value: &str) -> bool {
    match kind {
        ModifierValueValidator::Domain => valid_modifier_domain(strip_domain_marker(value), true),
        ModifierValueValidator::PipeSeparatedDomains => valid_domain_list(value, true, false),
        ModifierValueValidator::PipeSeparatedDenyallowDomains => {
            valid_domain_list(value, false, false)
        }
        ModifierValueValidator::PipeSeparatedApps => valid_app_list(value),
        ModifierValueValidator::PipeSeparatedMethods => valid_method_list(value),
        ModifierValueValidator::PipeSeparatedStealthOptions => {
            value.split('|').all(valid_stealth_option)
        }
        ModifierValueValidator::Url => valid_url(value),
        ModifierValueValidator::Regexp => valid_delimited_regex(value),
        ModifierValueValidator::CspValue => valid_csp_value(value),
        ModifierValueValidator::PermissionsValue => valid_permissions_value(value),
    }
}

fn strip_domain_marker(value: &str) -> &str {
    value.strip_prefix('~').unwrap_or(value)
}

fn valid_domain_list(value: &str, allow_exceptions: bool, allow_regex: bool) -> bool {
    split_by_unquoted_unescaped_non_regex(value, b'|')
        .into_iter()
        .all(|item| {
            let (exception, domain) = item
                .strip_prefix('~')
                .map_or((false, item), |domain| (true, domain));
            !domain.is_empty()
                && (allow_exceptions || !exception)
                && if allow_exceptions {
                    valid_modifier_domain(domain, true)
                        || (allow_regex && valid_domain_regex(domain))
                } else {
                    !domain.contains('*') && valid_domain(domain)
                }
        })
}

fn valid_app_list(value: &str) -> bool {
    value.split('|').all(|item| {
        !item.is_empty()
            && item.split('.').all(|chunk| {
                !chunk.is_empty()
                    && chunk
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
    })
}

fn valid_url(value: &str) -> bool {
    (value.starts_with("http://") || value.starts_with("https://"))
        && value.len() > 8
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte < 0x20)
}

fn valid_method_list(value: &str) -> bool {
    let mut exception = None;
    value.split('|').all(|raw| {
        let (negated, method) = raw
            .strip_prefix('~')
            .map_or((false, raw), |method| (true, method));
        if exception.is_some_and(|expected| expected != negated) {
            return false;
        }
        exception = Some(negated);
        matches!(
            method,
            "connect" | "delete" | "get" | "head" | "options" | "patch" | "post" | "put" | "trace"
        )
    })
}

fn valid_stealth_option(value: &str) -> bool {
    matches!(
        value,
        "searchqueries"
            | "donottrack"
            | "3p-cookie"
            | "1p-cookie"
            | "3p-cache"
            | "3p-auth"
            | "webrtc"
            | "push"
            | "location"
            | "flash"
            | "java"
            | "referrer"
            | "useragent"
            | "ip"
            | "xclientdata"
            | "dpi"
            | "fingerprinting"
    )
}

fn valid_csp_value(value: &str) -> bool {
    if value.trim() != value || value.is_empty() {
        return false;
    }
    let directives = value.split(';').filter(|directive| !directive.is_empty());
    let mut saw_directive = false;
    for directive in directives {
        let directive = directive.trim();
        let mut chunks = directive.split_ascii_whitespace();
        let Some(name) = chunks.next() else {
            return false;
        };
        let recognized = matches!(
            name,
            "base-uri"
                | "block-all-mixed-content"
                | "child-src"
                | "connect-src"
                | "default-src"
                | "fenced-frame-src"
                | "font-src"
                | "form-action"
                | "frame-ancestors"
                | "frame-src"
                | "img-src"
                | "manifest-src"
                | "media-src"
                | "navigate-to"
                | "object-src"
                | "plugin-types"
                | "prefetch-src"
                | "referrer"
                | "report-to"
                | "report-uri"
                | "require-trusted-types-for"
                | "sandbox"
                | "script-src"
                | "script-src-attr"
                | "script-src-elem"
                | "style-src"
                | "style-src-attr"
                | "style-src-elem"
                | "trusted-types"
                | "upgrade-insecure-requests"
                | "worker-src"
        );
        if !recognized {
            return false;
        }
        let (allows_no_value, allows_value) = match name {
            "block-all-mixed-content" | "upgrade-insecure-requests" => (true, false),
            "sandbox" => (true, true),
            _ => (false, true),
        };
        let has_value = chunks.next().is_some();
        if (!has_value && !allows_no_value) || (has_value && !allows_value) {
            return false;
        }
        saw_directive = true;
    }
    saw_directive
}

fn valid_permissions_value(value: &str) -> bool {
    value.split("\\,").all(valid_permission)
}

fn valid_permission(value: &str) -> bool {
    let permission = value.trim();
    if permission.is_empty() || permission.contains(',') {
        return false;
    }
    let Some((directive, allowlist)) = permission.split_once('=') else {
        return false;
    };
    if directive.is_empty()
        || directive.starts_with('-')
        || directive.ends_with('-')
        || !directive
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return false;
    }
    if matches!(allowlist, "*" | "()") {
        return true;
    }
    let Some(origins) = allowlist
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
    else {
        return false;
    };
    origins.split_ascii_whitespace().all(|origin| {
        origin.eq_ignore_ascii_case("self")
            || (origin.len() >= 2
                && origin.starts_with('"')
                && origin.ends_with('"')
                && valid_url(&origin[1..origin.len() - 1]))
    })
}

fn valid_delimited_regex(value: &str) -> bool {
    if !value.starts_with('/') {
        return false;
    }
    let bytes = value.as_bytes();
    let mut escaped = false;
    let mut in_class = false;
    for (index, byte) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        match *byte {
            b'\\' => escaped = true,
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'/' if !in_class => {
                return bytes[index + 1..]
                    .iter()
                    .all(|byte| byte.is_ascii_alphabetic());
            }
            _ => {}
        }
    }
    false
}

fn valid_domain(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || value.contains("..") {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
    })
}

fn valid_modifier_domain(value: &str, allow_wildcard: bool) -> bool {
    if value == "*" {
        return allow_wildcard;
    }
    let without_tld_wildcard = value.strip_suffix(".*").unwrap_or(value);
    let without_subdomain_wildcard = without_tld_wildcard
        .strip_prefix("*.")
        .unwrap_or(without_tld_wildcard);
    if !allow_wildcard && (without_tld_wildcard != value || without_subdomain_wildcard != value) {
        return false;
    }
    valid_domain(without_subdomain_wildcard)
}

fn valid_host_name(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
        || if value.contains('.') {
            valid_host_domain(value)
        } else {
            valid_host_label(value)
        }
}

fn valid_host_domain(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || value.parse::<IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<_> = value.split('.').collect();
    labels.len() >= 2 && labels.into_iter().all(valid_host_label)
}

fn valid_host_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .chars()
            .all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
        && value.chars().next().is_some_and(char::is_alphanumeric)
        && value.chars().next_back().is_some_and(char::is_alphanumeric)
}

fn valid_domain_regex(value: &str) -> bool {
    value.ends_with('/') && valid_delimited_regex(value)
}

fn validate_scriptlet(
    rule: &ScriptletInjectionRule,
    options: &ValidationOptions,
    result: &mut ValidationResult,
) {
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
        if !table.exists(name, lookup_platform.mask()) {
            push_error(
                result,
                ValidationErrorKind::UnsupportedPlatform,
                format!(
                    "scriptlet spelling {name:?} is not available on {}",
                    options.platform.as_str()
                ),
                base_span,
            );
            continue;
        }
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
            options,
            call.span.or(rule.body.span).or(rule.metadata.span),
            result,
        );
    }
}

fn validate_scriptlet_trust(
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

fn validate_scriptlet_parameters(
    call: &[Parameter],
    data: &ScriptletData,
    options: &ValidationOptions,
    call_span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    if !data.parameters_known {
        return;
    }
    let supplied = &call[1..];
    let mode = trailing_jsonpath_mode(data, supplied);
    let extra_start = if matches!(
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
        if contract.required && value.is_none_or(|argument| argument.value.is_empty()) {
            push_error(
                result,
                ValidationErrorKind::InvalidValue,
                format!(
                    "scriptlet {:?} requires a non-empty {} parameter",
                    data.metadata.name, contract.name
                ),
                parameter.and_then(parameter_span).or(call_span),
            );
            continue;
        }
        let Some(argument) = value else {
            continue;
        };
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

fn trailing_jsonpath_mode(data: &ScriptletData, supplied: &[Parameter]) -> Option<JsonPathMode> {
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

fn parameter_span(parameter: &Parameter) -> Option<SourceSpan> {
    match parameter {
        Parameter::Empty { span, .. } => *span,
        Parameter::Value(argument) => argument.span,
    }
}

fn lifecycle_error(
    kind: &str,
    name: &str,
    metadata: &CompatibilityMetadata,
    modifier: &Modifier,
    result: &mut ValidationResult,
    rule_span: Option<SourceSpan>,
) {
    push_error(
        result,
        ValidationErrorKind::InvalidValue,
        lifecycle_message(kind, name, metadata),
        modifier.span.or(modifier.name.span).or(rule_span),
    );
}

fn lifecycle_warning(
    kind: &str,
    name: &str,
    metadata: &CompatibilityMetadata,
    span: Option<SourceSpan>,
    result: &mut ValidationResult,
) {
    push_warning(
        result,
        ValidationWarningKind::Deprecated,
        lifecycle_message(kind, name, metadata),
        span,
    );
}

fn lifecycle_message(kind: &str, name: &str, metadata: &CompatibilityMetadata) -> String {
    let detail = if metadata.removed {
        metadata.removal_message
    } else {
        metadata.deprecation_message
    };
    detail.map_or_else(
        || format!("{kind} {name:?} is no longer recommended or available"),
        |detail| format!("{kind} {name:?}: {detail}"),
    )
}

fn validation_error(
    kind: ValidationErrorKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) -> ValidationError {
    let error = ValidationError::new(kind, message);
    span.map_or(error.clone(), |span| error.with_span(span))
}

fn push_error(
    result: &mut ValidationResult,
    kind: ValidationErrorKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) {
    result.errors.push(validation_error(kind, message, span));
}

fn push_warning(
    result: &mut ValidationResult,
    kind: ValidationWarningKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) {
    let warning = ValidationWarning::new(kind, message);
    result
        .warnings
        .push(span.map_or(warning.clone(), |span| warning.with_span(span)));
}

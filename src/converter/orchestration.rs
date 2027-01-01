use std::sync::Arc;

use crate::compatibility_tables::{Platform, PlatformRegistry, SpecificPlatform};
use crate::errors::{ConversionError, ConversionErrorKind};
use crate::generator::generate_rule;
use crate::nodes::{AdblockProduct, AdblockSyntax, FilterList, Rule};
use crate::validator::{ValidationOptions, validate_rule};

use super::cosmetic::{contains_special_html_syntax, convert_cosmetic};
use super::network::convert_network;
use super::raw::raw_has_regex_capability;
use super::shared::{error_at, expand_newlines};

/// Options selecting one concrete conversion destination.
///
/// The destination platform determines the target syntax and compatibility
/// table variant. All trust permissions default to disabled.
#[derive(Clone, Debug)]
pub struct ConversionOptions {
    /// Concrete descriptor identity retained by the converter.
    pub target: SpecificPlatform,
    /// Canonical public platform identity, including custom registry names.
    pub platform: Platform,
    /// Immutable custom platform and support definitions.
    pub registry: Arc<PlatformRegistry>,
    /// Whether source provenance is a trusted filter-list context.
    pub filter_list_trusted: bool,
    /// Whether trusted scriptlet resources are allowed in the target context.
    pub trusted_resource_eligible: bool,
    /// Whether explicitly trust-gated JSONPath modes may be admitted.
    ///
    /// Conversion still rejects mutation operations outside the documented
    /// semantic subset; this flag does not make arbitrary JSONPath evaluable.
    pub jsonpath_assignment_allowed: bool,
}

impl ConversionOptions {
    /// Creates safe options for a concrete target platform.
    #[must_use]
    pub fn new(target: SpecificPlatform) -> Self {
        Self {
            platform: Platform::from(target),
            target,
            registry: Arc::new(PlatformRegistry::builtins()),
            filter_list_trusted: false,
            trusted_resource_eligible: false,
            jsonpath_assignment_allowed: false,
        }
    }

    /// Creates safe conversion options for a built-in or registered custom
    /// concrete platform.
    ///
    /// # Errors
    ///
    /// Returns a typed conversion configuration error when `platform` is not
    /// a registered concrete platform.
    pub fn for_platform(
        platform: impl Into<Platform>,
        registry: Arc<PlatformRegistry>,
    ) -> Result<Self, ConversionError> {
        let platform = platform.into();
        let target = registry
            .specific_platform(platform.clone())
            .map_err(|error| {
                ConversionError::new(
                    ConversionErrorKind::InvalidConfiguration,
                    format!("invalid conversion platform: {error}"),
                )
            })?;
        Ok(Self {
            platform,
            target,
            registry,
            filter_list_trusted: false,
            trusted_resource_eligible: false,
            jsonpath_assignment_allowed: false,
        })
    }

    /// Sets the trusted filter-list permission.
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

    /// Explicitly permits the bounded trust-gated JSONPath conversion subset.
    #[must_use]
    pub fn with_jsonpath_assignment_allowed(mut self, allowed: bool) -> Self {
        self.jsonpath_assignment_allowed = allowed;
        self
    }

    /// Returns the requested product-specific syntax.
    #[must_use]
    pub const fn target_syntax(&self) -> AdblockSyntax {
        self.target.output_syntax()
    }

    /// Returns the product whose syntax is emitted for the selected target.
    #[must_use]
    pub const fn target_output_product(&self) -> AdblockProduct {
        match self.target_syntax() {
            AdblockSyntax::Common => self.target.product(),
            AdblockSyntax::AdGuard => AdblockProduct::AdGuard,
            AdblockSyntax::UBlockOrigin => AdblockProduct::UBlockOrigin,
            AdblockSyntax::AdblockPlus => AdblockProduct::AdblockPlus,
        }
    }

    pub(super) fn validation(&self) -> ValidationOptions {
        ValidationOptions {
            platform: self.target,
            target: self.platform.clone(),
            registry: Arc::clone(&self.registry),
            filter_list_trusted: self.filter_list_trusted,
            trusted_resource_eligible: self.trusted_resource_eligible,
            jsonpath_assignment_allowed: self.jsonpath_assignment_allowed,
        }
    }
}

impl PartialEq for ConversionOptions {
    fn eq(&self, other: &Self) -> bool {
        self.target == other.target
            && self.platform == other.platform
            && self.filter_list_trusted == other.filter_list_trusted
            && self.trusted_resource_eligible == other.trusted_resource_eligible
            && self.jsonpath_assignment_allowed == other.jsonpath_assignment_allowed
            && self.registry == other.registry
    }
}

impl Eq for ConversionOptions {}

impl Default for ConversionOptions {
    fn default() -> Self {
        Self::new(SpecificPlatform::AdgExtChrome)
    }
}

/// Owned result of converting one source rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleConversionResult {
    /// One or more output rules, in deterministic output order.
    pub rules: Vec<Rule>,
    /// Whether semantic AST conversion occurred.
    pub converted: bool,
    /// Syntax attached to the source AST.
    pub source_syntax: AdblockSyntax,
    /// Product-specific syntax requested by the caller.
    pub target_syntax: AdblockSyntax,
    /// Concrete compatibility platform selected for output.
    pub target: SpecificPlatform,
    /// Canonical public platform identity, including custom registry names.
    pub target_platform: Platform,
}

impl RuleConversionResult {
    /// Returns the owned output rules.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Returns whether the source semantic AST changed.
    #[must_use]
    pub const fn converted(&self) -> bool {
        self.converted
    }
}

/// Owned transactional result of converting a complete filter list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterListConversionResult {
    /// Converted list with one-to-many results inserted in source order.
    pub filter_list: FilterList,
    /// Whether any source rule was converted.
    pub converted: bool,
    /// Product-specific syntax requested by the caller.
    pub target_syntax: AdblockSyntax,
    /// Concrete compatibility platform selected for output.
    pub target: SpecificPlatform,
    /// Canonical public platform identity, including custom registry names.
    pub target_platform: Platform,
}

impl FilterListConversionResult {
    /// Returns the converted list.
    #[must_use]
    pub const fn filter_list(&self) -> &FilterList {
        &self.filter_list
    }

    /// Returns whether at least one input rule changed.
    #[must_use]
    pub const fn converted(&self) -> bool {
        self.converted
    }
}

/// Converts one borrowed rule without mutation, reparsing, or I/O.
///
/// Same-syntax and representationally common nodes return exact owned clones
/// with `converted == false`. A result may contain several rules, most notably
/// when expanding an Adblock Plus multi-call snippet.
///
/// # Errors
///
/// Returns a span-bearing [`ConversionError`] for an unsupported rule shape,
/// missing target compatibility, incompatible modifiers, or an unsafe JSONPath
/// dialect transformation. Generated output is also checked against the
/// selected concrete platform before it is returned.
pub fn convert_rule(
    rule: &Rule,
    options: &ConversionOptions,
) -> Result<RuleConversionResult, ConversionError> {
    validate_options(options, rule.span())?;
    validate_raw_host_cardinality(rule, options)?;
    let target_syntax = options.target_syntax();

    if (rule.syntax() == target_syntax && !same_syntax_html_conversion_required(rule, options))
        || matches!(
            rule,
            Rule::Empty(_) | Rule::Raw(_) | Rule::Comment(_) | Rule::Invalid(_)
        )
    {
        validate_unchanged_target(rule, options)?;
        return Ok(RuleConversionResult {
            rules: vec![rule.clone()],
            converted: false,
            source_syntax: rule.syntax(),
            target_syntax,
            target: options.target,
            target_platform: options.platform.clone(),
        });
    }

    let rules = match rule {
        Rule::Empty(_) | Rule::Raw(_) | Rule::Comment(_) | Rule::Invalid(_) => {
            vec![rule.clone()]
        }
        Rule::Network(network) => convert_network(network, options)?,
        Rule::Cosmetic(cosmetic) => convert_cosmetic(cosmetic, options)?,
    };
    finish_rule_conversion(rule, rules, options)
}

fn validate_raw_host_cardinality(
    rule: &Rule,
    options: &ConversionOptions,
) -> Result<(), ConversionError> {
    let Some(max_hostnames) = crate::compatibility_tables::host_rule_max_hostnames(options.target)
    else {
        return Ok(());
    };
    let (input, source_span) = match rule {
        Rule::Raw(raw) if raw.kind == crate::nodes::RuleCategory::Network => {
            (raw.raw.as_str(), raw.metadata.span)
        }
        Rule::Network(crate::nodes::NetworkRule::Basic(network)) => {
            network.metadata.raw.as_ref().map_or(
                (network.pattern.value.as_str(), network.pattern.span),
                |raw| (raw.text.as_str(), network.metadata.span),
            )
        }
        _ => return Ok(()),
    };
    let Some((start, end)) = crate::utils::host_rule_extra_hostname_range(input) else {
        return Ok(());
    };
    let span = source_span
        .and_then(|span| {
            span.start()
                .checked_add(start)
                .zip(span.start().checked_add(end))
                .and_then(|(start, end)| {
                    (end <= span.end())
                        .then(|| crate::nodes::SourceSpan::new(start, end).ok())
                        .flatten()
                })
        })
        .or(rule.span());
    let message = format!(
        "target platform {} accepts only {max_hostnames} hostname after an IP address in hosts-file syntax",
        options.platform
    );
    Err(match span {
        Some(span) => ConversionError::at(ConversionErrorKind::UnsupportedSyntax, message, span),
        None => ConversionError::new(ConversionErrorKind::UnsupportedSyntax, message),
    })
}

fn same_syntax_html_conversion_required(rule: &Rule, options: &ConversionOptions) -> bool {
    matches!(
        rule,
        Rule::Cosmetic(crate::nodes::CosmeticRule::HtmlFiltering(html))
            if contains_special_html_syntax(html)
                || matches!(
                    options.target.product(),
                    crate::nodes::AdblockProduct::WBlock | crate::nodes::AdblockProduct::Brave
                )
    )
}

/// Converts an owned filter-list AST transactionally.
///
/// Every input line remains in source order. One-to-many output is inserted at
/// the source rule's position. Newline kind is preserved on each expanded
/// physical line and a missing final newline remains missing. If any rule
/// fails, this function returns an error and exposes no partial list.
///
/// On conversion, aggregate raw text and source span are cleared. If no rule
/// changes, the returned list is an exact owned clone. The input is never
/// mutated.
///
/// # Errors
///
/// Returns the first source-order [`ConversionError`] with the narrowest
/// available source span.
pub fn convert_filter_list(
    filter_list: &FilterList,
    options: &ConversionOptions,
) -> Result<FilterListConversionResult, ConversionError> {
    validate_options(options, filter_list.span)?;
    let mut converted = false;
    let mut output = Vec::new();

    for rule in &filter_list.children {
        let result = convert_rule(rule, options)?;
        converted |= result.converted;
        if result.rules.len() > 1 {
            expand_newlines(&result.rules, &mut output, rule.newline());
        } else {
            let Some(output_rule) = result.rules.into_iter().next() else {
                return Err(error_at(
                    ConversionErrorKind::InvalidRule,
                    "rule conversion returned no output",
                    rule.span(),
                ));
            };
            output.push(output_rule);
        }
    }

    if !converted {
        return Ok(FilterListConversionResult {
            filter_list: filter_list.clone(),
            converted: false,
            target_syntax: options.target_syntax(),
            target: options.target,
            target_platform: options.platform.clone(),
        });
    }

    Ok(FilterListConversionResult {
        filter_list: FilterList::new(output),
        converted: true,
        target_syntax: options.target_syntax(),
        target: options.target,
        target_platform: options.platform.clone(),
    })
}

fn validate_options(
    options: &ConversionOptions,
    span: Option<crate::nodes::SourceSpan>,
) -> Result<(), ConversionError> {
    let specific = match options.registry.specific_platform(options.platform.clone()) {
        Ok(specific) if specific != options.target => {
            return Err(error_at(
                ConversionErrorKind::InvalidConfiguration,
                format!(
                    "target platform {} does not resolve to compatibility platform {}",
                    options.platform,
                    options.target.as_str()
                ),
                span,
            ));
        }
        Ok(specific) => specific,
        Err(error) => {
            return Err(error_at(
                ConversionErrorKind::InvalidConfiguration,
                format!("invalid conversion target: {error}"),
                span,
            ));
        }
    };
    match specific.availability() {
        availability if !availability.is_available() => {
            return Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                format!(
                    "target platform {} is {} and cannot be used for conversion",
                    options.platform,
                    if availability.is_unavailable() {
                        "unavailable"
                    } else {
                        "reserved"
                    }
                ),
                span,
            ));
        }
        _ => {}
    }
    if options.jsonpath_assignment_allowed
        && (!options.filter_list_trusted || !options.trusted_resource_eligible)
    {
        return Err(error_at(
            ConversionErrorKind::InvalidConfiguration,
            "JSONPath conversion permission requires trusted filter-list and trusted-resource eligibility",
            span,
        ));
    }
    Ok(())
}

fn validate_unchanged_target(
    rule: &Rule,
    options: &ConversionOptions,
) -> Result<(), ConversionError> {
    validate_converted_output(
        rule,
        options,
        rule.span(),
        "target platform rejected output",
    )
}

fn validate_converted_output(
    rule: &Rule,
    options: &ConversionOptions,
    fallback_span: Option<crate::nodes::SourceSpan>,
    label: &str,
) -> Result<(), ConversionError> {
    if matches!(rule, Rule::Invalid(_)) {
        return Ok(());
    }
    if let Rule::Raw(raw) = rule {
        if options.platform.is_built_in()
            && options.target.product() != crate::nodes::AdblockProduct::WBlock
        {
            if raw_has_regex_capability(&raw.raw, raw.kind) {
                return Err(error_at(
                    ConversionErrorKind::UnsupportedRegex,
                    "raw rule contains a recognizable regular expression that cannot be target-validated",
                    rule.span(),
                ));
            }
            return Ok(());
        }
        return Err(error_at(
            ConversionErrorKind::UnsupportedSyntax,
            format!(
                "target {} requires semantic inspection; the {:?} rule was intentionally raw",
                options.platform, raw.kind
            ),
            rule.span(),
        ));
    }
    let result = validate_rule(rule, &options.validation());
    if let Some(error) = result.errors.into_iter().next() {
        let kind = conversion_kind_for_validation(error.kind(), error.is_regex());
        let message = format!("{label} {}: {error}", options.platform);
        return Err(match error.span() {
            Some(span) => ConversionError::at(kind, message, span),
            None => match fallback_span {
                Some(span) => ConversionError::at(kind, message, span),
                None => ConversionError::new(kind, message),
            },
        });
    }
    if let Some(warning) = result
        .warnings
        .iter()
        .find(|warning| warning.kind() == crate::validator::ValidationWarningKind::UnverifiedRegex)
        && !wblock_runtime_uri_transform(rule, options)
    {
        return Err(error_at(
            ConversionErrorKind::UnsupportedRegex,
            format!(
                "target platform {} could not verify converted regular expression: {}",
                options.platform,
                warning.message()
            ),
            warning.span().or(fallback_span),
        ));
    }
    if result.warnings.iter().any(|warning| {
        warning.kind() == crate::validator::ValidationWarningKind::UnsupportedJsonPath
    }) {
        return Err(error_at(
            ConversionErrorKind::UnsupportedJsonPath,
            "converted rule contains an unproven JSONPath construct",
            fallback_span,
        ));
    }
    Ok(())
}

fn wblock_runtime_uri_transform(rule: &Rule, options: &ConversionOptions) -> bool {
    options.filter_list_trusted
        && options.target.product() == AdblockProduct::WBlock
        && !options.target.is_wblock_content_blocker()
        && matches!(
            rule,
            Rule::Network(crate::nodes::NetworkRule::Basic(network))
                if network.pattern.value.starts_with('/')
                    && network.pattern.value.ends_with('/')
                    && network.modifiers.as_ref().is_some_and(|modifiers| {
                    modifiers.children.iter().any(|modifier| {
                        modifier.name.value == "uritransform"
                            && modifier.value.as_ref().is_none_or(|value| {
                                value.value.is_empty()
                                    || valid_wblock_uri_transform_value(&value.value)
                            })
                    })
                })
        )
}

fn valid_wblock_uri_transform_value(value: &str) -> bool {
    let value = value.trim();
    let value = value
        .strip_prefix('\'')
        .and_then(|inner| inner.strip_suffix('\''))
        .or_else(|| {
            value
                .strip_prefix('"')
                .and_then(|inner| inner.strip_suffix('"'))
        })
        .or_else(|| {
            value
                .strip_prefix('`')
                .and_then(|inner| inner.strip_suffix('`'))
        })
        .unwrap_or(value);
    let Some(replacement) = value.strip_prefix("//") else {
        return false;
    };
    let mut escaped = false;
    let end = replacement.char_indices().find_map(|(index, character)| {
        if character == '/' && !escaped {
            return Some(index);
        }
        escaped = character == '\\' && !escaped;
        None
    });
    let Some(end) = end else { return false };
    replacement[end + 1..]
        .bytes()
        .all(|flag| b"dgimsuvy".contains(&flag))
}

fn finish_rule_conversion(
    input: &Rule,
    mut rules: Vec<Rule>,
    options: &ConversionOptions,
) -> Result<RuleConversionResult, ConversionError> {
    if rules.is_empty() {
        return Err(error_at(
            ConversionErrorKind::InvalidRule,
            "conversion produced no rules",
            input.span(),
        ));
    }
    let converted = rules.len() != 1 || rules[0] != *input;
    if !converted {
        validate_unchanged_target(input, options)?;
        return Ok(RuleConversionResult {
            rules,
            converted: false,
            source_syntax: input.syntax(),
            target_syntax: options.target_syntax(),
            target: options.target,
            target_platform: options.platform.clone(),
        });
    }

    for rule in &mut rules {
        crate::ast_utils::clear_converted_rule_sources(rule);
        if let Err(error) = generate_rule(rule) {
            return Err(error_at(
                ConversionErrorKind::InvalidRule,
                format!("converted AST cannot be generated: {}", error.message()),
                input.span(),
            ));
        }
        validate_converted_output(
            rule,
            options,
            input.span(),
            "converted rule is invalid for target platform",
        )?;
    }

    Ok(RuleConversionResult {
        rules,
        converted: true,
        source_syntax: input.syntax(),
        target_syntax: options.target_syntax(),
        target: options.target,
        target_platform: options.platform.clone(),
    })
}

fn conversion_kind_for_validation(
    kind: crate::errors::ValidationErrorKind,
    regex: bool,
) -> ConversionErrorKind {
    use crate::errors::ValidationErrorKind;
    match kind {
        ValidationErrorKind::UnknownModifier => ConversionErrorKind::IncompatibleModifier,
        ValidationErrorKind::UnsupportedScriptlet => ConversionErrorKind::UnsupportedScriptlet,
        ValidationErrorKind::TrustRequired | ValidationErrorKind::InvalidConfiguration => {
            ConversionErrorKind::InvalidConfiguration
        }
        ValidationErrorKind::UnsupportedPlatform if regex => ConversionErrorKind::UnsupportedRegex,
        ValidationErrorKind::UnsupportedPlatform => ConversionErrorKind::UnsupportedSyntax,
        ValidationErrorKind::InvalidValue => ConversionErrorKind::InvalidRule,
    }
}

//! Read-only compatibility validation for owned rule AST values.
//!
//! Validation never reparses source text and never mutates its input. It accepts
//! an already parsed [`Rule`] or [`FilterList`], consults the generated
//! compatibility tables for a concrete built-in or registered custom
//! [`Platform`](crate::compatibility_tables::Platform), and returns ordered,
//! owned diagnostics. Network/cosmetic
//! modifiers, redirects, scriptlets, selector/JSONPath dialects, and trust-gated
//! syntax are resolved through the explicitly supplied
//! [`PlatformRegistry`](crate::compatibility_tables::PlatformRegistry).
//! Undefined support fails closed. Spans are copied from the narrowest
//! available AST value; when the AST has no locations, diagnostic spans are
//! `None`. Warnings (for example, deprecations) do not make a result invalid.

pub mod jsonpath;
pub mod regex;

mod abp_style;
mod comment;
mod cosmetic;
mod diagnostics;
mod dispatch;
mod domains;
mod extended_css;
mod modifier_values;
mod modifiers;
mod network;
mod options;
mod regex_inputs;
mod scriptlets;
mod url_transforms;

pub use diagnostics::{ValidationResult, ValidationWarning, ValidationWarningKind};
pub use extended_css::{ExtendedCssValidator, validate_extended_css_rule};
pub use options::{ModifierValidationScope, ValidationOptions};

use crate::compatibility_tables::modifiers;
use crate::nodes::{FilterList, Modifier, Rule};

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
        if dispatch::invalid_options(options, &mut result) {
            return result;
        }
        modifiers::validate_modifiers(
            std::slice::from_ref(modifier),
            options,
            match scope {
                ModifierValidationScope::Network => modifiers::ModifierScope::Network,
                ModifierValidationScope::Cosmetic => modifiers::ModifierScope::Cosmetic,
            },
            is_exception,
            modifier.span,
            &mut result,
        );
        result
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
    if dispatch::invalid_options(options, &mut result) {
        return result;
    }
    dispatch::validate_rule_inner(rule, options, &mut result);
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
    if dispatch::invalid_options(options, &mut result) {
        return result;
    }
    for rule in &filter_list.children {
        dispatch::validate_rule_inner(rule, options, &mut result);
    }
    result
}

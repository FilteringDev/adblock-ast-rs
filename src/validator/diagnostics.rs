//! Ordered validation diagnostics and diagnostic construction helpers.

use std::fmt;

use crate::compatibility_tables::CompatibilityMetadata;
use crate::errors::{ValidationError, ValidationErrorKind};
use crate::nodes::{Modifier, SourceSpan};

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
    /// A native regex capacity or browser-application boundary is external.
    UnverifiedRegexCapacity,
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

pub(super) fn lifecycle_error(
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

pub(super) fn lifecycle_warning(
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

pub(super) fn lifecycle_message(
    kind: &str,
    name: &str,
    metadata: &CompatibilityMetadata,
) -> String {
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

pub(super) fn validation_error(
    kind: ValidationErrorKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) -> ValidationError {
    let error = ValidationError::new(kind, message);
    span.map_or(error.clone(), |span| error.with_span(span))
}

pub(super) fn push_error(
    result: &mut ValidationResult,
    kind: ValidationErrorKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) {
    result.errors.push(validation_error(kind, message, span));
}

pub(super) fn push_warning(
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

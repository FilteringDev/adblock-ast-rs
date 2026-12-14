use std::error::Error;
use std::fmt;

use crate::diff_updates::{DiffDigestAlgorithm, DiffDigestError};
use crate::nodes::SourceSpan;

use super::display_diagnostic;

/// A machine-readable differential-patch application failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiffApplyErrorKind {
    /// The retained patch AST cannot be applied safely.
    InvalidPatch,
    /// A block cannot represent the requested selection mode.
    InvalidDirective,
    /// An RCS operation is malformed or outside the admitted bounds.
    InvalidEdit,
    /// An operation addresses original lines outside the base.
    OutOfRange,
    /// RCS edits do not advance monotonically in original coordinates.
    NonMonotonic,
    /// No patch block matches the requested resource.
    NoMatch,
    /// A patch or resource name occurs more than once.
    DuplicateName,
    /// Base, edit, line, resource, or output capacity was exceeded.
    CapacityOverflow,
    /// Digest expectations could not be parsed.
    InvalidDigest,
    /// One or more advertised exact-byte digests did not match.
    DigestMismatch,
}

/// Expected and actual hexadecimal values for one failed candidate digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffApplyDigestMismatch {
    algorithm: DiffDigestAlgorithm,
    expected: String,
    actual: String,
}

impl DiffApplyDigestMismatch {
    pub(crate) fn new(algorithm: DiffDigestAlgorithm, expected: String, actual: String) -> Self {
        Self {
            algorithm,
            expected,
            actual,
        }
    }

    /// Returns the digest algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> DiffDigestAlgorithm {
        self.algorithm
    }

    /// Returns the advertised expected hexadecimal value.
    #[must_use]
    pub fn expected(&self) -> &str {
        &self.expected
    }

    /// Returns the value calculated from the exact candidate output bytes.
    #[must_use]
    pub fn actual(&self) -> &str {
        &self.actual
    }
}

/// A transactional differential-patch application failure.
///
/// A returned error never carries a partially applied candidate. Patch errors
/// retain their command span when the parsed AST contains source locations;
/// digest mismatch details contain every advertised algorithm that failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffApplyError {
    kind: DiffApplyErrorKind,
    message: String,
    span: Option<SourceSpan>,
    details: Option<Box<DiffApplyErrorDetails>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DiffApplyErrorDetails {
    resource_name: Option<String>,
    duplicate_name: Option<String>,
    digest_mismatches: Vec<DiffApplyDigestMismatch>,
    digest_error: Option<DiffDigestError>,
}

impl DiffApplyError {
    /// Creates an application error without source, resource, or digest facts.
    #[must_use]
    pub fn new(kind: DiffApplyErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
            details: None,
        }
    }

    /// Associates this failure with a retained patch source span.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Returns the machine-readable failure classification.
    #[must_use]
    pub const fn kind(&self) -> DiffApplyErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the retained patch source range, when available.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    /// Returns the selected or failing resource name, when applicable.
    #[must_use]
    pub fn resource_name(&self) -> Option<&str> {
        self.details
            .as_ref()
            .and_then(|details| details.resource_name.as_deref())
    }

    /// Returns the duplicate name for duplicate-name failures.
    #[must_use]
    pub fn duplicate_name(&self) -> Option<&str> {
        self.details
            .as_ref()
            .and_then(|details| details.duplicate_name.as_deref())
    }

    /// Returns every digest mismatch in algorithm order.
    #[must_use]
    pub fn digest_mismatches(&self) -> &[DiffApplyDigestMismatch] {
        self.details
            .as_ref()
            .map_or(&[], |details| details.digest_mismatches.as_slice())
    }

    /// Returns the underlying malformed-digest failure, when applicable.
    #[must_use]
    pub const fn digest_error(&self) -> Option<&DiffDigestError> {
        match &self.details {
            Some(details) => details.digest_error.as_ref(),
            None => None,
        }
    }

    pub(crate) fn for_resource(mut self, resource_name: Option<&str>) -> Self {
        if resource_name.is_some() {
            self.details_mut().resource_name = resource_name.map(str::to_owned);
        }
        self
    }

    pub(crate) fn duplicate(mut self, name: &str) -> Self {
        self.details_mut().duplicate_name = Some(name.to_owned());
        self
    }

    pub(crate) fn with_digest_mismatches(
        mut self,
        mismatches: Vec<DiffApplyDigestMismatch>,
    ) -> Self {
        self.details_mut().digest_mismatches = mismatches;
        self
    }

    pub(crate) fn with_digest_error(mut self, error: DiffDigestError) -> Self {
        self.details_mut().digest_error = Some(error);
        self
    }

    fn details_mut(&mut self) -> &mut DiffApplyErrorDetails {
        self.details
            .get_or_insert_with(|| Box::new(DiffApplyErrorDetails::default()))
            .as_mut()
    }
}

impl fmt::Display for DiffApplyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_diagnostic(formatter, &self.message, self.span)
    }
}

impl Error for DiffApplyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.details
            .as_ref()
            .and_then(|details| details.digest_error.as_ref())
            .map(|error| error as &(dyn Error + 'static))
    }
}

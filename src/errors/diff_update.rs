use std::error::Error;
use std::fmt;

use super::{DiffApplyError, DiffPatchParseError, DiffPathAnalysisError, ParseError};

/// A caller-classified transport failure reported with a fetch response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffUpdateTransportError {
    kind: DiffUpdateTransportErrorKind,
    message: String,
}

/// Stable categories for caller-reported differential-update transport failures.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiffUpdateTransportErrorKind {
    /// The requested URL could not be contacted.
    Network,
    /// The caller's request deadline elapsed.
    Timeout,
    /// The caller received a non-success response outside the modeled statuses.
    Http,
    /// The caller cannot classify the failure more narrowly.
    Other,
}

impl DiffUpdateTransportError {
    /// Creates a typed caller-reported transport failure.
    #[must_use]
    pub fn new(kind: DiffUpdateTransportErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Returns the transport classification.
    #[must_use]
    pub const fn kind(&self) -> DiffUpdateTransportErrorKind {
        self.kind
    }

    /// Returns the caller-provided diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for DiffUpdateTransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for DiffUpdateTransportError {}

/// A machine-readable differential-update processor failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiffUpdateErrorKind {
    /// Processor options or installed state are invalid.
    InvalidConfiguration,
    /// An installed resource URL is outside the admitted URL policy.
    InvalidUrl,
    /// A filter list or patch response is not valid UTF-8.
    InvalidEncoding,
    /// The existing filter-list parser rejected an updated list.
    FilterListParse,
    /// `Diff-Path` analysis failed or required metadata is absent.
    DiffPath,
    /// The fetched response is not a valid strict RCS patch.
    PatchParse,
    /// Exact-byte patch application or digest verification failed.
    PatchApply,
    /// A caller-reported transport operation failed.
    Transport,
    /// A resource would fetch an already visited canonical URL.
    RepeatedUrl,
    /// The bounded update chain would exceed its configured depth.
    ChainLimit,
    /// Checked epoch arithmetic overflowed.
    TimeOverflow,
    /// A response does not identify the currently active fetch plan.
    RequestMismatch,
    /// `accept_response` was called without an active fetch.
    InvalidState,
}

/// The typed root cause retained by a processor failure.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiffUpdateErrorSource {
    /// A filter-list parser failure.
    FilterListParse(ParseError),
    /// A metadata-selection or validation failure.
    DiffPath(DiffPathAnalysisError),
    /// A strict patch parser failure.
    PatchParse(DiffPatchParseError),
    /// A transactional patch application failure.
    PatchApply(DiffApplyError),
    /// A caller-reported transport failure.
    Transport(DiffUpdateTransportError),
}

/// A terminal differential-update processor failure.
///
/// The original installed snapshots remain available from the associated
/// failure result. The processor never exposes partially committed candidate
/// state through this error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffUpdateError {
    kind: DiffUpdateErrorKind,
    message: String,
    fetch_url: Option<String>,
    source: Option<Box<DiffUpdateErrorSource>>,
}

impl DiffUpdateError {
    /// Creates a processor error without an underlying typed failure.
    #[must_use]
    pub fn new(kind: DiffUpdateErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            fetch_url: None,
            source: None,
        }
    }

    /// Associates the failure with the canonical fetch URL being processed.
    #[must_use]
    pub fn with_fetch_url(mut self, fetch_url: impl Into<String>) -> Self {
        self.fetch_url = Some(fetch_url.into());
        self
    }

    /// Returns the processor-level classification.
    #[must_use]
    pub const fn kind(&self) -> DiffUpdateErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the active canonical fetch URL, when applicable.
    #[must_use]
    pub fn fetch_url(&self) -> Option<&str> {
        self.fetch_url.as_deref()
    }

    /// Returns the typed root cause, when one exists.
    #[must_use]
    pub const fn root_cause(&self) -> Option<&DiffUpdateErrorSource> {
        match &self.source {
            Some(source) => Some(source),
            None => None,
        }
    }

    pub(crate) fn with_source(mut self, source: DiffUpdateErrorSource) -> Self {
        self.message = source.to_string();
        self.source = Some(Box::new(source));
        self
    }
}

impl fmt::Display for DiffUpdateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl fmt::Display for DiffUpdateErrorSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FilterListParse(error) => fmt::Display::fmt(error, formatter),
            Self::DiffPath(error) => fmt::Display::fmt(error, formatter),
            Self::PatchParse(error) => fmt::Display::fmt(error, formatter),
            Self::PatchApply(error) => fmt::Display::fmt(error, formatter),
            Self::Transport(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

impl Error for DiffUpdateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|source| match source {
            DiffUpdateErrorSource::FilterListParse(error) => error as &(dyn Error + 'static),
            DiffUpdateErrorSource::DiffPath(error) => error as &(dyn Error + 'static),
            DiffUpdateErrorSource::PatchParse(error) => error as &(dyn Error + 'static),
            DiffUpdateErrorSource::PatchApply(error) => error as &(dyn Error + 'static),
            DiffUpdateErrorSource::Transport(error) => error as &(dyn Error + 'static),
        })
    }
}

impl Error for DiffUpdateErrorSource {}

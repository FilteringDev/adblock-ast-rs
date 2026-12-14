//! Public, typed errors used by the AST and parser contracts.

use std::error::Error;
use std::fmt;

use crate::nodes::SourceSpan;

mod diff_apply;
mod diff_update;

pub use diff_apply::{DiffApplyDigestMismatch, DiffApplyError, DiffApplyErrorKind};
pub use diff_update::{
    DiffUpdateError, DiffUpdateErrorKind, DiffUpdateErrorSource, DiffUpdateTransportError,
    DiffUpdateTransportErrorKind,
};

/// An invalid half-open UTF-8 byte range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceSpanError {
    start: usize,
    end: usize,
}

impl SourceSpanError {
    /// Creates an error for the offending byte range.
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Returns the inclusive start byte offset from the invalid range.
    #[must_use]
    pub const fn start(&self) -> usize {
        self.start
    }

    /// Returns the exclusive end byte offset from the invalid range.
    #[must_use]
    pub const fn end(&self) -> usize {
        self.end
    }
}

impl fmt::Display for SourceSpanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid source span: start byte {} is after end byte {}",
            self.start, self.end
        )
    }
}

impl Error for SourceSpanError {}

/// A machine-readable classification of a parse failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseErrorKind {
    /// The input does not conform to the selected syntax.
    InvalidSyntax,
    /// A required token was not present.
    ExpectedToken,
    /// A token was present where no token of that kind is valid.
    UnexpectedToken,
    /// A bracket, quote, or other paired delimiter was not balanced.
    UnbalancedDelimiter,
    /// The requested syntax is valid but not supported by the parser.
    UnsupportedSyntax,
    /// Parser options are incompatible or otherwise invalid.
    InvalidConfiguration,
    /// A reusable parser region exceeded its configured or hard capacity.
    CapacityOverflow,
}

/// One independently bounded parser capacity region.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CapacityRegion {
    /// Token records for one rule.
    Tokens,
    /// Primary children such as modifiers, hints, or agents.
    Items,
    /// Secondary children such as cosmetic domains.
    Domains,
    /// Scriptlet body values.
    ScriptletBody,
    /// Extended-CSS source bytes.
    ExtendedCssSource,
    /// Extended-CSS semantic nodes.
    ExtendedCssNodes,
    /// Extended-CSS selector-list branches.
    ExtendedCssBranches,
    /// Extended-CSS nested selector depth.
    ExtendedCssDepth,
}

/// A parser capacity request that cannot be satisfied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapacityOverflowError {
    region: CapacityRegion,
    requested: usize,
    limit: usize,
}

impl CapacityOverflowError {
    /// Creates a capacity overflow diagnostic.
    #[must_use]
    pub const fn new(region: CapacityRegion, requested: usize, limit: usize) -> Self {
        Self {
            region,
            requested,
            limit,
        }
    }

    /// Returns the exhausted capacity region.
    #[must_use]
    pub const fn region(&self) -> CapacityRegion {
        self.region
    }

    /// Returns the requested count.
    #[must_use]
    pub const fn requested(&self) -> usize {
        self.requested
    }

    /// Returns the enforced limit.
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.limit
    }
}

impl fmt::Display for CapacityOverflowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "parser {:?} capacity exceeded: requested {}, limit {}",
            self.region, self.requested, self.limit
        )
    }
}

impl Error for CapacityOverflowError {}

/// A parse failure with a typed classification and optional narrow source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    kind: ParseErrorKind,
    message: String,
    span: Option<SourceSpan>,
    capacity: Option<CapacityOverflowError>,
}

impl ParseError {
    /// Creates a parse error without a narrow source range.
    #[must_use]
    pub fn new(kind: ParseErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
            capacity: None,
        }
    }

    /// Creates a parse error associated with a narrow source range.
    #[must_use]
    pub fn at(kind: ParseErrorKind, message: impl Into<String>, span: SourceSpan) -> Self {
        Self::new(kind, message).with_span(span)
    }

    /// Associates this error with a narrow source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Creates a parse failure caused by parser capacity.
    #[must_use]
    pub fn capacity(error: CapacityOverflowError) -> Self {
        Self {
            kind: ParseErrorKind::CapacityOverflow,
            message: error.to_string(),
            span: None,
            capacity: Some(error),
        }
    }

    /// Returns the typed failure classification.
    #[must_use]
    pub const fn kind(&self) -> ParseErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the source range associated with the failure.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    /// Returns typed capacity details when this is an overflow failure.
    #[must_use]
    pub const fn capacity_overflow(&self) -> Option<&CapacityOverflowError> {
        self.capacity.as_ref()
    }
}

impl fmt::Display for ParseError {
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

impl Error for ParseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.capacity
            .as_ref()
            .map(|error| error as &(dyn Error + 'static))
    }
}

/// A machine-readable classification of a `Diff-Path` failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiffPathErrorKind {
    /// The metadata header is not `Diff-Path`.
    InvalidHeader,
    /// The relative reference violates the admitted path policy.
    InvalidReference,
    /// The patch filename does not follow the required filename grammar.
    InvalidFilename,
    /// The patch name is empty or contains a byte outside its allow-list.
    InvalidPatchName,
    /// The timestamp is not an unsigned decimal integer.
    InvalidTimestamp,
    /// Converting the timestamp to seconds overflowed.
    TimestampOverflow,
    /// The expiration is not a positive unsigned decimal integer.
    InvalidExpiration,
    /// Converting the expiration to seconds or computing expiry overflowed.
    ExpirationOverflow,
    /// The optional fragment resource name violates its allow-list.
    InvalidResourceName,
}

/// A strict `Diff-Path` validation failure with optional source context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPathError {
    kind: DiffPathErrorKind,
    message: String,
    span: Option<SourceSpan>,
}

impl DiffPathError {
    /// Creates a `Diff-Path` error without a source range.
    #[must_use]
    pub fn new(kind: DiffPathErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
        }
    }

    /// Creates a `Diff-Path` error associated with a source range.
    #[must_use]
    pub fn at(kind: DiffPathErrorKind, message: impl Into<String>, span: SourceSpan) -> Self {
        Self::new(kind, message).with_span(span)
    }

    /// Associates this error with a source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Returns the machine-readable failure classification.
    #[must_use]
    pub const fn kind(&self) -> DiffPathErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the associated source range, when available.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }
}

impl fmt::Display for DiffPathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_diagnostic(formatter, &self.message, self.span)
    }
}

impl Error for DiffPathError {}

/// A machine-readable classification of filter-list `Diff-Path` analysis failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiffPathAnalysisErrorKind {
    /// The selected metadata value is not a valid `Diff-Path`.
    InvalidPath,
    /// More than one `Diff-Path` metadata comment is present.
    DuplicateMetadata,
}

/// A failure to select or validate `Diff-Path` metadata in a filter list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPathAnalysisError {
    kind: DiffPathAnalysisErrorKind,
    message: String,
    spans: Vec<Option<SourceSpan>>,
    path: Option<DiffPathError>,
}

impl DiffPathAnalysisError {
    /// Returns the machine-readable failure classification.
    #[must_use]
    pub const fn kind(&self) -> DiffPathAnalysisErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns each offending metadata rule's retained source range.
    #[must_use]
    pub fn spans(&self) -> &[Option<SourceSpan>] {
        &self.spans
    }

    /// Returns the underlying strict path failure, when applicable.
    #[must_use]
    pub const fn path_error(&self) -> Option<&DiffPathError> {
        self.path.as_ref()
    }

    pub(crate) fn invalid_path(path: DiffPathError) -> Self {
        Self {
            kind: DiffPathAnalysisErrorKind::InvalidPath,
            message: path.to_string(),
            spans: path.span().into_iter().map(Some).collect(),
            path: Some(path),
        }
    }

    pub(crate) fn duplicate_metadata(spans: Vec<Option<SourceSpan>>) -> Self {
        Self {
            kind: DiffPathAnalysisErrorKind::DuplicateMetadata,
            message: format!("filter list contains {} Diff-Path headers", spans.len()),
            spans,
            path: None,
        }
    }
}

impl fmt::Display for DiffPathAnalysisError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for DiffPathAnalysisError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.path
            .as_ref()
            .map(|error| error as &(dyn Error + 'static))
    }
}

/// A machine-readable classification of a differential-patch parse failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiffPatchParseErrorKind {
    /// Parser bounds were exceeded.
    CapacityOverflow,
    /// A directive record is malformed.
    InvalidDirective,
    /// A directive field is malformed or has an invalid value.
    InvalidField,
    /// A recognized directive field occurs more than once.
    DuplicateField,
    /// A directive has no unique `lines` field.
    MissingLines,
    /// An RCS edit command is malformed.
    InvalidCommand,
    /// An RCS edit has an invalid or overflowing line/operation count.
    InvalidCount,
    /// An add command lacks the declared payload records.
    TruncatedPayload,
    /// The input attempted to use a bare carriage return as record framing.
    InvalidLineEnding,
    /// A directive's declared framing does not match the available block.
    InvalidFraming,
}

/// A differential-patch parse failure with optional source context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPatchParseError {
    kind: DiffPatchParseErrorKind,
    message: String,
    span: Option<SourceSpan>,
}

impl DiffPatchParseError {
    /// Creates a patch parse error without a source range.
    #[must_use]
    pub fn new(kind: DiffPatchParseErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
        }
    }

    /// Creates a patch parse error associated with a source range.
    #[must_use]
    pub fn at(kind: DiffPatchParseErrorKind, message: impl Into<String>, span: SourceSpan) -> Self {
        Self::new(kind, message).with_span(span)
    }

    /// Associates this error with a source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Returns the machine-readable failure classification.
    #[must_use]
    pub const fn kind(&self) -> DiffPatchParseErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the associated source range, when available.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }
}

impl fmt::Display for DiffPatchParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_diagnostic(formatter, &self.message, self.span)
    }
}

impl Error for DiffPatchParseError {}

/// A machine-readable classification of a differential-patch generation failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiffPatchGenerationErrorKind {
    /// The patch contains an inapplicable or invalid block.
    InvalidBlock,
    /// A directive cannot be represented.
    InvalidDirective,
    /// An RCS operation cannot be represented.
    InvalidEdit,
    /// Generation would exceed an admitted output bound.
    CapacityOverflow,
    /// One generator option is inconsistent or cannot be represented.
    InvalidConfiguration,
    /// Snapshot input is invalid for exact RCS line framing.
    InvalidInput,
    /// The bounded edit-script work budget was exhausted.
    WorkLimitExceeded,
    /// Applying the generated patch did not reproduce the exact target.
    SelfApplyMismatch,
}

/// A failure to serialize an owned differential-patch AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPatchGenerationError {
    kind: DiffPatchGenerationErrorKind,
    message: String,
    span: Option<SourceSpan>,
}

impl DiffPatchGenerationError {
    /// Creates a patch generation error without a source range.
    #[must_use]
    pub fn new(kind: DiffPatchGenerationErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
        }
    }

    /// Associates a source range with this generation error.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Returns the machine-readable failure classification.
    #[must_use]
    pub const fn kind(&self) -> DiffPatchGenerationErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the associated source range, when available.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }
}

impl fmt::Display for DiffPatchGenerationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_diagnostic(formatter, &self.message, self.span)
    }
}

impl Error for DiffPatchGenerationError {}

/// A machine-readable classification of differential-patch digest failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiffDigestErrorKind {
    /// An expected digest does not have the algorithm's fixed hexadecimal length.
    InvalidLength,
    /// An expected digest contains a non-hexadecimal character.
    InvalidHex,
    /// A directive advertises the same digest algorithm more than once.
    DuplicateField,
    /// A tolerant-invalid directive record cannot define a digest expectation.
    InvalidField,
}

/// A failure to parse or construct differential-patch digest expectations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffDigestError {
    kind: DiffDigestErrorKind,
    message: String,
}

impl DiffDigestError {
    /// Creates a digest error.
    #[must_use]
    pub fn new(kind: DiffDigestErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Returns the machine-readable failure classification.
    #[must_use]
    pub const fn kind(&self) -> DiffDigestErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for DiffDigestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for DiffDigestError {}

/// A machine-readable classification of a conversion failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConversionErrorKind {
    /// The source rule is not valid input for conversion.
    InvalidRule,
    /// The source or destination syntax is unsupported.
    UnsupportedSyntax,
    /// A scriptlet cannot be converted.
    UnsupportedScriptlet,
    /// A regular expression cannot be proven valid for the target pipeline.
    UnsupportedRegex,
    /// A modifier cannot be represented compatibly.
    IncompatibleModifier,
    /// A procedural selector/action has no proven target representation.
    UnsupportedExtendedCss,
    /// A JSON path cannot be represented or converted.
    UnsupportedJsonPath,
    /// Conversion options are incompatible or otherwise invalid.
    InvalidConfiguration,
}

/// A typed conversion failure with an optional narrow source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversionError {
    kind: ConversionErrorKind,
    message: String,
    span: Option<SourceSpan>,
}

impl ConversionError {
    /// Creates a conversion error without a narrow source range.
    #[must_use]
    pub fn new(kind: ConversionErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
        }
    }

    /// Creates a conversion error associated with a narrow source range.
    #[must_use]
    pub fn at(kind: ConversionErrorKind, message: impl Into<String>, span: SourceSpan) -> Self {
        Self::new(kind, message).with_span(span)
    }

    /// Associates this error with a narrow source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Returns the typed failure classification.
    #[must_use]
    pub const fn kind(&self) -> ConversionErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the associated source range, when available.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }
}

impl fmt::Display for ConversionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_diagnostic(formatter, &self.message, self.span)
    }
}

impl Error for ConversionError {}

/// A machine-readable classification of a validation failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValidationErrorKind {
    /// A value violates the requirements of its AST position.
    InvalidValue,
    /// A modifier is not recognized by the selected compatibility data.
    UnknownModifier,
    /// A platform does not support the requested construct.
    UnsupportedPlatform,
    /// A platform does not support the requested scriptlet.
    UnsupportedScriptlet,
    /// A trusted-list context is required for the construct.
    TrustRequired,
    /// Validation options are incompatible or otherwise invalid.
    InvalidConfiguration,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ValidationErrorOrigin {
    General,
    Regex,
}

/// A typed validation failure with an optional narrow source span.
#[derive(Clone)]
pub struct ValidationError {
    kind: ValidationErrorKind,
    message: String,
    span: Option<SourceSpan>,
    origin: ValidationErrorOrigin,
}

impl ValidationError {
    /// Creates a validation error without a narrow source range.
    #[must_use]
    pub fn new(kind: ValidationErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
            origin: ValidationErrorOrigin::General,
        }
    }

    pub(crate) fn regex(kind: ValidationErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
            origin: ValidationErrorOrigin::Regex,
        }
    }

    /// Creates a validation error associated with a narrow source range.
    #[must_use]
    pub fn at(kind: ValidationErrorKind, message: impl Into<String>, span: SourceSpan) -> Self {
        Self::new(kind, message).with_span(span)
    }

    /// Associates this error with a narrow source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Returns the typed failure classification.
    #[must_use]
    pub const fn kind(&self) -> ValidationErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the associated source range, when available.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    #[must_use]
    pub(crate) const fn is_regex(&self) -> bool {
        matches!(self.origin, ValidationErrorOrigin::Regex)
    }
}

impl PartialEq for ValidationError {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.message == other.message && self.span == other.span
    }
}

impl Eq for ValidationError {}

impl fmt::Debug for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidationError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .field("span", &self.span)
            .finish()
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_diagnostic(formatter, &self.message, self.span)
    }
}

impl Error for ValidationError {}

/// A machine-readable classification of an AST generation failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GenerationErrorKind {
    /// The AST variant cannot be generated by this entry point.
    UnsupportedRule,
    /// A scriptlet body is invalid for its selected syntax.
    InvalidScriptlet,
    /// A parameter cannot be serialized without losing meaning.
    InvalidParameter,
    /// Generation options are incompatible or otherwise invalid.
    InvalidConfiguration,
}

/// A typed AST generation failure with an optional source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationError {
    kind: GenerationErrorKind,
    message: String,
    span: Option<SourceSpan>,
}

impl GenerationError {
    /// Creates a generation error without a narrow source range.
    #[must_use]
    pub fn new(kind: GenerationErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
        }
    }

    /// Creates a generation error associated with a narrow source range.
    #[must_use]
    pub fn at(kind: GenerationErrorKind, message: impl Into<String>, span: SourceSpan) -> Self {
        Self::new(kind, message).with_span(span)
    }

    /// Associates this error with a narrow source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Returns the typed failure classification.
    #[must_use]
    pub const fn kind(&self) -> GenerationErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the associated source range, when available.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }
}

impl fmt::Display for GenerationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        display_diagnostic(formatter, &self.message, self.span)
    }
}

impl Error for GenerationError {}

fn display_diagnostic(
    formatter: &mut fmt::Formatter<'_>,
    message: &str,
    span: Option<SourceSpan>,
) -> fmt::Result {
    if let Some(span) = span {
        write!(
            formatter,
            "{} (bytes {}..{})",
            message,
            span.start(),
            span.end()
        )
    } else {
        formatter.write_str(message)
    }
}

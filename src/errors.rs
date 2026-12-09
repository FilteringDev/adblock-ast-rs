//! Public, typed errors used by the AST and parser contracts.

use std::error::Error;
use std::fmt;

use crate::nodes::SourceSpan;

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
}

/// A parse failure with a typed classification and optional narrow source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    kind: ParseErrorKind,
    message: String,
    span: Option<SourceSpan>,
}

impl ParseError {
    /// Creates a parse error without a narrow source range.
    #[must_use]
    pub fn new(kind: ParseErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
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

impl Error for ParseError {}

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
    /// A modifier cannot be represented compatibly.
    IncompatibleModifier,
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

/// A typed validation failure with an optional narrow source span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    kind: ValidationErrorKind,
    message: String,
    span: Option<SourceSpan>,
}

impl ValidationError {
    /// Creates a validation error without a narrow source range.
    #[must_use]
    pub fn new(kind: ValidationErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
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

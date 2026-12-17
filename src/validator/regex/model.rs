use std::fmt;
use std::ops::Range;

use crate::errors::SourceSpanError;

use super::{CapabilitySupport, RegexCapability, RegexContext, RegexDialect};

/// A half-open UTF-8 byte range relative to the analyzer's complete input.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RegexSpan {
    pub(super) start: usize,
    pub(super) end: usize,
}

impl RegexSpan {
    /// Creates a span from half-open byte offsets.
    ///
    /// # Errors
    ///
    /// Returns [`SourceSpanError`] when `start` is greater than `end`. The
    /// caller remains responsible for choosing UTF-8 character boundaries.
    pub const fn new(start: usize, end: usize) -> Result<Self, SourceSpanError> {
        if start > end {
            Err(SourceSpanError::new(start, end))
        } else {
            Ok(Self { start, end })
        }
    }

    pub(super) const fn internal(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Returns the inclusive start byte offset.
    #[must_use]
    pub const fn start(self) -> usize {
        self.start
    }

    /// Returns the exclusive end byte offset.
    #[must_use]
    pub const fn end(self) -> usize {
        self.end
    }

    /// Returns the span length in UTF-8 bytes.
    #[must_use]
    pub const fn len(self) -> usize {
        self.end - self.start
    }

    /// Returns whether the span is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }

    /// Returns this span as a half-open Rust range.
    #[must_use]
    pub const fn range(self) -> Range<usize> {
        self.start..self.end
    }

    /// Borrows the source covered by this span.
    ///
    /// Returns `None` if the range is outside `input` or lies inside a UTF-8
    /// code point.
    #[must_use]
    pub fn slice(self, input: &str) -> Option<&str> {
        input.get(self.range())
    }
}

/// The kind of slash-delimited regex envelope.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexLiteralKind {
    /// A `/pattern/flags` literal.
    Pattern,
    /// A `/pattern/replacement/flags` substitution literal.
    Substitution,
}

/// A recognized regex envelope and its absolute-relative byte spans.
///
/// The pattern, optional replacement, and flags are not unescaped or
/// normalized. Slice them from the original analyzer input with
/// [`RegexSpan::slice`] when text is needed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexLiteral {
    pub(super) kind: RegexLiteralKind,
    pub(super) envelope: RegexSpan,
    pub(super) opening: RegexSpan,
    pub(super) pattern: RegexSpan,
    pub(super) pattern_closing: Option<RegexSpan>,
    pub(super) replacement: Option<RegexSpan>,
    pub(super) closing: Option<RegexSpan>,
    pub(super) flags: RegexSpan,
    pub(super) complete: bool,
}

impl RegexLiteral {
    /// Returns whether this is a pattern or substitution envelope.
    #[must_use]
    pub const fn kind(&self) -> RegexLiteralKind {
        self.kind
    }

    /// Returns the complete recognized envelope range.
    #[must_use]
    pub const fn span(&self) -> RegexSpan {
        self.envelope
    }

    /// Returns the opening `/` range.
    #[must_use]
    pub const fn opening_delimiter_span(&self) -> RegexSpan {
        self.opening
    }

    /// Returns the body pattern range, excluding delimiters.
    #[must_use]
    pub const fn pattern_span(&self) -> RegexSpan {
        self.pattern
    }

    /// Returns the slash that terminates the pattern, if present.
    #[must_use]
    pub const fn pattern_closing_span(&self) -> Option<RegexSpan> {
        self.pattern_closing
    }

    /// Returns the substitution replacement range, excluding delimiters.
    #[must_use]
    pub const fn replacement_span(&self) -> Option<RegexSpan> {
        self.replacement
    }

    /// Returns the final closing slash, if present.
    ///
    /// For pattern literals this is the same as the pattern-closing span. For
    /// substitutions it terminates the replacement.
    #[must_use]
    pub const fn closing_delimiter_span(&self) -> Option<RegexSpan> {
        self.closing
    }

    /// Returns the flag suffix range.
    #[must_use]
    pub const fn flags_span(&self) -> RegexSpan {
        self.flags
    }

    /// Returns whether every delimiter required by the envelope was found.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }
}

/// The coarse extraction result.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegexExtraction {
    /// The selected context does not contain a regex envelope.
    NotRegex,
    /// A literal envelope was present but the profile cannot verify its body.
    Opaque(RegexLiteral),
    /// A literal envelope is available for static classification.
    Literal(RegexLiteral),
}

impl RegexExtraction {
    /// Returns whether an envelope was present.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        !matches!(self, Self::NotRegex)
    }

    /// Returns whether the extraction conclusively selected a non-regex value.
    #[must_use]
    pub const fn is_not_regex(&self) -> bool {
        matches!(self, Self::NotRegex)
    }

    /// Returns whether the extraction selected an analyzable literal.
    #[must_use]
    pub const fn is_literal(&self) -> bool {
        matches!(self, Self::Literal(_))
    }

    /// Returns whether the extraction selected an opaque literal.
    #[must_use]
    pub const fn is_opaque(&self) -> bool {
        matches!(self, Self::Opaque(_))
    }

    /// Returns the recognized literal for literal or opaque outcomes.
    #[must_use]
    pub const fn literal(&self) -> Option<&RegexLiteral> {
        match self {
            Self::NotRegex => None,
            Self::Opaque(literal) | Self::Literal(literal) => Some(literal),
        }
    }
}

/// Severity of one regex diagnostic.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexIssueSeverity {
    /// The literal is malformed or unsupported by the selected profile.
    Error,
    /// Static verification is incomplete or a conservative warning applies.
    Warning,
}

/// Machine-readable regex diagnostic classification.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexIssueKind {
    /// A context-recognized envelope is missing a required delimiter.
    InvalidEnvelope,
    /// A parenthesized group has no closing `)`.
    UnclosedGroup,
    /// A `)` occurs without an open group.
    UnexpectedClosingGroup,
    /// A character class has no closing `]`.
    UnclosedClass,
    /// A `]` occurs outside a character class in strict Unicode mode.
    UnexpectedClosingClass,
    /// A `}` occurs without a quantifier opening in strict Unicode mode.
    UnexpectedClosingBrace,
    /// A character-class range has endpoints in descending order.
    MalformedClassRange,
    /// A pattern backslash has no following character.
    DanglingEscape,
    /// A brace or simple quantifier is structurally malformed.
    MalformedQuantifier,
    /// A brace form is ambiguous across syntax modes.
    AmbiguousQuantifier,
    /// A recognized or unknown escape is malformed or unsupported.
    UnsupportedEscape,
    /// A literal or inline flag is not admitted by the profile.
    InvalidFlag,
    /// One flag occurs more than once.
    DuplicateFlag,
    /// A consumer translation or compiler has a statically known bound.
    TranslationLimit,
    /// A recognized feature has unsupported or unknown profile support.
    UnsupportedCapability,
    /// A named capture repeats an existing name.
    DuplicateGroupName,
    /// A named capture or named backreference has an invalid name.
    MalformedGroupName,
    /// An opaque profile cannot verify a present literal.
    OpaqueRegex,
}

/// One ordered regex diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexIssue {
    pub(super) kind: RegexIssueKind,
    pub(super) severity: RegexIssueSeverity,
    pub(super) span: RegexSpan,
    pub(super) message: String,
    pub(super) capability: Option<RegexCapability>,
    pub(super) support: Option<CapabilitySupport>,
}

impl RegexIssue {
    /// Returns the machine-readable classification.
    #[must_use]
    pub const fn kind(&self) -> RegexIssueKind {
        self.kind
    }

    /// Returns the diagnostic severity.
    #[must_use]
    pub const fn severity(&self) -> RegexIssueSeverity {
        self.severity
    }

    /// Returns the half-open byte span associated with the diagnostic.
    #[must_use]
    pub const fn span(&self) -> RegexSpan {
        self.span
    }

    /// Returns explanatory text.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the capability related to a profile-support diagnostic.
    #[must_use]
    pub const fn capability(&self) -> Option<RegexCapability> {
        self.capability
    }

    /// Returns support associated with a profile-support diagnostic.
    #[must_use]
    pub const fn support(&self) -> Option<CapabilitySupport> {
        self.support
    }

    /// Returns whether the diagnostic is fatal for static support.
    #[must_use]
    pub const fn is_error(&self) -> bool {
        matches!(self.severity, RegexIssueSeverity::Error)
    }
}

impl fmt::Display for RegexIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} (bytes {}..{})",
            self.message,
            self.span.start(),
            self.span.end()
        )
    }
}

/// One observed capability and its profile disposition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexCapabilityUse {
    pub(super) capability: RegexCapability,
    pub(super) support: CapabilitySupport,
    pub(super) span: RegexSpan,
}

impl RegexCapabilityUse {
    /// Returns the observed capability.
    #[must_use]
    pub const fn capability(&self) -> RegexCapability {
        self.capability
    }

    /// Returns the profile disposition.
    #[must_use]
    pub const fn support(&self) -> CapabilitySupport {
        self.support
    }

    /// Returns the source range that caused this observation.
    #[must_use]
    pub const fn span(&self) -> RegexSpan {
        self.span
    }

    /// Returns whether static support is explicitly proven.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        matches!(self.support, CapabilitySupport::Supported)
    }
}

/// The recognized spelling of a named capture.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexNamedGroupStyle {
    /// `(?<name>...)` syntax.
    EcmaScript,
    /// `(?P<name>...)` syntax.
    Re2,
}

/// One named capture occurrence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexNamedGroup {
    pub(super) name: String,
    pub(super) span: RegexSpan,
    pub(super) style: RegexNamedGroupStyle,
}

impl RegexNamedGroup {
    /// Returns the unescaped decoded group-name spelling.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the range of the name, excluding group punctuation.
    #[must_use]
    pub const fn span(&self) -> RegexSpan {
        self.span
    }

    /// Returns the recognized naming syntax.
    #[must_use]
    pub const fn style(&self) -> RegexNamedGroupStyle {
        self.style
    }
}

/// The recognized shape of a parsed quantifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexQuantifierKind {
    /// `*`.
    ZeroOrMore,
    /// `+`.
    OneOrMore,
    /// `?`.
    Optional,
    /// `{n}`.
    Exact,
    /// `{n,}`.
    AtLeast,
    /// `{n,m}`.
    Range,
    /// An unrecognized form such as `{,}`.
    Ambiguous,
}

/// One observed quantifier and, when numeric, its parsed bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexQuantifier {
    pub(super) kind: RegexQuantifierKind,
    pub(super) span: RegexSpan,
    pub(super) minimum: Option<usize>,
    pub(super) maximum: Option<usize>,
    pub(super) lazy: bool,
}

impl RegexQuantifier {
    /// Returns the quantifier shape.
    #[must_use]
    pub const fn kind(&self) -> RegexQuantifierKind {
        self.kind
    }

    /// Returns the complete quantifier range, including a lazy `?`.
    #[must_use]
    pub const fn span(&self) -> RegexSpan {
        self.span
    }

    /// Returns the minimum numeric repeat count, when applicable.
    #[must_use]
    pub const fn minimum(&self) -> Option<usize> {
        self.minimum
    }

    /// Returns the maximum numeric repeat count, when bounded and applicable.
    #[must_use]
    pub const fn maximum(&self) -> Option<usize> {
        self.maximum
    }

    /// Returns whether a simple trailing `?` selected lazy repetition.
    #[must_use]
    pub const fn is_lazy(&self) -> bool {
        self.lazy
    }
}

/// Owned, deterministic result of regex context extraction and classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexAnalysis {
    pub(super) context: RegexContext,
    pub(super) dialect: RegexDialect,
    pub(super) extraction: RegexExtraction,
    pub(super) issues: Vec<RegexIssue>,
    pub(super) capabilities: Vec<RegexCapabilityUse>,
    pub(super) quantifiers: Vec<RegexQuantifier>,
    pub(super) named_groups: Vec<RegexNamedGroup>,
}

impl RegexAnalysis {
    /// Returns the context used for extraction.
    #[must_use]
    pub const fn context(&self) -> RegexContext {
        self.context
    }

    /// Returns the profile dialect.
    #[must_use]
    pub const fn dialect(&self) -> RegexDialect {
        self.dialect
    }

    /// Returns the coarse extraction outcome.
    #[must_use]
    pub const fn extraction(&self) -> &RegexExtraction {
        &self.extraction
    }

    /// Returns the recognized literal, if any.
    #[must_use]
    pub const fn literal(&self) -> Option<&RegexLiteral> {
        self.extraction.literal()
    }

    /// Returns all ordered diagnostics.
    #[must_use]
    pub fn issues(&self) -> &[RegexIssue] {
        &self.issues
    }

    /// Returns the error diagnostics in their source order.
    #[must_use]
    pub fn errors(&self) -> Vec<&RegexIssue> {
        self.issues
            .iter()
            .filter(|issue| issue.is_error())
            .collect()
    }

    /// Returns the warning diagnostics in their source order.
    #[must_use]
    pub fn warnings(&self) -> Vec<&RegexIssue> {
        self.issues
            .iter()
            .filter(|issue| !issue.is_error())
            .collect()
    }

    /// Returns whether at least one error diagnostic was emitted.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.issues.iter().any(RegexIssue::is_error)
    }

    /// Returns whether at least one warning diagnostic was emitted.
    #[must_use]
    pub fn has_warnings(&self) -> bool {
        self.issues.iter().any(|issue| !issue.is_error())
    }

    /// Returns all ordered capability observations.
    #[must_use]
    pub fn capabilities(&self) -> &[RegexCapabilityUse] {
        &self.capabilities
    }

    /// Returns all ordered quantifier observations.
    #[must_use]
    pub fn quantifiers(&self) -> &[RegexQuantifier] {
        &self.quantifiers
    }

    /// Returns all named capture observations.
    #[must_use]
    pub fn named_groups(&self) -> &[RegexNamedGroup] {
        &self.named_groups
    }

    /// Returns whether a context-recognized envelope is present.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        self.extraction.is_present()
    }

    /// Returns whether extraction conclusively classified the input as
    /// non-regex text.
    #[must_use]
    pub const fn is_not_regex(&self) -> bool {
        self.extraction.is_not_regex()
    }

    /// Returns whether the result contains an analyzed literal.
    #[must_use]
    pub const fn is_literal(&self) -> bool {
        self.extraction.is_literal()
    }

    /// Returns whether the present literal is statically supported.
    ///
    /// A not-regex outcome and an opaque outcome are not supported. A literal
    /// must contain no errors and every observed capability must be either
    /// explicitly supported or irrelevant in its position.
    #[must_use]
    pub fn is_supported(&self) -> bool {
        matches!(self.extraction, RegexExtraction::Literal(_))
            && self.issues.iter().all(|issue| !issue.is_error())
            && self.capabilities.iter().all(|usage| {
                matches!(
                    usage.support,
                    CapabilitySupport::Supported | CapabilitySupport::NotApplicable
                )
            })
    }

    /// Returns the envelope range, if present.
    #[must_use]
    pub fn span(&self) -> Option<RegexSpan> {
        self.literal().map(RegexLiteral::span)
    }

    /// Returns the pattern-body range, if present.
    #[must_use]
    pub fn pattern_span(&self) -> Option<RegexSpan> {
        self.literal().map(RegexLiteral::pattern_span)
    }

    /// Returns the replacement-body range, if present.
    #[must_use]
    pub fn replacement_span(&self) -> Option<RegexSpan> {
        self.literal().and_then(RegexLiteral::replacement_span)
    }

    /// Returns the flag-suffix range, if present.
    #[must_use]
    pub fn flags_span(&self) -> Option<RegexSpan> {
        self.literal().map(RegexLiteral::flags_span)
    }

    /// Returns whether the extraction was opaque.
    #[must_use]
    pub const fn is_opaque(&self) -> bool {
        matches!(self.extraction, RegexExtraction::Opaque(_))
    }
}

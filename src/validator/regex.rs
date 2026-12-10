//! Dependency-free, non-evaluating regular-expression classification.
//!
//! This module recognizes regular-expression envelopes in narrowly defined
//! adblock syntax contexts, preserves half-open UTF-8 byte spans, and compares
//! observed syntax with an explicitly supplied [`crate::regex::RegexProfile`].
//! It does not compile or execute a pattern. Profile descriptors are owned by
//! [`crate::regex`] and re-exported here for backward compatibility.
//!
//! All returned offsets are relative to the complete input passed to
//! [`analyze_regex`]. Diagnostics and capabilities are deterministic: records
//! are ordered by source range and then by detection order.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Range;

use crate::errors::SourceSpanError;

pub use crate::regex::{
    CapabilitySupport, RegexBraceQuantifierPolicy, RegexCapability, RegexContext, RegexDialect,
    RegexDuplicateGroupPolicy, RegexEscapePolicy, RegexProfile,
};

/// A regex-capable argument found in an explicitly admitted procedural pseudo.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProceduralRegexArgument {
    start: usize,
    end: usize,
}

impl ProceduralRegexArgument {
    pub(crate) const fn start(self) -> usize {
        self.start
    }

    pub(crate) const fn end(self) -> usize {
        self.end
    }
}

/// Extracts slash-literal arguments only from audited regex-capable pseudos.
///
/// Unknown pseudo-classes remain opaque plain selector text. Slash characters
/// in quotes, nested unrelated arguments, URLs, and ordinary selector values
/// are not globally classified as expressions.
#[must_use]
pub(crate) fn procedural_regex_arguments(input: &str) -> Vec<ProceduralRegexArgument> {
    const NAMES: &[&str] = &[
        "has-text",
        "matches-attr",
        "matches-css",
        "matches-prop",
        "matches-property",
        "remove-attr",
        "remove-class",
    ];

    let bytes = input.as_bytes();
    let mut result = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index = (index + 2).min(bytes.len());
            continue;
        }
        if matches!(bytes[index], b'\'' | b'"') {
            index = skip_quoted_selector(input, index);
            continue;
        }
        if bytes[index] != b':' {
            index += char_width(input, index);
            continue;
        }
        let name_start = index + 1;
        let mut name_end = name_start;
        while bytes
            .get(name_end)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            name_end += 1;
        }
        if name_end == name_start || bytes.get(name_end) != Some(&b'(') {
            index = name_end;
            continue;
        }
        let argument_start = name_end + 1;
        let admitted = NAMES.contains(&&input[name_start..name_end]);
        let Some(argument_end) = matching_selector_parenthesis(input, name_end) else {
            return result;
        };
        if admitted {
            extract_procedural_arguments(input, argument_start, argument_end, &mut result);
        }
        index = argument_start;
    }
    result.sort_by_key(|argument| (argument.start, argument.end));
    result.dedup();
    result
}

/// Returns whether a network/domain value uses the products' slash-delimited
/// regex commitment: a leading slash and a final unescaped slash, with no
/// external flag suffix.
#[must_use]
pub(crate) fn is_committed_network_regex(input: &str) -> bool {
    input.len() >= 2
        && input.starts_with('/')
        && input.ends_with('/')
        && !is_escaped_byte(input, input.len() - 1)
}

fn matching_selector_parenthesis(input: &str, opening: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut depth = 1_usize;
    let mut index = opening + 1;
    let mut quote = None;
    let mut in_class = false;
    let mut regex = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
            index += 1;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
            index += 1;
            continue;
        }
        if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
            index += char_width(input, index);
            continue;
        }
        if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if regex {
            if byte == b'[' {
                in_class = true;
            } else if byte == b']' {
                in_class = false;
            } else if byte == b'/' && !in_class {
                regex = false;
            }
            index += char_width(input, index);
            continue;
        }
        match byte {
            b'/' if previous_procedural_token(bytes, opening + 1, index) => regex = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += char_width(input, index);
    }
    None
}

fn extract_procedural_arguments(
    input: &str,
    start: usize,
    end: usize,
    output: &mut Vec<ProceduralRegexArgument>,
) {
    let bytes = input.as_bytes();
    let mut index = start;
    let mut depth = 0_usize;
    while index < end {
        match bytes[index] {
            b'\\' => index = (index + 2).min(end),
            b'\'' | b'"' => index = skip_quoted_selector(input, index).min(end),
            b'(' => {
                depth += 1;
                index += 1;
            }
            b')' if depth > 0 => {
                depth -= 1;
                index += 1;
            }
            b'/' if depth == 0 && previous_procedural_token(bytes, start, index) => {
                let mut close = index + 1;
                let mut escaped = false;
                let mut in_class = false;
                let mut complete = false;
                while close < end {
                    let byte = bytes[close];
                    if escaped {
                        escaped = false;
                    } else if byte == b'\\' {
                        escaped = true;
                    } else if byte == b'[' {
                        in_class = true;
                    } else if byte == b']' {
                        in_class = false;
                    } else if byte == b'/' && !in_class {
                        close += 1;
                        while close < end && bytes[close].is_ascii_alphabetic() {
                            close += 1;
                        }
                        output.push(ProceduralRegexArgument {
                            start: index,
                            end: close,
                        });
                        index = close;
                        complete = true;
                        break;
                    }
                    close += 1;
                }
                if !complete {
                    index = end;
                }
            }
            _ => index += char_width(input, index),
        }
    }
}

fn previous_procedural_token(bytes: &[u8], start: usize, at: usize) -> bool {
    bytes[start..at]
        .iter()
        .copied()
        .rev()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_none_or(|byte| matches!(byte, b',' | b'='))
}

fn skip_quoted_selector(input: &str, opening: usize) -> usize {
    let bytes = input.as_bytes();
    let quote = bytes[opening];
    let mut index = opening + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2.min(bytes.len() - index);
        } else if bytes[index] == quote {
            return index + 1;
        } else {
            index += char_width(input, index);
        }
    }
    bytes.len()
}

/// A half-open UTF-8 byte range relative to the analyzer's complete input.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RegexSpan {
    start: usize,
    end: usize,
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

    const fn internal(start: usize, end: usize) -> Self {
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
    kind: RegexLiteralKind,
    envelope: RegexSpan,
    opening: RegexSpan,
    pattern: RegexSpan,
    pattern_closing: Option<RegexSpan>,
    replacement: Option<RegexSpan>,
    closing: Option<RegexSpan>,
    flags: RegexSpan,
    complete: bool,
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
    kind: RegexIssueKind,
    severity: RegexIssueSeverity,
    span: RegexSpan,
    message: String,
    capability: Option<RegexCapability>,
    support: Option<CapabilitySupport>,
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
    capability: RegexCapability,
    support: CapabilitySupport,
    span: RegexSpan,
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
    name: String,
    span: RegexSpan,
    style: RegexNamedGroupStyle,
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
    kind: RegexQuantifierKind,
    span: RegexSpan,
    minimum: Option<usize>,
    maximum: Option<usize>,
    lazy: bool,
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
    context: RegexContext,
    dialect: RegexDialect,
    extraction: RegexExtraction,
    issues: Vec<RegexIssue>,
    capabilities: Vec<RegexCapabilityUse>,
    quantifiers: Vec<RegexQuantifier>,
    named_groups: Vec<RegexNamedGroup>,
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

/// Classifies a possible regex in `input` without compiling or executing it.
///
/// The analyzer applies extraction rules only for the selected `context`.
/// Plain text, URLs, and ordinary paths are not scanned globally for slashes.
/// `profile` may be borrowed or passed by value. Every returned offset is a
/// half-open byte range relative to the complete `input`.
///
/// Structural syntax diagnostics are kept separate from profile support
/// diagnostics. Opaque profiles still report incomplete envelopes, but never
/// scan body features or emit unsupported-feature claims.
#[must_use]
pub fn analyze_regex(
    input: &str,
    context: RegexContext,
    profile: impl Borrow<RegexProfile>,
) -> RegexAnalysis {
    let profile = profile.borrow();
    let Some(literal) = extract_literal(input, context, profile.dialect()) else {
        return RegexAnalysis {
            context,
            dialect: profile.dialect(),
            extraction: RegexExtraction::NotRegex,
            issues: Vec::new(),
            capabilities: Vec::new(),
            quantifiers: Vec::new(),
            named_groups: Vec::new(),
        };
    };

    if profile.is_opaque() {
        let mut issues = Vec::new();
        if !literal.is_complete() {
            issues.push(RegexIssue {
                kind: RegexIssueKind::InvalidEnvelope,
                severity: RegexIssueSeverity::Error,
                span: literal.opening_delimiter_span(),
                message: if literal.kind() == RegexLiteralKind::Substitution {
                    "substitution literal is missing a required closing delimiter"
                } else {
                    "regex literal is missing its closing delimiter"
                }
                .to_owned(),
                capability: None,
                support: None,
            });
        }
        issues.push(RegexIssue {
            kind: RegexIssueKind::OpaqueRegex,
            severity: RegexIssueSeverity::Warning,
            span: literal.span(),
            message: "regex literal cannot be verified by an opaque profile".to_owned(),
            capability: None,
            support: Some(CapabilitySupport::Unknown),
        });
        return RegexAnalysis {
            context,
            dialect: profile.dialect(),
            extraction: RegexExtraction::Opaque(literal.clone()),
            issues,
            capabilities: Vec::new(),
            quantifiers: Vec::new(),
            named_groups: Vec::new(),
        };
    }

    let mut scanner = Scanner::new(input, profile, &literal);
    if !literal.is_complete() {
        scanner.structural_issue(
            RegexIssueKind::InvalidEnvelope,
            literal.opening_delimiter_span(),
            if literal.kind() == RegexLiteralKind::Substitution {
                "substitution literal is missing a required closing delimiter"
            } else {
                "regex literal is missing its closing delimiter"
            },
        );
    }
    scanner.validate_flags(literal.flags_span());
    scanner.scan_pattern();
    if let Some(replacement) = literal.replacement_span() {
        scanner.scan_replacement(replacement);
    }
    scanner.finish(context, profile.dialect())
}

fn extract_literal(
    input: &str,
    context: RegexContext,
    dialect: RegexDialect,
) -> Option<RegexLiteral> {
    match context {
        RegexContext::NetworkPattern
        | RegexContext::DomainItem
        | RegexContext::CosmeticDomainItem => {
            if let Some(committed) = committed_slash_literal(input) {
                return Some(committed);
            }
            let literal = slash_literal_at(input, 0, FlagBoundary::End, dialect)?;
            if literal.flags_span().slice(input).is_some_and(|flags| {
                !flags.is_empty() && !flags.bytes().all(|byte| byte.is_ascii_alphabetic())
            }) {
                None
            } else {
                Some(literal)
            }
        }
        RegexContext::HeaderValue => {
            let colon = input.find(':')?;
            slash_literal_at(input, colon + 1, FlagBoundary::End, dialect)
        }
        RegexContext::HlsValue | RegexContext::RemoveParamValue => {
            slash_literal_at(input, 0, FlagBoundary::End, dialect)
        }
        RegexContext::MatchesPath => {
            slash_literal_at(input, 0, FlagBoundary::End, dialect).filter(RegexLiteral::is_complete)
        }
        RegexContext::ReplaceValue | RegexContext::UrlTransformValue => {
            substitution_literal(input, dialect)
        }
        RegexContext::JsonPathInline => {
            let start = json_path_inline_start(input)?;
            slash_literal_at(input, start, FlagBoundary::JsonPathInline, dialect)
        }
        RegexContext::ScriptletArgument => {
            let opening = usize::from(input.starts_with('!'));
            scriptlet_slash_literal(input, opening)
        }
        RegexContext::JsonPathNeedle | RegexContext::ProceduralSelector => {
            slash_literal_at(input, 0, FlagBoundary::End, dialect).filter(RegexLiteral::is_complete)
        }
    }
}

fn scriptlet_slash_literal(input: &str, opening: usize) -> Option<RegexLiteral> {
    if input.as_bytes().get(opening) != Some(&b'/') {
        return None;
    }
    let closing = (opening + 1..input.len()).rev().find(|index| {
        input.as_bytes()[*index] == b'/'
            && !is_escaped_byte(input, *index)
            && (index + 1..input.len()).all(|flag| {
                matches!(
                    input.as_bytes()[flag],
                    b'd' | b'g' | b'i' | b'm' | b's' | b'u' | b'v' | b'y'
                )
            })
    })?;
    Some(RegexLiteral {
        kind: RegexLiteralKind::Pattern,
        envelope: span(opening, input.len()),
        opening: span(opening, opening + 1),
        pattern: span(opening + 1, closing),
        pattern_closing: Some(span(closing, closing + 1)),
        replacement: None,
        closing: Some(span(closing, closing + 1)),
        flags: span(closing + 1, input.len()),
        complete: true,
    })
}

fn committed_slash_literal(input: &str) -> Option<RegexLiteral> {
    if input.len() < 2
        || !input.starts_with('/')
        || !input.ends_with('/')
        || is_escaped_byte(input, input.len() - 1)
    {
        return None;
    }
    let closing = input.len() - 1;
    Some(RegexLiteral {
        kind: RegexLiteralKind::Pattern,
        envelope: span(0, input.len()),
        opening: span(0, 1),
        pattern: span(1, closing),
        pattern_closing: Some(span(closing, closing + 1)),
        replacement: None,
        closing: Some(span(closing, closing + 1)),
        flags: span(input.len(), input.len()),
        complete: true,
    })
}

#[derive(Copy, Clone)]
enum FlagBoundary {
    End,
    JsonPathInline,
}

fn slash_literal_at(
    input: &str,
    opening: usize,
    flag_boundary: FlagBoundary,
    dialect: RegexDialect,
) -> Option<RegexLiteral> {
    if input.as_bytes().get(opening) != Some(&b'/') {
        return None;
    }
    let closing = find_pattern_closing_slash(input, opening + 1, dialect);
    let (pattern_end, pattern_closing, flags_start, complete) = match closing {
        Some(close) => (close, Some(span(close, close + 1)), close + 1, true),
        None => (input.len(), None, input.len(), false),
    };
    let flags_end = if complete {
        match flag_boundary {
            FlagBoundary::End => input.len(),
            FlagBoundary::JsonPathInline => consume_ascii_flags(input, flags_start),
        }
    } else {
        input.len()
    };
    Some(RegexLiteral {
        kind: RegexLiteralKind::Pattern,
        envelope: span(opening, flags_end),
        opening: span(opening, opening + 1),
        pattern: span(opening + 1, pattern_end),
        pattern_closing,
        replacement: None,
        closing: pattern_closing,
        flags: span(flags_start, flags_end),
        complete,
    })
}

fn substitution_literal(input: &str, dialect: RegexDialect) -> Option<RegexLiteral> {
    if !input.starts_with('/') {
        return None;
    }
    let Some(pattern_close) = find_pattern_closing_slash(input, 1, dialect) else {
        return Some(RegexLiteral {
            kind: RegexLiteralKind::Substitution,
            envelope: span(0, input.len()),
            opening: span(0, 1),
            pattern: span(1, input.len()),
            pattern_closing: None,
            replacement: None,
            closing: None,
            flags: span(input.len(), input.len()),
            complete: false,
        });
    };
    let Some(replacement_close) = find_escaped_delimiter(input, pattern_close + 1, b'/') else {
        return Some(RegexLiteral {
            kind: RegexLiteralKind::Substitution,
            envelope: span(0, input.len()),
            opening: span(0, 1),
            pattern: span(1, pattern_close),
            pattern_closing: Some(span(pattern_close, pattern_close + 1)),
            replacement: Some(span(pattern_close + 1, input.len())),
            closing: None,
            flags: span(input.len(), input.len()),
            complete: false,
        });
    };
    Some(RegexLiteral {
        kind: RegexLiteralKind::Substitution,
        envelope: span(0, input.len()),
        opening: span(0, 1),
        pattern: span(1, pattern_close),
        pattern_closing: Some(span(pattern_close, pattern_close + 1)),
        replacement: Some(span(pattern_close + 1, replacement_close)),
        closing: Some(span(replacement_close, replacement_close + 1)),
        flags: span(replacement_close + 1, input.len()),
        complete: true,
    })
}

fn find_pattern_closing_slash(input: &str, index: usize, dialect: RegexDialect) -> Option<usize> {
    let legacy = find_pattern_closing_slash_with_classes(input, index, false);
    if !dialect.uses_ecmascript_literal_semantics() && dialect != RegexDialect::Opaque {
        return legacy;
    }

    let nested = find_pattern_closing_slash_with_classes(input, index, true);
    if legacy == nested {
        return legacy;
    }

    let candidate_has_v = legacy.is_some_and(|close| has_v_flag_after(input, close))
        || nested.is_some_and(|close| has_v_flag_after(input, close))
        || has_trailing_v_flag(input);
    if candidate_has_v { nested } else { legacy }
}

fn find_pattern_closing_slash_with_classes(
    input: &str,
    mut index: usize,
    nested_classes: bool,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut class_depth = 0_usize;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index < bytes.len() {
                    index += char_width(input, index);
                }
            }
            b'[' if class_depth == 0 => {
                class_depth = 1;
                index += 1;
            }
            b'[' if nested_classes => {
                class_depth += 1;
                index += 1;
            }
            b']' if class_depth > 0 => {
                class_depth -= 1;
                index += 1;
            }
            b'/' if class_depth == 0 => return Some(index),
            _ => index += char_width(input, index),
        }
    }
    None
}

fn has_v_flag_after(input: &str, close: usize) -> bool {
    input
        .as_bytes()
        .get(close + 1..)
        .into_iter()
        .flatten()
        .take_while(|byte| byte.is_ascii_alphabetic())
        .any(|byte| *byte == b'v')
}

fn has_trailing_v_flag(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut index = 0_usize;
    let mut last_slash = None;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index < bytes.len() {
                    index += char_width(input, index);
                }
            }
            b'/' => {
                last_slash = Some(index);
                index += 1;
            }
            _ => index += char_width(input, index),
        }
    }
    last_slash.is_some_and(|close| {
        let flags = &bytes[close + 1..];
        !flags.is_empty() && flags.iter().all(u8::is_ascii_alphabetic) && flags.contains(&b'v')
    })
}

fn find_escaped_delimiter(input: &str, mut index: usize, delimiter: u8) -> Option<usize> {
    let bytes = input.as_bytes();
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index < bytes.len() {
                    index += char_width(input, index);
                }
            }
            byte if byte == delimiter => return Some(index),
            _ => index += char_width(input, index),
        }
    }
    None
}

fn consume_ascii_flags(input: &str, mut index: usize) -> usize {
    while input
        .as_bytes()
        .get(index)
        .is_some_and(u8::is_ascii_alphabetic)
    {
        index += 1;
    }
    index
}

fn json_path_inline_start(input: &str) -> Option<usize> {
    let trimmed = input.trim_start();
    let offset = input.len() - trimmed.len();
    if starts_with_url_like_scheme(trimmed) {
        return None;
    }
    if !(trimmed.starts_with('$')
        || trimmed.starts_with('@')
        || trimmed.starts_with('.')
        || trimmed.starts_with("[?"))
    {
        return None;
    }
    let bytes = input.as_bytes();
    let mut index = offset;
    let mut quote = None;
    let mut escaped = false;
    let mut bracket_depth = 0_usize;
    let mut parenthesis_depth = 0_usize;
    let mut brace_depth = 0_usize;
    while index < bytes.len() {
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if bytes[index] == b'\\' {
                escaped = true;
            } else if bytes[index] == delimiter {
                quote = None;
            }
            index += char_width(input, index);
            continue;
        }
        match bytes[index] {
            b'\'' | b'"' => quote = Some(bytes[index]),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'(' => parenthesis_depth += 1,
            b')' => parenthesis_depth = parenthesis_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'/' if index > 0
                && bytes[index - 1] == b'.'
                && bracket_depth == 0
                && parenthesis_depth == 0
                && brace_depth == 0
                && !is_escaped_byte(input, index) =>
            {
                return Some(index);
            }
            _ => {}
        }
        index += char_width(input, index);
    }
    None
}

fn starts_with_url_like_scheme(input: &str) -> bool {
    let bytes = input.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes
        .iter()
        .skip(1)
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        .count()
        .checked_add(1)
        .and_then(|end| (bytes.get(end) == Some(&b':')).then_some(()))
        .is_some()
}

fn is_escaped_byte(input: &str, index: usize) -> bool {
    let bytes = input.as_bytes();
    let mut slash_count = 0;
    let mut cursor = index;
    while cursor > 0 && bytes[cursor - 1] == b'\\' {
        slash_count += 1;
        cursor -= 1;
    }
    slash_count % 2 == 1
}

const fn span(start: usize, end: usize) -> RegexSpan {
    RegexSpan::internal(start, end)
}

fn char_width(input: &str, index: usize) -> usize {
    input
        .get(index..)
        .and_then(|source| source.chars().next())
        .map_or(1, char::len_utf8)
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum GroupKind {
    Capture,
    NonCapturing,
    Lookaround,
    Named,
    InlineFlags,
    Unsupported,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum GroupNameValidity {
    Valid,
    Invalid,
    Unknown,
}

#[derive(Copy, Clone)]
enum ClassTokenKind {
    Literal(char),
    Hyphen,
    Escape,
}

struct ClassToken {
    kind: ClassTokenKind,
    span: RegexSpan,
}

struct GroupFrame {
    opening: RegexSpan,
    kind: GroupKind,
    capture_number: Option<usize>,
    capture_name: Option<String>,
}

struct NumericReferenceUse {
    span: RegexSpan,
    number: Option<usize>,
    resolved_when_seen: bool,
}

struct NamedReferenceUse {
    span: RegexSpan,
    name: Option<String>,
    resolved_when_seen: bool,
}

struct Scanner<'a> {
    input: &'a str,
    profile: &'a RegexProfile,
    literal: &'a RegexLiteral,
    unicode_semantics: bool,
    v_mode: bool,
    issues: Vec<(usize, RegexIssue)>,
    capabilities: Vec<(usize, RegexCapabilityUse)>,
    quantifiers: Vec<(usize, RegexQuantifier)>,
    named_groups: Vec<(usize, RegexNamedGroup)>,
    capture_count: usize,
    closed_captures: BTreeSet<usize>,
    named_captures: BTreeMap<String, RegexSpan>,
    closed_named_captures: BTreeSet<String>,
    uncertain_capture_name: bool,
    numeric_references: Vec<NumericReferenceUse>,
    named_references: Vec<NamedReferenceUse>,
    issue_order: usize,
    capability_order: usize,
    quantifier_order: usize,
    named_group_order: usize,
}

impl<'a> Scanner<'a> {
    fn new(input: &'a str, profile: &'a RegexProfile, literal: &'a RegexLiteral) -> Self {
        let flags = literal.flags_span();
        let ecmascript = profile.dialect().uses_ecmascript_literal_semantics();
        let v_mode = ecmascript && input[flags.range()].bytes().any(|flag| flag == b'v');
        let unicode_semantics = profile.unicode_semantics()
            || v_mode
            || ecmascript && input[flags.range()].bytes().any(|flag| flag == b'u');
        Self {
            input,
            profile,
            literal,
            unicode_semantics,
            v_mode,
            issues: Vec::new(),
            capabilities: Vec::new(),
            quantifiers: Vec::new(),
            named_groups: Vec::new(),
            capture_count: 0,
            closed_captures: BTreeSet::new(),
            named_captures: BTreeMap::new(),
            closed_named_captures: BTreeSet::new(),
            uncertain_capture_name: false,
            numeric_references: Vec::new(),
            named_references: Vec::new(),
            issue_order: 0,
            capability_order: 0,
            quantifier_order: 0,
            named_group_order: 0,
        }
    }

    fn finish(mut self, context: RegexContext, dialect: RegexDialect) -> RegexAnalysis {
        let literal = self.literal.clone();
        self.issues
            .sort_by_key(|(order, issue)| (issue.span.start(), issue.span.end(), *order));
        self.capabilities
            .sort_by_key(|(order, usage)| (usage.span.start(), usage.span.end(), *order));
        self.quantifiers.sort_by_key(|(order, quantifier)| {
            (quantifier.span.start(), quantifier.span.end(), *order)
        });
        self.named_groups
            .sort_by_key(|(order, group)| (group.span.start(), group.span.end(), *order));
        RegexAnalysis {
            context,
            dialect,
            extraction: RegexExtraction::Literal(literal),
            issues: self.issues.into_iter().map(|(_, issue)| issue).collect(),
            capabilities: self
                .capabilities
                .into_iter()
                .map(|(_, usage)| usage)
                .collect(),
            quantifiers: self
                .quantifiers
                .into_iter()
                .map(|(_, quantifier)| quantifier)
                .collect(),
            named_groups: self
                .named_groups
                .into_iter()
                .map(|(_, group)| group)
                .collect(),
        }
    }

    fn structural_issue(
        &mut self,
        kind: RegexIssueKind,
        span: RegexSpan,
        message: impl Into<String>,
    ) {
        self.push_issue(RegexIssue {
            kind,
            severity: RegexIssueSeverity::Error,
            span,
            message: message.into(),
            capability: None,
            support: None,
        });
    }

    fn push_issue(&mut self, issue: RegexIssue) {
        let order = self.issue_order;
        self.issue_order += 1;
        self.issues.push((order, issue));
    }

    fn push_capability(
        &mut self,
        capability: RegexCapability,
        span: RegexSpan,
        support_override: Option<CapabilitySupport>,
    ) -> CapabilitySupport {
        let support =
            support_override.unwrap_or_else(|| self.profile.capability_support(capability));
        let order = self.capability_order;
        self.capability_order += 1;
        self.capabilities.push((
            order,
            RegexCapabilityUse {
                capability,
                support,
                span,
            },
        ));
        match support {
            CapabilitySupport::Unsupported | CapabilitySupport::Unknown => {
                let severity = if support == CapabilitySupport::Unsupported {
                    RegexIssueSeverity::Error
                } else {
                    RegexIssueSeverity::Warning
                };
                let kind = if capability.is_escape() {
                    RegexIssueKind::UnsupportedEscape
                } else {
                    RegexIssueKind::UnsupportedCapability
                };
                let adjective = if support == CapabilitySupport::Unsupported {
                    "unsupported"
                } else {
                    "of unknown support"
                };
                self.push_issue(RegexIssue {
                    kind,
                    severity,
                    span,
                    message: format!(
                        "{} is {} in the {} regex profile",
                        capability.name(),
                        adjective,
                        self.profile.dialect().name()
                    ),
                    capability: Some(capability),
                    support: Some(support),
                });
            }
            CapabilitySupport::Supported | CapabilitySupport::NotApplicable => {}
        }
        support
    }

    fn push_quantifier(&mut self, quantifier: RegexQuantifier) {
        let order = self.quantifier_order;
        self.quantifier_order += 1;
        self.quantifiers.push((order, quantifier));
    }

    fn push_named_group(&mut self, group: RegexNamedGroup) {
        let order = self.named_group_order;
        self.named_group_order += 1;
        self.named_groups.push((order, group));
    }

    fn validate_flags(&mut self, flags: RegexSpan) {
        if flags.is_empty() {
            return;
        }
        let source = &self.input[flags.range()];
        let mut seen = BTreeSet::new();
        let mut index = 0;
        while index < source.len() {
            let character = source[index..]
                .chars()
                .next()
                .expect("flag iteration stays on a character boundary");
            let width = character.len_utf8();
            let absolute = span(flags.start() + index, flags.start() + index + width);
            let allowed = character.is_ascii() && self.profile.allowed_flags().contains(character);
            if !allowed {
                self.structural_issue(
                    RegexIssueKind::InvalidFlag,
                    absolute,
                    format!("flag `{character}` is not allowed by the regex profile"),
                );
            }
            if !seen.insert(character) {
                self.structural_issue(
                    RegexIssueKind::DuplicateFlag,
                    absolute,
                    format!("duplicate regex flag `{character}`"),
                );
            }
            if self.profile.unicode_flags_conflict() && character == 'u' && seen.contains(&'v')
                || self.profile.unicode_flags_conflict() && character == 'v' && seen.contains(&'u')
            {
                self.structural_issue(
                    RegexIssueKind::InvalidFlag,
                    absolute,
                    "regex flags `u` and `v` are mutually exclusive",
                );
            }
            index += width;
        }
    }

    fn scan_pattern(&mut self) {
        let bytes = self.input.as_bytes();
        let pattern = self.literal.pattern_span();
        let mut index = pattern.start();
        let end = pattern.end();
        let mut groups: Vec<GroupFrame> = Vec::new();
        let mut class_start = None;
        let mut class_depth = 0_usize;
        let mut quantifiable = false;

        while index < end {
            if class_start.is_some() {
                match bytes[index] {
                    b'\\' => {
                        let (next, _) = self.scan_escape_with_quantifiability(index, end, true);
                        index = next;
                    }
                    b'[' if self.v_mode => {
                        class_depth += 1;
                        index += 1;
                    }
                    b']' => {
                        class_depth -= 1;
                        if class_depth == 0 {
                            if let Some(opening) = class_start {
                                if self.v_mode {
                                    self.push_capability(
                                        RegexCapability::CharacterClassRange,
                                        span(opening, index + 1),
                                        Some(CapabilitySupport::Unknown),
                                    );
                                } else {
                                    self.scan_character_class_ranges(opening, index);
                                }
                            }
                            class_start = None;
                            quantifiable = true;
                        }
                        index += 1;
                    }
                    _ => {
                        index += char_width(self.input, index);
                    }
                }
                continue;
            }

            match bytes[index] {
                b'[' => {
                    class_start = Some(index);
                    class_depth = 1;
                    quantifiable = false;
                    index += 1;
                }
                b'\\' => {
                    let (next, escaped_kind) =
                        self.scan_escape_with_quantifiability(index, end, false);
                    index = next;
                    quantifiable = escaped_kind;
                }
                b'(' => {
                    let is_named_backreference = bytes.get(index + 2..index + 4) == Some(b"P=");
                    let next = self.scan_open_group(index, end, &mut groups);
                    if next <= index {
                        index += 1;
                    } else {
                        index = next;
                    }
                    quantifiable = is_named_backreference;
                }
                b')' => {
                    if let Some(group) = groups.pop() {
                        if let Some(number) = group.capture_number {
                            self.closed_captures.insert(number);
                            if let Some(name) = group.capture_name {
                                self.closed_named_captures.insert(name);
                            }
                        }
                        quantifiable = group.kind != GroupKind::Lookaround;
                    } else {
                        self.structural_issue(
                            RegexIssueKind::UnexpectedClosingGroup,
                            span(index, index + 1),
                            "closing `)` has no matching group",
                        );
                        quantifiable = false;
                    }
                    index += 1;
                }
                b'/' => {
                    self.structural_issue(
                        RegexIssueKind::InvalidEnvelope,
                        span(index, index + 1),
                        "slash-delimited pattern body contains an unescaped `/`",
                    );
                    quantifiable = true;
                    index += 1;
                }
                b'|' => {
                    self.push_capability(
                        RegexCapability::Alternation,
                        span(index, index + 1),
                        None,
                    );
                    quantifiable = false;
                    index += 1;
                }
                b'*' => {
                    self.scan_simple_quantifier(
                        index,
                        end,
                        RegexQuantifierKind::ZeroOrMore,
                        quantifiable,
                        &mut quantifiable,
                    );
                    index = self.quantifier_end(index, end);
                }
                b'+' => {
                    self.scan_simple_quantifier(
                        index,
                        end,
                        RegexQuantifierKind::OneOrMore,
                        quantifiable,
                        &mut quantifiable,
                    );
                    index = self.quantifier_end(index, end);
                }
                b'?' => {
                    self.scan_simple_quantifier(
                        index,
                        end,
                        RegexQuantifierKind::Optional,
                        quantifiable,
                        &mut quantifiable,
                    );
                    index = self.quantifier_end(index, end);
                }
                b'{' => {
                    index = self.scan_brace_quantifier(index, end, quantifiable, &mut quantifiable);
                }
                b'^' | b'$' => {
                    quantifiable = false;
                    index += 1;
                }
                b']' if self.strict_unicode_syntax() => {
                    self.structural_issue(
                        RegexIssueKind::UnexpectedClosingClass,
                        span(index, index + 1),
                        "closing `]` has no matching character class in Unicode mode",
                    );
                    quantifiable = true;
                    index += 1;
                }
                b'}' if self.strict_unicode_syntax() => {
                    self.structural_issue(
                        RegexIssueKind::UnexpectedClosingBrace,
                        span(index, index + 1),
                        "closing `}` has no matching quantifier in Unicode mode",
                    );
                    quantifiable = true;
                    index += 1;
                }
                b']' | b'}' => {
                    quantifiable = true;
                    index += 1;
                }
                _ => {
                    quantifiable = true;
                    index += char_width(self.input, index);
                }
            }
        }

        if let Some(opening) = class_start {
            self.structural_issue(
                RegexIssueKind::UnclosedClass,
                span(opening, opening + 1),
                "character class has no closing `]`",
            );
        }
        for group in groups {
            self.structural_issue(
                RegexIssueKind::UnclosedGroup,
                group.opening,
                match group.kind {
                    GroupKind::Capture => "capturing group has no closing `)`",
                    GroupKind::NonCapturing => "non-capturing group has no closing `)`",
                    GroupKind::Lookaround => "lookaround group has no closing `)`",
                    GroupKind::Named => "named capture has no closing `)`",
                    GroupKind::InlineFlags => "inline-flag group has no closing `)`",
                    GroupKind::Unsupported => "group construct has no closing `)`",
                },
            );
        }
        self.resolve_references();
    }

    fn strict_unicode_syntax(&self) -> bool {
        self.profile.dialect().uses_ecmascript_literal_semantics() && self.unicode_semantics
    }

    fn scan_open_group(
        &mut self,
        opening: usize,
        end: usize,
        groups: &mut Vec<GroupFrame>,
    ) -> usize {
        let bytes = self.input.as_bytes();
        if bytes.get(opening + 1) != Some(&b'?') {
            groups.push(self.capture_frame(opening, GroupKind::Capture, None));
            return opening + 1;
        }

        if bytes.get(opening + 2) == Some(&b'=') {
            self.push_capability(
                RegexCapability::PositiveLookahead,
                span(opening, opening + 3),
                None,
            );
            groups.push(GroupFrame {
                opening: span(opening, opening + 1),
                kind: GroupKind::Lookaround,
                capture_number: None,
                capture_name: None,
            });
            return opening + 3;
        }
        if bytes.get(opening + 2) == Some(&b'!') {
            self.push_capability(
                RegexCapability::NegativeLookahead,
                span(opening, opening + 3),
                None,
            );
            groups.push(GroupFrame {
                opening: span(opening, opening + 1),
                kind: GroupKind::Lookaround,
                capture_number: None,
                capture_name: None,
            });
            return opening + 3;
        }
        if bytes.get(opening + 2) == Some(&b':') {
            groups.push(GroupFrame {
                opening: span(opening, opening + 1),
                kind: GroupKind::NonCapturing,
                capture_number: None,
                capture_name: None,
            });
            return opening + 3;
        }
        if bytes.get(opening + 2) == Some(&b'<') {
            if bytes.get(opening + 3) == Some(&b'=') {
                self.push_capability(
                    RegexCapability::PositiveLookbehind,
                    span(opening, opening + 4),
                    None,
                );
                groups.push(GroupFrame {
                    opening: span(opening, opening + 1),
                    kind: GroupKind::Lookaround,
                    capture_number: None,
                    capture_name: None,
                });
                return opening + 4;
            }
            if bytes.get(opening + 3) == Some(&b'!') {
                self.push_capability(
                    RegexCapability::NegativeLookbehind,
                    span(opening, opening + 4),
                    None,
                );
                groups.push(GroupFrame {
                    opening: span(opening, opening + 1),
                    kind: GroupKind::Lookaround,
                    capture_number: None,
                    capture_name: None,
                });
                return opening + 4;
            }
            let next = self.scan_named_open(
                opening,
                opening + 3,
                end,
                RegexNamedGroupStyle::EcmaScript,
                groups,
            );
            return next;
        }
        if bytes.get(opening + 2..opening + 4) == Some(b"P<") {
            return self.scan_named_open(
                opening,
                opening + 4,
                end,
                RegexNamedGroupStyle::Re2,
                groups,
            );
        }
        if bytes.get(opening + 2..opening + 4) == Some(b"P=") {
            return self.scan_re2_named_backreference(opening, end);
        }

        if let Some(next) = self.scan_inline_flags(opening, end, groups) {
            return next;
        }

        self.push_capability(
            RegexCapability::UnsupportedGroupConstruct,
            span(opening, (opening + 2).min(end)),
            None,
        );
        groups.push(GroupFrame {
            opening: span(opening, opening + 1),
            kind: GroupKind::Unsupported,
            capture_number: None,
            capture_name: None,
        });
        (opening + 2).min(end)
    }

    fn capture_frame(
        &mut self,
        opening: usize,
        kind: GroupKind,
        capture_name: Option<String>,
    ) -> GroupFrame {
        self.capture_count += 1;
        GroupFrame {
            opening: span(opening, opening + 1),
            kind,
            capture_number: Some(self.capture_count),
            capture_name,
        }
    }

    fn scan_named_open(
        &mut self,
        opening: usize,
        name_start: usize,
        end: usize,
        style: RegexNamedGroupStyle,
        groups: &mut Vec<GroupFrame>,
    ) -> usize {
        let Some(relative_end) = self.input[name_start..end].find('>') else {
            groups.push(self.capture_frame(opening, GroupKind::Named, None));
            self.structural_issue(
                RegexIssueKind::MalformedGroupName,
                span(name_start, end),
                "named capture is missing the closing `>`",
            );
            return end;
        };
        let name_end = name_start + relative_end;
        let name_span = span(name_start, name_end);
        let name = self.input[name_start..name_end].to_owned();
        let capability = match style {
            RegexNamedGroupStyle::EcmaScript => RegexCapability::EcmaScriptNamedCapture,
            RegexNamedGroupStyle::Re2 => RegexCapability::Re2NamedCapture,
        };
        let prefix_span = span(opening, name_end + 1);
        let validity = group_name_validity(&name, self.profile.dialect(), style);
        let support_override = (validity == GroupNameValidity::Unknown)
            .then(|| uncertain_support(self.profile.capability_support(capability)));
        self.push_capability(capability, prefix_span, support_override);
        let capture_name = match validity {
            GroupNameValidity::Invalid => {
                self.structural_issue(
                    RegexIssueKind::MalformedGroupName,
                    name_span,
                    "named capture name is not a valid identifier",
                );
                None
            }
            GroupNameValidity::Unknown => {
                self.uncertain_capture_name = true;
                None
            }
            GroupNameValidity::Valid => {
                self.push_named_group(RegexNamedGroup {
                    name: name.clone(),
                    span: name_span,
                    style,
                });
                if let Some(previous) = self.named_captures.insert(name.clone(), name_span) {
                    let support = match self.profile.duplicate_group_policy() {
                        RegexDuplicateGroupPolicy::Allowed => CapabilitySupport::Supported,
                        RegexDuplicateGroupPolicy::Unsupported => CapabilitySupport::Unsupported,
                        RegexDuplicateGroupPolicy::Unknown => CapabilitySupport::Unknown,
                    };
                    if support != CapabilitySupport::Supported {
                        self.push_issue(RegexIssue {
                            kind: RegexIssueKind::DuplicateGroupName,
                            severity: if support == CapabilitySupport::Unsupported {
                                RegexIssueSeverity::Error
                            } else {
                                RegexIssueSeverity::Warning
                            },
                            span: name_span,
                            message: format!(
                                "named capture `{name}` duplicates the name at bytes {}..{}",
                                previous.start(),
                                previous.end()
                            ),
                            capability: Some(RegexCapability::DuplicateGroupName),
                            support: Some(support),
                        });
                    }
                    let order = self.capability_order;
                    self.capability_order += 1;
                    self.capabilities.push((
                        order,
                        RegexCapabilityUse {
                            capability: RegexCapability::DuplicateGroupName,
                            support,
                            span: name_span,
                        },
                    ));
                }
                Some(name)
            }
        };
        groups.push(self.capture_frame(opening, GroupKind::Named, capture_name));
        name_end + 1
    }

    fn scan_re2_named_backreference(&mut self, opening: usize, end: usize) -> usize {
        let name_start = opening + 4;
        let Some(relative_end) = self.input[name_start..end].find(')') else {
            self.structural_issue(
                RegexIssueKind::MalformedGroupName,
                span(name_start, end),
                "named backreference is missing the closing `)`",
            );
            return end;
        };
        let name_end = name_start + relative_end;
        let name_span = span(name_start, name_end);
        let name = self.input[name_start..name_end].to_owned();
        self.record_named_reference(
            span(opening, name_end + 1),
            name_span,
            name,
            RegexNamedGroupStyle::Re2,
        );
        name_end + 1
    }

    fn record_named_reference(
        &mut self,
        reference_span: RegexSpan,
        name_span: RegexSpan,
        name: String,
        style: RegexNamedGroupStyle,
    ) {
        let validity = group_name_validity(&name, self.profile.dialect(), style);
        match validity {
            GroupNameValidity::Invalid => self.structural_issue(
                RegexIssueKind::MalformedGroupName,
                name_span,
                "named backreference name is not a valid identifier",
            ),
            GroupNameValidity::Unknown => self.uncertain_capture_name = true,
            GroupNameValidity::Valid => {}
        }
        self.named_references.push(NamedReferenceUse {
            span: reference_span,
            resolved_when_seen: validity == GroupNameValidity::Valid
                && self.closed_named_captures.contains(&name),
            name: (validity == GroupNameValidity::Valid).then_some(name),
        });
    }

    fn resolve_references(&mut self) {
        let numeric_references = std::mem::take(&mut self.numeric_references);
        for reference in numeric_references {
            let support = self
                .profile
                .capability_support(RegexCapability::NumericBackreference);
            let override_support =
                (!reference.resolved_when_seen).then(|| uncertain_support(support));
            self.push_capability(
                RegexCapability::NumericBackreference,
                reference.span,
                override_support,
            );
            if reference.number.is_none() && support != CapabilitySupport::Unsupported {
                self.structural_issue(
                    RegexIssueKind::UnsupportedEscape,
                    reference.span,
                    "numeric backreference is too large to classify",
                );
            }
        }

        let named_references = std::mem::take(&mut self.named_references);
        for reference in named_references {
            let support = self
                .profile
                .capability_support(RegexCapability::NamedBackreference);
            let override_support =
                (!reference.resolved_when_seen).then(|| uncertain_support(support));
            self.push_capability(
                RegexCapability::NamedBackreference,
                reference.span,
                override_support,
            );
            if reference.name.is_none() && support == CapabilitySupport::Supported {
                self.uncertain_capture_name = true;
            }
        }
    }

    fn scan_character_class_ranges(&mut self, opening: usize, closing: usize) {
        let mut tokens = Vec::new();
        let mut index = opening + 1;
        while index < closing {
            let start = index;
            let Some(character) = self
                .input
                .get(index..closing)
                .and_then(|source| source.chars().next())
            else {
                break;
            };
            let kind = if character == '\\' {
                index = class_escape_end(self.input, index, closing);
                ClassTokenKind::Escape
            } else {
                index += character.len_utf8();
                if character == '-' {
                    ClassTokenKind::Hyphen
                } else {
                    ClassTokenKind::Literal(character)
                }
            };
            tokens.push(ClassToken {
                kind,
                span: span(start, index),
            });
        }

        let mut token_index = 0_usize;
        while token_index + 2 < tokens.len() {
            let lower = &tokens[token_index];
            let dash = &tokens[token_index + 1];
            let upper = &tokens[token_index + 2];
            if !matches!(dash.kind, ClassTokenKind::Hyphen) {
                token_index += 1;
                continue;
            }
            let range_span = span(lower.span.start(), upper.span.end());
            if let (
                ClassTokenKind::Literal(lower_character),
                ClassTokenKind::Literal(upper_character),
            ) = (lower.kind, upper.kind)
            {
                if lower_character.is_ascii() && upper_character.is_ascii() {
                    self.push_capability(RegexCapability::CharacterClassRange, range_span, None);
                    if lower_character > upper_character {
                        self.structural_issue(
                            RegexIssueKind::MalformedClassRange,
                            range_span,
                            "character-class range endpoints are in descending order",
                        );
                    }
                } else {
                    self.push_capability(
                        RegexCapability::CharacterClassRange,
                        range_span,
                        Some(uncertain_support(
                            self.profile
                                .capability_support(RegexCapability::CharacterClassRange),
                        )),
                    );
                }
            } else {
                self.push_capability(
                    RegexCapability::CharacterClassRange,
                    range_span,
                    Some(uncertain_support(
                        self.profile
                            .capability_support(RegexCapability::CharacterClassRange),
                    )),
                );
            }
            token_index += 3;
        }
    }

    fn scan_inline_flags(
        &mut self,
        opening: usize,
        end: usize,
        groups: &mut Vec<GroupFrame>,
    ) -> Option<usize> {
        let bytes = self.input.as_bytes();
        let mut cursor = opening + 2;
        let flag_start = cursor;
        while cursor < end && (bytes[cursor].is_ascii_alphabetic() || bytes[cursor] == b'-') {
            cursor += 1;
        }
        if cursor == flag_start || !matches!(bytes.get(cursor), Some(b':' | b')')) {
            return None;
        }
        self.push_capability(
            RegexCapability::InlineFlags,
            span(opening, cursor + 1),
            None,
        );
        self.validate_inline_flags(flag_start, cursor);
        if bytes[cursor] == b':' {
            groups.push(GroupFrame {
                opening: span(opening, opening + 1),
                kind: GroupKind::InlineFlags,
                capture_number: None,
                capture_name: None,
            });
        }
        Some(cursor + 1)
    }

    fn validate_inline_flags(&mut self, start: usize, end: usize) {
        let mut seen = BTreeSet::new();
        let mut saw_hyphen = false;
        let mut flags_after_hyphen = 0_usize;
        let mut index = start;
        while index < end {
            let byte = self.input.as_bytes()[index];
            if byte == b'-' {
                if saw_hyphen {
                    self.structural_issue(
                        RegexIssueKind::InvalidFlag,
                        span(index, index + 1),
                        "inline regex flags may contain at most one `-`",
                    );
                } else {
                    saw_hyphen = true;
                }
                index += 1;
                continue;
            }
            if saw_hyphen {
                flags_after_hyphen += 1;
            }
            let character = char::from(byte);
            let flag_span = span(index, index + 1);
            if !self.profile.allowed_inline_flags().contains(character) {
                self.structural_issue(
                    RegexIssueKind::InvalidFlag,
                    flag_span,
                    format!("inline flag `{character}` is not allowed by the regex profile"),
                );
            }
            if !seen.insert(character) {
                self.structural_issue(
                    RegexIssueKind::DuplicateFlag,
                    flag_span,
                    format!("duplicate inline regex flag `{character}`"),
                );
            }
            if self.profile.unicode_flags_conflict() && character == 'u' && seen.contains(&'v')
                || self.profile.unicode_flags_conflict() && character == 'v' && seen.contains(&'u')
            {
                self.structural_issue(
                    RegexIssueKind::InvalidFlag,
                    flag_span,
                    "inline regex flags `u` and `v` are mutually exclusive",
                );
            }
            index += 1;
        }
        if saw_hyphen && flags_after_hyphen == 0 {
            let hyphen = start
                + self.input.as_bytes()[start..end]
                    .iter()
                    .position(|byte| *byte == b'-')
                    .expect("inline flag separator was seen");
            self.structural_issue(
                RegexIssueKind::InvalidFlag,
                span(hyphen, hyphen + 1),
                "inline flag `-` must be followed by at least one flag",
            );
        }
    }

    fn scan_escape_with_quantifiability(
        &mut self,
        slash: usize,
        end: usize,
        in_class: bool,
    ) -> (usize, bool) {
        if slash + 1 >= end {
            self.structural_issue(
                RegexIssueKind::DanglingEscape,
                span(slash, end),
                "pattern ends with a dangling backslash",
            );
            return (end, false);
        }
        let bytes = self.input.as_bytes();
        let escaped_start = slash + 1;
        let Some(character) = self
            .input
            .get(escaped_start..end)
            .and_then(|source| source.chars().next())
        else {
            self.structural_issue(
                RegexIssueKind::DanglingEscape,
                span(slash, end),
                "pattern ends with a dangling backslash",
            );
            return (end, false);
        };
        let width = character.len_utf8();
        let one_end = escaped_start + width;
        match bytes[escaped_start] {
            b'd' | b'D' | b's' | b'S' | b'w' | b'W' => {
                self.push_capability(
                    RegexCapability::CharacterClassEscape,
                    span(slash, one_end),
                    None,
                );
                (one_end, true)
            }
            b'b' if in_class => {
                self.push_capability(RegexCapability::UnicodeEscape, span(slash, one_end), None);
                (one_end, true)
            }
            b'b' | b'B' if !in_class => {
                self.push_capability(
                    RegexCapability::WordBoundaryEscape,
                    span(slash, one_end),
                    None,
                );
                (one_end, false)
            }
            b'A' | b'z'
                if !in_class && !self.profile.dialect().uses_ecmascript_literal_semantics() =>
            {
                self.push_capability(RegexCapability::AnchorEscape, span(slash, one_end), None);
                (one_end, false)
            }
            b'n' | b'r' | b't' | b'f' | b'v' => {
                self.push_capability(RegexCapability::UnicodeEscape, span(slash, one_end), None);
                (one_end, true)
            }
            b'a' if !self.profile.dialect().uses_ecmascript_literal_semantics() => {
                self.push_capability(RegexCapability::UnicodeEscape, span(slash, one_end), None);
                (one_end, true)
            }
            b'0' => {
                let next = self.consume_decimal_escape(escaped_start, end);
                let has_following_digit = next > one_end;
                let support = match self.profile.dialect() {
                    RegexDialect::EcmaScript => {
                        if has_following_digit {
                            if self.unicode_semantics {
                                CapabilitySupport::Unsupported
                            } else {
                                CapabilitySupport::Unknown
                            }
                        } else {
                            self.profile
                                .capability_support(RegexCapability::UnicodeEscape)
                        }
                    }
                    RegexDialect::Rust => CapabilitySupport::Unsupported,
                    RegexDialect::WebKit => uncertain_support(
                        self.profile
                            .capability_support(RegexCapability::UnicodeEscape),
                    ),
                    RegexDialect::Re2 | RegexDialect::Go => CapabilitySupport::Unknown,
                    RegexDialect::Opaque => CapabilitySupport::Unknown,
                };
                self.push_capability(
                    RegexCapability::UnicodeEscape,
                    span(slash, next),
                    Some(support),
                );
                (next, true)
            }
            b'1'..=b'9'
                if !in_class && self.profile.dialect().uses_ecmascript_literal_semantics() =>
            {
                let mut cursor = escaped_start;
                while cursor < end && bytes[cursor].is_ascii_digit() {
                    cursor += 1;
                }
                let number = self.input[escaped_start..cursor].parse().ok();
                self.numeric_references.push(NumericReferenceUse {
                    span: span(slash, cursor),
                    number,
                    resolved_when_seen: number
                        .is_some_and(|number| self.closed_captures.contains(&number)),
                });
                (cursor, true)
            }
            b'1'..=b'9' => {
                let mut cursor = escaped_start;
                while cursor < end && bytes[cursor].is_ascii_digit() {
                    cursor += 1;
                }
                let support = match self.profile.dialect() {
                    RegexDialect::Rust => CapabilitySupport::Unsupported,
                    RegexDialect::EcmaScript if self.unicode_semantics => {
                        CapabilitySupport::Unsupported
                    }
                    _ => CapabilitySupport::Unknown,
                };
                self.push_capability(
                    RegexCapability::UnicodeEscape,
                    span(slash, cursor),
                    Some(support),
                );
                (cursor, true)
            }
            b'k' if bytes.get(one_end) == Some(&b'<') => {
                let name_start = one_end + 1;
                let Some(relative_end) = self.input[name_start..end].find('>') else {
                    self.structural_issue(
                        RegexIssueKind::MalformedGroupName,
                        span(slash, end),
                        "named backreference escape is missing `>`",
                    );
                    return (end, true);
                };
                let name_end = name_start + relative_end;
                let name = self.input[name_start..name_end].to_owned();
                self.record_named_reference(
                    span(slash, name_end + 1),
                    span(name_start, name_end),
                    name,
                    RegexNamedGroupStyle::EcmaScript,
                );
                (name_end + 1, true)
            }
            b'x' => {
                let (next, valid, braced) = consume_hex_code_point(self.input, one_end, end, 2);
                let configured = self
                    .profile
                    .capability_support(RegexCapability::UnicodeEscape);
                let support = if braced {
                    match self.profile.dialect() {
                        RegexDialect::Rust => None,
                        RegexDialect::EcmaScript => Some(CapabilitySupport::Unsupported),
                        RegexDialect::Re2 | RegexDialect::Go | RegexDialect::WebKit => {
                            Some(uncertain_support(configured))
                        }
                        RegexDialect::Opaque => Some(CapabilitySupport::Unknown),
                    }
                } else {
                    None
                };
                self.push_escape_capability(
                    RegexCapability::UnicodeEscape,
                    span(slash, next),
                    valid,
                    support,
                );
                (next, true)
            }
            b'u' => {
                let (next, valid, braced) = self.consume_unicode_escape(one_end, end);
                if valid
                    && braced
                    && self.profile.dialect().uses_ecmascript_literal_semantics()
                    && !self.unicode_semantics
                {
                    self.push_capability(
                        RegexCapability::UnicodeEscape,
                        span(slash, next),
                        Some(uncertain_support(
                            self.profile
                                .capability_support(RegexCapability::UnicodeEscape),
                        )),
                    );
                } else {
                    let configured = self
                        .profile
                        .capability_support(RegexCapability::UnicodeEscape);
                    let support = match self.profile.dialect() {
                        RegexDialect::EcmaScript if braced && !self.unicode_semantics => {
                            Some(uncertain_support(configured))
                        }
                        RegexDialect::Rust => None,
                        RegexDialect::Re2 | RegexDialect::Go | RegexDialect::WebKit => {
                            Some(uncertain_support(configured))
                        }
                        RegexDialect::EcmaScript | RegexDialect::Opaque => None,
                    };
                    self.push_escape_capability(
                        RegexCapability::UnicodeEscape,
                        span(slash, next),
                        valid,
                        support,
                    );
                }
                (next, true)
            }
            b'U' if !self.profile.dialect().uses_ecmascript_literal_semantics() => {
                let (next, valid) = consume_fixed_code_point(self.input, one_end, end, 8);
                let support = match self.profile.dialect() {
                    RegexDialect::Rust => None,
                    _ => Some(uncertain_support(
                        self.profile
                            .capability_support(RegexCapability::UnicodeEscape),
                    )),
                };
                self.push_escape_capability(
                    RegexCapability::UnicodeEscape,
                    span(slash, next),
                    valid,
                    support,
                );
                (next, true)
            }
            b'p' | b'P' if bytes.get(one_end) == Some(&b'{') => {
                let property_semantics =
                    !self.profile.dialect().uses_ecmascript_literal_semantics()
                        || self.unicode_semantics;
                if !property_semantics {
                    self.push_identity_escape(slash, one_end);
                    return (one_end, true);
                }
                let start = one_end + 1;
                if let Some(relative_end) = self.input[start..end].find('}') {
                    let close = start + relative_end;
                    let property = &self.input[start..close];
                    if !valid_unicode_property_name(property) {
                        self.structural_issue(
                            RegexIssueKind::UnsupportedEscape,
                            span(slash, close + 1),
                            "malformed Unicode property escape",
                        );
                    } else {
                        self.push_capability(
                            RegexCapability::UnicodePropertyEscape,
                            span(slash, close + 1),
                            Some(uncertain_support(
                                self.profile
                                    .capability_support(RegexCapability::UnicodePropertyEscape),
                            )),
                        );
                    }
                    (close + 1, true)
                } else {
                    self.push_escape_capability(
                        RegexCapability::UnicodePropertyEscape,
                        span(slash, end),
                        false,
                        None,
                    );
                    (end, true)
                }
            }
            b'c' => {
                if one_end < end && bytes[one_end].is_ascii_alphabetic() {
                    let configured = self
                        .profile
                        .capability_support(RegexCapability::UnicodeEscape);
                    let support = match self.profile.dialect() {
                        RegexDialect::Rust => CapabilitySupport::Unsupported,
                        RegexDialect::Re2 | RegexDialect::Go => uncertain_support(configured),
                        RegexDialect::EcmaScript | RegexDialect::WebKit | RegexDialect::Opaque => {
                            configured
                        }
                    };
                    self.push_capability(
                        RegexCapability::UnicodeEscape,
                        span(slash, one_end + 1),
                        Some(support),
                    );
                    (one_end + 1, true)
                } else {
                    self.structural_issue(
                        RegexIssueKind::UnsupportedEscape,
                        span(slash, one_end),
                        "control escape requires an ASCII letter",
                    );
                    (one_end, true)
                }
            }
            b'-' if in_class => (one_end, true),
            _ if is_escaped_syntax_character(character) => (one_end, true),
            _ => {
                self.push_identity_escape(slash, one_end);
                (one_end, true)
            }
        }
    }

    fn push_identity_escape(&mut self, slash: usize, end: usize) {
        let configured = self
            .profile
            .capability_support(RegexCapability::IdentityEscape);
        let support = if self.profile.dialect().uses_ecmascript_literal_semantics()
            && self.unicode_semantics
        {
            CapabilitySupport::Unsupported
        } else if configured != CapabilitySupport::Unknown {
            configured
        } else {
            match self.profile.escape_policy() {
                RegexEscapePolicy::IdentityUnsupported => CapabilitySupport::Unsupported,
                RegexEscapePolicy::IdentityAllowed => CapabilitySupport::Supported,
                RegexEscapePolicy::Unknown => CapabilitySupport::Unknown,
            }
        };
        self.push_capability(
            RegexCapability::IdentityEscape,
            span(slash, end),
            Some(support),
        );
    }

    fn consume_decimal_escape(&self, start: usize, end: usize) -> usize {
        let bytes = self.input.as_bytes();
        let mut cursor = start + 1;
        while cursor < end && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        cursor
    }

    fn consume_unicode_escape(&self, after_u: usize, end: usize) -> (usize, bool, bool) {
        let bytes = self.input.as_bytes();
        if bytes.get(after_u) == Some(&b'{') {
            let (next, valid) = consume_braced_code_point(self.input, after_u, end);
            (next, valid, true)
        } else {
            let (next, valid) = consume_fixed_code_point(self.input, after_u, end, 4);
            (next, valid, false)
        }
    }

    fn push_escape_capability(
        &mut self,
        capability: RegexCapability,
        escape_span: RegexSpan,
        syntactically_valid: bool,
        support_override: Option<CapabilitySupport>,
    ) {
        if syntactically_valid {
            self.push_capability(capability, escape_span, support_override);
        } else {
            self.structural_issue(
                RegexIssueKind::UnsupportedEscape,
                escape_span,
                format!("malformed {}", capability.name()),
            );
        }
    }

    fn scan_simple_quantifier(
        &mut self,
        index: usize,
        end: usize,
        kind: RegexQuantifierKind,
        had_atom: bool,
        quantifiable: &mut bool,
    ) {
        let mut quantifier_end = index + 1;
        let lazy = self.input.as_bytes().get(quantifier_end) == Some(&b'?') && quantifier_end < end;
        if lazy {
            quantifier_end += 1;
        }
        let (minimum, maximum) = match kind {
            RegexQuantifierKind::ZeroOrMore => (0, None),
            RegexQuantifierKind::OneOrMore => (1, None),
            RegexQuantifierKind::Optional => (0, Some(1)),
            RegexQuantifierKind::Exact
            | RegexQuantifierKind::AtLeast
            | RegexQuantifierKind::Range
            | RegexQuantifierKind::Ambiguous => unreachable!("non-simple quantifier kind"),
        };
        self.push_quantifier(RegexQuantifier {
            kind,
            span: span(index, quantifier_end),
            minimum: Some(minimum),
            maximum,
            lazy,
        });
        if !had_atom {
            self.structural_issue(
                RegexIssueKind::MalformedQuantifier,
                span(index, quantifier_end),
                "quantifier has no preceding repeatable atom",
            );
        }
        *quantifiable = false;
    }

    fn quantifier_end(&self, index: usize, end: usize) -> usize {
        let next = index + 1;
        if next < end && self.input.as_bytes()[next] == b'?' {
            next + 1
        } else {
            next
        }
    }

    fn scan_brace_quantifier(
        &mut self,
        opening: usize,
        end: usize,
        had_atom: bool,
        quantifiable: &mut bool,
    ) -> usize {
        let bytes = self.input.as_bytes();
        let policy = self.effective_brace_quantifier_policy();
        let first = bytes.get(opening + 1).copied();
        let candidate = first.is_some_and(|byte| byte.is_ascii_digit() || byte == b',');
        if !candidate && policy == RegexBraceQuantifierPolicy::LegacyLiteral {
            return opening + 1;
        }
        let Some(relative_close) = self.input[opening + 1..end].find('}') else {
            if candidate || policy != RegexBraceQuantifierPolicy::LegacyLiteral {
                self.classify_unrecognized_brace(
                    opening,
                    end,
                    had_atom,
                    RegexIssueKind::MalformedQuantifier,
                    "incomplete brace quantifier has profile-dependent syntax",
                );
                return end;
            }
            return opening + 1;
        };
        let close = opening + 1 + relative_close;
        let body = &self.input[opening + 1..close];
        if body.is_empty() || body.starts_with(',') {
            self.classify_unrecognized_brace(
                opening,
                close + 1,
                had_atom,
                RegexIssueKind::AmbiguousQuantifier,
                "ambiguous brace text has profile-dependent literal or quantifier syntax",
            );
            return close + 1;
        }
        if !body.as_bytes()[0].is_ascii_digit() {
            if policy != RegexBraceQuantifierPolicy::LegacyLiteral {
                self.classify_unrecognized_brace(
                    opening,
                    close + 1,
                    had_atom,
                    RegexIssueKind::MalformedQuantifier,
                    "brace text is not a valid strict quantifier",
                );
                return close + 1;
            }
            return opening + 1;
        }
        let Some(parsed) = parse_counted_quantifier(body) else {
            self.classify_unrecognized_brace(
                opening,
                close + 1,
                had_atom,
                RegexIssueKind::MalformedQuantifier,
                "brace quantifier is malformed or has profile-dependent literal syntax",
            );
            return close + 1;
        };
        if parsed.minimum_is_greater_than_maximum() {
            self.structural_issue(
                RegexIssueKind::MalformedQuantifier,
                span(opening, close + 1),
                "quantifier maximum is smaller than its minimum",
            );
            return close + 1;
        }
        let mut quantifier_end = close + 1;
        let lazy = bytes.get(quantifier_end) == Some(&b'?') && quantifier_end < end;
        if lazy {
            quantifier_end += 1;
        }
        self.push_quantifier(RegexQuantifier {
            kind: parsed.kind,
            span: span(opening, quantifier_end),
            minimum: Some(parsed.minimum),
            maximum: parsed.maximum,
            lazy,
        });
        self.push_capability(
            RegexCapability::CountedRepetition,
            span(opening, quantifier_end),
            None,
        );
        if !had_atom {
            self.structural_issue(
                RegexIssueKind::MalformedQuantifier,
                span(opening, quantifier_end),
                "counted quantifier has no preceding repeatable atom",
            );
        }
        *quantifiable = false;
        quantifier_end
    }

    fn classify_unrecognized_brace(
        &mut self,
        start: usize,
        end: usize,
        had_atom: bool,
        issue_kind: RegexIssueKind,
        message: &'static str,
    ) {
        self.push_quantifier(RegexQuantifier {
            kind: RegexQuantifierKind::Ambiguous,
            span: span(start, end),
            minimum: None,
            maximum: None,
            lazy: false,
        });
        let policy = self.effective_brace_quantifier_policy();
        match policy {
            RegexBraceQuantifierPolicy::Strict => {
                self.push_issue(RegexIssue {
                    kind: issue_kind,
                    severity: RegexIssueSeverity::Error,
                    span: span(start, end),
                    message: message.to_owned(),
                    capability: Some(RegexCapability::AmbiguousBraceQuantifier),
                    support: Some(CapabilitySupport::Unsupported),
                });
                let order = self.capability_order;
                self.capability_order += 1;
                self.capabilities.push((
                    order,
                    RegexCapabilityUse {
                        capability: RegexCapability::AmbiguousBraceQuantifier,
                        support: CapabilitySupport::Unsupported,
                        span: span(start, end),
                    },
                ));
            }
            RegexBraceQuantifierPolicy::LegacyLiteral => {
                let order = self.capability_order;
                self.capability_order += 1;
                self.capabilities.push((
                    order,
                    RegexCapabilityUse {
                        capability: RegexCapability::AmbiguousBraceQuantifier,
                        support: CapabilitySupport::NotApplicable,
                        span: span(start, end),
                    },
                ));
            }
            RegexBraceQuantifierPolicy::Unknown => {
                self.push_issue(RegexIssue {
                    kind: issue_kind,
                    severity: RegexIssueSeverity::Warning,
                    span: span(start, end),
                    message: message.to_owned(),
                    capability: Some(RegexCapability::AmbiguousBraceQuantifier),
                    support: Some(CapabilitySupport::Unknown),
                });
                let order = self.capability_order;
                self.capability_order += 1;
                self.capabilities.push((
                    order,
                    RegexCapabilityUse {
                        capability: RegexCapability::AmbiguousBraceQuantifier,
                        support: CapabilitySupport::Unknown,
                        span: span(start, end),
                    },
                ));
            }
        }

        if !had_atom && policy == RegexBraceQuantifierPolicy::Strict {
            self.structural_issue(
                RegexIssueKind::MalformedQuantifier,
                span(start, end),
                "ambiguous brace quantifier has no preceding atom",
            );
        }
    }

    fn effective_brace_quantifier_policy(&self) -> RegexBraceQuantifierPolicy {
        if self.profile.dialect().uses_ecmascript_literal_semantics() && self.unicode_semantics {
            RegexBraceQuantifierPolicy::Strict
        } else {
            self.profile.brace_quantifier_policy()
        }
    }

    fn scan_replacement(&mut self, replacement: RegexSpan) {
        let bytes = self.input.as_bytes();
        let mut index = replacement.start();
        let is_ecmascript = self.profile.dialect().uses_ecmascript_literal_semantics();
        while index < replacement.end() {
            if bytes[index] == b'\\' {
                if !is_ecmascript
                    && bytes.get(index + 1) == Some(&b'$')
                    && bytes.get(index + 2).is_some_and(u8::is_ascii_digit)
                {
                    index += 1;
                    continue;
                }
                index += 1;
                if index < replacement.end() {
                    index += char_width(self.input, index);
                }
                continue;
            }
            if bytes[index] != b'$' {
                index += char_width(self.input, index);
                continue;
            }
            let Some(next) = bytes.get(index + 1).copied() else {
                break;
            };
            match next {
                b'$' => {
                    self.push_capability(
                        RegexCapability::ReplacementCapture,
                        span(index, index + 2),
                        Some(CapabilitySupport::NotApplicable),
                    );
                    index += 2;
                }
                b'&' | b'`' | b'\'' => {
                    self.push_capability(
                        RegexCapability::ReplacementSpecialCapture,
                        span(index, index + 2),
                        None,
                    );
                    index += 2;
                }
                b'0'..=b'9' => {
                    let first_end = index + 2;
                    let first = usize::from(next - b'0');
                    let two_digit_end = (first_end < replacement.end()
                        && bytes[first_end].is_ascii_digit())
                    .then_some(first_end + 1);
                    let (capture_end, active) = if is_ecmascript {
                        if let Some(two_digit_end) = two_digit_end {
                            let two_digit = first
                                .saturating_mul(10)
                                .saturating_add(usize::from(bytes[first_end] - b'0'));
                            if two_digit > 0 && two_digit <= self.capture_count {
                                (two_digit_end, true)
                            } else if first > 0 && first <= self.capture_count {
                                (first_end, true)
                            } else {
                                (two_digit_end, false)
                            }
                        } else {
                            (first_end, first > 0 && first <= self.capture_count)
                        }
                    } else {
                        (two_digit_end.unwrap_or(first_end), true)
                    };
                    let capability = if !is_ecmascript && first == 0 {
                        RegexCapability::ReplacementSpecialCapture
                    } else if capture_end - index > 2 {
                        RegexCapability::ReplacementMultiDigitCapture
                    } else {
                        RegexCapability::ReplacementCapture
                    };
                    self.push_capability(
                        capability,
                        span(index, capture_end),
                        if active {
                            None
                        } else {
                            Some(CapabilitySupport::NotApplicable)
                        },
                    );
                    index = capture_end;
                }
                b'<' => {
                    let name_start = index + 2;
                    let Some(relative_end) = bytes[name_start..replacement.end()]
                        .iter()
                        .position(|byte| *byte == b'>')
                    else {
                        index += 1;
                        continue;
                    };
                    let name_end = name_start + relative_end;
                    let capture_end = name_end + 1;
                    let support = if is_ecmascript {
                        let name = &self.input[name_start..name_end];
                        if self.named_captures.contains_key(name) {
                            None
                        } else if self.uncertain_capture_name {
                            Some(CapabilitySupport::Unknown)
                        } else {
                            Some(CapabilitySupport::NotApplicable)
                        }
                    } else {
                        None
                    };
                    self.push_capability(
                        RegexCapability::ReplacementNamedCapture,
                        span(index, capture_end),
                        support,
                    );
                    index = capture_end;
                }
                b'{' => {
                    let name_start = index + 2;
                    let capture_end = bytes[name_start..replacement.end()]
                        .iter()
                        .position(|byte| *byte == b'}')
                        .map_or(index + 1, |relative| name_start + relative + 1);
                    self.push_capability(
                        RegexCapability::ReplacementCapture,
                        span(index, capture_end),
                        is_ecmascript.then_some(CapabilitySupport::NotApplicable),
                    );
                    index = capture_end;
                }
                _ => {
                    if !is_ecmascript {
                        index += 1;
                    } else {
                        index += char_width(self.input, index);
                    }
                }
            }
        }
    }
}

fn group_name_validity(
    name: &str,
    dialect: RegexDialect,
    style: RegexNamedGroupStyle,
) -> GroupNameValidity {
    if name.contains('\\') {
        return GroupNameValidity::Unknown;
    }
    if !name.is_ascii() {
        return GroupNameValidity::Unknown;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return GroupNameValidity::Invalid;
    };
    let ecmascript_name = matches!(dialect, RegexDialect::EcmaScript | RegexDialect::WebKit)
        && style == RegexNamedGroupStyle::EcmaScript;
    let first_valid = first == '_' || first.is_alphabetic() || ecmascript_name && first == '$';
    let rest_valid = chars.all(|character| {
        character == '_' || character.is_alphanumeric() || ecmascript_name && character == '$'
    });
    if first_valid && rest_valid {
        GroupNameValidity::Valid
    } else {
        GroupNameValidity::Invalid
    }
}

fn class_escape_end(input: &str, slash: usize, end: usize) -> usize {
    let Some(escaped) = input
        .get(slash + 1..end)
        .and_then(|source| source.chars().next())
    else {
        return end;
    };
    let after_escaped = slash + 1 + escaped.len_utf8();
    let bytes = input.as_bytes();
    match escaped {
        'x' if bytes.get(after_escaped) == Some(&b'{') => {
            consume_braced_code_point(input, after_escaped, end).0
        }
        'x' => consume_fixed_hex(input, after_escaped, end, 2).0,
        'u' if bytes.get(after_escaped) == Some(&b'{') => input[after_escaped + 1..end]
            .find('}')
            .map_or(end, |relative| after_escaped + relative + 2),
        'u' => consume_fixed_hex(input, after_escaped, end, 4).0,
        'U' => consume_fixed_hex(input, after_escaped, end, 8).0,
        'p' | 'P' if bytes.get(after_escaped) == Some(&b'{') => input[after_escaped + 1..end]
            .find('}')
            .map_or(end, |relative| after_escaped + relative + 2),
        'k' if bytes.get(after_escaped) == Some(&b'<') => input[after_escaped + 1..end]
            .find('>')
            .map_or(end, |relative| after_escaped + relative + 2),
        '0'..='9' => {
            let mut cursor = after_escaped;
            while cursor < end && bytes[cursor].is_ascii_digit() {
                cursor += 1;
            }
            cursor
        }
        _ => after_escaped,
    }
}

fn valid_unicode_property_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('=').count() <= 2
        && name.split('=').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

fn uncertain_support(support: CapabilitySupport) -> CapabilitySupport {
    if support == CapabilitySupport::Unsupported {
        support
    } else {
        CapabilitySupport::Unknown
    }
}

fn is_escaped_syntax_character(character: char) -> bool {
    matches!(
        character,
        '^' | '$' | '\\' | '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '/'
    )
}

fn consume_fixed_hex(input: &str, start: usize, end: usize, count: usize) -> (usize, bool) {
    let mut cursor = start;
    let mut valid = true;
    let mut consumed = 0_usize;
    while cursor < end && consumed < count {
        let Some(character) = input
            .get(cursor..end)
            .and_then(|source| source.chars().next())
        else {
            break;
        };
        valid &= character.is_ascii_hexdigit();
        cursor += character.len_utf8();
        consumed += 1;
    }
    (cursor, valid && consumed == count)
}

fn consume_hex_code_point(
    input: &str,
    start: usize,
    end: usize,
    fixed_digits: usize,
) -> (usize, bool, bool) {
    if input.as_bytes().get(start) == Some(&b'{') {
        let (next, valid) = consume_braced_code_point(input, start, end);
        (next, valid, true)
    } else {
        let (next, valid) = consume_fixed_code_point(input, start, end, fixed_digits);
        (next, valid, false)
    }
}

fn consume_fixed_code_point(input: &str, start: usize, end: usize, count: usize) -> (usize, bool) {
    let (next, valid_digits) = consume_fixed_hex(input, start, end, count);
    let valid_value = valid_digits
        && u32::from_str_radix(&input[start..next], 16).is_ok_and(is_unicode_scalar_value);
    (next, valid_value)
}

fn consume_braced_code_point(input: &str, opening: usize, end: usize) -> (usize, bool) {
    let start = opening + 1;
    let Some(relative) = input[start..end].find('}') else {
        return (end, false);
    };
    let close = start + relative;
    let digits = &input[start..close];
    let valid = (1..=6).contains(&digits.len())
        && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        && u32::from_str_radix(digits, 16).is_ok_and(is_unicode_scalar_value);
    (close + 1, valid)
}

const fn is_unicode_scalar_value(value: u32) -> bool {
    value <= 0x10_ffff && (value < 0xd800 || value > 0xdfff)
}

struct ParsedCountedQuantifier {
    kind: RegexQuantifierKind,
    minimum: usize,
    maximum: Option<usize>,
}

impl ParsedCountedQuantifier {
    const fn minimum_is_greater_than_maximum(&self) -> bool {
        match self.maximum {
            Some(maximum) => self.minimum > maximum,
            None => false,
        }
    }
}

fn parse_counted_quantifier(body: &str) -> Option<ParsedCountedQuantifier> {
    let bytes = body.as_bytes();
    let first_comma = bytes.iter().position(|byte| *byte == b',');
    match first_comma {
        None => {
            if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let minimum = body.parse().ok()?;
            Some(ParsedCountedQuantifier {
                kind: RegexQuantifierKind::Exact,
                minimum,
                maximum: Some(minimum),
            })
        }
        Some(comma) => {
            if comma == 0
                || !bytes[..comma].iter().all(u8::is_ascii_digit)
                || bytes[comma + 1..].iter().any(|byte| !byte.is_ascii_digit())
            {
                return None;
            }
            let minimum = body[..comma].parse().ok()?;
            if comma + 1 == body.len() {
                Some(ParsedCountedQuantifier {
                    kind: RegexQuantifierKind::AtLeast,
                    minimum,
                    maximum: None,
                })
            } else {
                Some(ParsedCountedQuantifier {
                    kind: RegexQuantifierKind::Range,
                    minimum,
                    maximum: Some(body[comma + 1..].parse().ok()?),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy(input: &str) -> RegexAnalysis {
        analyze_regex(
            input,
            RegexContext::NetworkPattern,
            RegexProfile::ecmascript_legacy(),
        )
    }

    #[test]
    fn tracks_source_ordered_structural_issues() {
        let analysis = legacy(r"/)(abc/");
        assert!(!analysis.is_supported());
        let starts: Vec<_> = analysis
            .issues()
            .iter()
            .map(|issue| issue.span().start())
            .collect();
        assert_eq!(starts, [1, 2]);
        assert_eq!(
            analysis.issues()[0].kind(),
            RegexIssueKind::UnexpectedClosingGroup
        );
        assert_eq!(analysis.issues()[1].kind(), RegexIssueKind::UnclosedGroup);
    }

    #[test]
    fn resolves_ambiguous_braces_by_profile() {
        let strict = analyze_regex(
            "/a{,}/",
            RegexContext::NetworkPattern,
            RegexProfile::ecmascript_unicode(),
        );
        let loose = legacy("/a{,}/");
        assert!(!strict.is_supported());
        assert!(loose.is_supported());
        assert_eq!(
            strict.quantifiers()[0].kind(),
            RegexQuantifierKind::Ambiguous
        );
        assert_eq!(
            loose.quantifiers()[0].kind(),
            RegexQuantifierKind::Ambiguous
        );
    }

    #[test]
    fn keeps_replacement_syntax_separate() {
        let input = r"/a\/b/c\/d$1/gi";
        let analysis = analyze_regex(
            input,
            RegexContext::ReplaceValue,
            RegexProfile::ecmascript_legacy(),
        );
        assert_eq!(analysis.pattern_span(), Some(span(1, 5)));
        assert_eq!(analysis.replacement_span(), Some(span(6, 12)));
        assert_eq!(analysis.flags_span(), Some(span(13, 15)));
        assert_eq!(
            analysis
                .capabilities()
                .iter()
                .filter(|usage| usage.capability() == RegexCapability::ReplacementCapture)
                .count(),
            1
        );
        assert_eq!(
            analysis
                .capabilities()
                .iter()
                .find(|usage| usage.capability() == RegexCapability::ReplacementCapture)
                .expect("replacement capture token")
                .support(),
            CapabilitySupport::NotApplicable
        );
        assert!(
            analysis
                .capabilities()
                .iter()
                .all(|usage| usage.capability() != RegexCapability::NumericBackreference)
        );
    }

    #[test]
    fn extracts_only_from_selected_context() {
        assert!(!legacy("plain").is_present());
        assert!(
            !analyze_regex(
                "abc/foo/",
                RegexContext::DomainItem,
                RegexProfile::ecmascript_legacy(),
            )
            .is_present()
        );
        assert!(
            analyze_regex(
                "$.items./needle/i",
                RegexContext::JsonPathInline,
                RegexProfile::ecmascript_legacy(),
            )
            .is_present()
        );
        assert!(
            !analyze_regex(
                "url:https://example.test/x",
                RegexContext::JsonPathNeedle,
                RegexProfile::ecmascript_legacy(),
            )
            .is_present()
        );
    }

    #[test]
    fn extracts_only_audited_procedural_regex_arguments() {
        let input =
            r#".ad:unknown(/plain/):has-text(/a\/b/i):matches-attr(name=/x[/-]*/):href(/path/)"#;
        let arguments = procedural_regex_arguments(input);
        let values: Vec<_> = arguments
            .iter()
            .map(|argument| &input[argument.start()..argument.end()])
            .collect();
        assert_eq!(values, [r"/a\/b/i", r"/x[/-]*/"]);
        assert!(
            procedural_regex_arguments(".ad:has-text(/abc)").is_empty(),
            "an unterminated slash may be plain pseudo text"
        );
    }

    #[test]
    fn public_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RegexContext>();
        assert_send_sync::<RegexProfile>();
        assert_send_sync::<RegexLiteral>();
        assert_send_sync::<RegexAnalysis>();
        assert_send_sync::<RegexIssue>();
        assert_send_sync::<RegexCapabilityUse>();
    }
}

//! Dependency-free parsing, generation, and analysis of filter-list
//! differential updates.
//!
//! [`DiffPath`] models the `Diff-Path` filename contract and retains optional
//! source facts. [`analyze_filter_list`] selects exactly zero or one metadata
//! comment from the shared AST; malformed selected values and duplicate
//! headers are typed failures.
//!
//! The admitted relative-reference policy is deliberately narrower than a
//! general URI parser:
//!
//! | Input class | Policy |
//! | --- | --- |
//! | ordinary ASCII path segments | allowed with letters, digits, `.`, `_`, `-`, and `~` |
//! | `./` and `../` segments | allowed |
//! | leading `/` root-relative path | allowed |
//! | protocol-relative `//host` | rejected |
//! | URI scheme or other `:` | rejected |
//! | backslash, percent escape, or query | rejected |
//! | Unicode, spaces, and control bytes | rejected |
//! | more than one `#` | rejected |
//!
//! Patch parsing is inspection-only: it preserves RCS operations, exact
//! payload line framing, ordered directive fields, and source facts. The
//! digest layer calculates and verifies exact caller-owned byte buffers from
//! typed directive expectations. Transport, URL joining, downloads, patch
//! generation from snapshots, and application are intentionally outside this
//! responsibility.

mod analysis;
mod digest;
mod model;
mod patch_generator;
mod patch_model;
mod patch_parser;
mod path;

pub use crate::errors::{
    DiffDigestError, DiffDigestErrorKind, DiffPatchGenerationError, DiffPatchGenerationErrorKind,
    DiffPatchParseError, DiffPatchParseErrorKind, DiffPathAnalysisError, DiffPathAnalysisErrorKind,
    DiffPathError, DiffPathErrorKind,
};
pub use analysis::{analyze_filter_list, analyze_filter_list_at};
pub use digest::{
    DiffDigest, DiffDigestComparison, DiffDigestExpectations, DiffDigestHexCase,
    DiffDigestVerification, calculate_diff_digest, parse_diff_digest_expectations,
    verify_diff_digests,
};
pub use model::{DiffPath, DiffPathAnalysis, DiffPathSource, DiffPathState, DiffResolution};
pub use patch_generator::{DiffPatchGenerateOptions, DiffPatchGenerator, RcsDiffGenerator};
pub use patch_model::{
    DiffBlock, DiffDigestAlgorithm, DiffDirective, DiffField, DiffFieldRecord, DiffInvalidRecord,
    DiffLineEnding, DiffPatch, DiffPatchAnalysis, DiffPatchSource, DiffPayloadLine, RcsEdit,
    RcsEditKind,
};
pub use patch_parser::{
    DiffPatchParseErrorHandler, DiffPatchParseMode, DiffPatchParseOptions, DiffPatchParser,
};
pub use path::DiffPathParser;

/// Strictly parses a standalone `Diff-Path` metadata value.
///
/// # Errors
///
/// Returns [`DiffPathError`] when the value violates the documented contract.
pub fn parse_diff_path(value: impl AsRef<str>) -> Result<DiffPath, DiffPathError> {
    DiffPathParser::parse(value)
}

/// Strictly parses a standalone value with absolute source offsets.
///
/// # Errors
///
/// Returns [`DiffPathError`] when syntax or the source offset is invalid.
pub fn parse_diff_path_at(
    value: impl AsRef<str>,
    base_offset: usize,
) -> Result<DiffPath, DiffPathError> {
    DiffPathParser::parse_at(value, base_offset)
}

/// Strictly parses a dependency-free differential patch.
///
/// # Errors
///
/// Returns [`DiffPatchParseError`] for malformed directives, operations, or
/// framing.
pub fn parse_diff_patch(input: impl AsRef<str>) -> Result<DiffPatch, DiffPatchParseError> {
    DiffPatchParser::parse(input)
}

/// Strictly parses a differential patch with absolute byte offsets.
///
/// # Errors
///
/// Returns [`DiffPatchParseError`] for malformed syntax or offset overflow.
pub fn parse_diff_patch_at(
    input: impl AsRef<str>,
    base_offset: usize,
) -> Result<DiffPatch, DiffPatchParseError> {
    DiffPatchParser::parse_at(input, base_offset)
}

/// Generates a canonical differential patch without applying it.
///
/// # Errors
///
/// Returns [`DiffPatchGenerationError`] for invalid or retained-invalid AST
/// values and admitted output-limit overflow.
pub fn generate_diff_patch(patch: &DiffPatch) -> Result<String, DiffPatchGenerationError> {
    DiffPatchGenerator::generate(patch)
}

/// Summarizes a parsed patch without applying edits or calculating digests.
#[must_use]
pub fn analyze_diff_patch(patch: &DiffPatch) -> DiffPatchAnalysis {
    patch.analysis()
}

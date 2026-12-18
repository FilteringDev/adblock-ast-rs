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
//! Patch parsing preserves RCS operations, exact payload line framing, ordered
//! directive fields, and source facts. The digest layer calculates and
//! verifies exact caller-owned byte buffers from typed directive expectations.
//! [`DiffPatchApplier`] transactionally applies parsed operations to byte
//! buffers while retaining base line endings and added payload framing.
//! [`DiffPatchGenerator::between`] uses a bounded portable line edit script,
//! then self-applies and exact-verifies every generated patch.
//! [`DiffUpdateProcessor`] composes these primitives as a synchronous
//! request/response state machine. It canonicalizes the admitted relative URL
//! references, emits immutable fetch plans, and owns only transaction state;
//! callers retain transport, process execution, and clock ownership.

mod analysis;
mod apply;
mod digest;
mod model;
mod patch_generator;
mod patch_model;
mod patch_parser;
mod path;
mod processor;
mod snapshot;
mod snapshot_analysis;
mod url;

pub use crate::errors::{
    DiffApplyDigestMismatch, DiffApplyError, DiffApplyErrorKind, DiffDigestError,
    DiffDigestErrorKind, DiffPatchGenerationError, DiffPatchGenerationErrorKind,
    DiffPatchParseError, DiffPatchParseErrorKind, DiffPathAnalysisError, DiffPathAnalysisErrorKind,
    DiffPathError, DiffPathErrorKind, DiffUpdateError, DiffUpdateErrorKind, DiffUpdateErrorSource,
    DiffUpdateTransportError, DiffUpdateTransportErrorKind,
};
pub use analysis::analyze_filter_list_at_with_policy;
pub use analysis::{analyze_filter_list, analyze_filter_list_at};
pub use apply::{AppliedDiff, DiffApplyResource, DiffPatchApplier, DiffPatchApplyOptions};
pub use digest::{
    DiffDigest, DiffDigestComparison, DiffDigestExpectations, DiffDigestHexCase,
    DiffDigestVerification, calculate_diff_digest, parse_diff_digest_expectations,
    verify_diff_digests,
};
pub use model::{
    DiffPath, DiffPathAnalysis, DiffPathSource, DiffPathState, DiffReferencePolicy, DiffResolution,
};
pub use patch_generator::{DiffPatchGenerator, RcsDiffGenerator};
pub use patch_model::{
    DiffBlock, DiffDigestAlgorithm, DiffDirective, DiffField, DiffFieldRecord, DiffInvalidRecord,
    DiffLineEnding, DiffPatch, DiffPatchAnalysis, DiffPatchSource, DiffPayloadLine, RcsEdit,
    RcsEditKind,
};
pub use patch_parser::{
    DiffPatchParseErrorHandler, DiffPatchParseMode, DiffPatchParseOptions, DiffPatchParser,
};
pub use path::DiffPathParser;
pub use processor::{
    DEFAULT_DIFF_UPDATE_CHAIN_LIMIT, DiffUpdateCompletionKind, DiffUpdateFailure,
    DiffUpdateFetchPlan, DiffUpdateFetchResponse, DiffUpdateOptions, DiffUpdateProcessor,
    DiffUpdateResource, DiffUpdateResult, DiffUpdateSchedule, DiffUpdateScheduleKind,
    DiffUpdateStep, MIN_DIFF_UPDATE_RETRY_SECONDS,
};
pub use snapshot::{DiffPatchDigestConfig, DiffPatchEqualPolicy, DiffPatchGenerateOptions};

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

/// Generates a bounded, exact-byte RCS patch from raw snapshots.
///
/// The SHA-1 digest policy is used by default. The returned AST is
/// self-applied and digest-verified before return.
///
/// # Errors
///
/// Returns [`DiffPatchGenerationError`] for limits, unrepresentable framing,
/// invalid names, or failed self-verification.
pub fn generate_diff_patch_between(
    source: impl AsRef<[u8]>,
    target: impl AsRef<[u8]>,
    name: Option<&str>,
) -> Result<DiffPatch, DiffPatchGenerationError> {
    DiffPatchGenerator::between(source, target, name)
}

/// Summarizes a parsed patch without applying edits or calculating digests.
#[must_use]
pub fn analyze_diff_patch(patch: &DiffPatch) -> DiffPatchAnalysis {
    patch.analysis()
}

/// Transactionally applies a sole unnamed or unsigned patch with default bounds.
///
/// # Errors
///
/// Returns [`DiffApplyError`] for invalid structure, coordinates, capacities,
/// or any advertised digest.
pub fn apply_diff_patch(
    base: impl AsRef<[u8]>,
    patch: &DiffPatch,
) -> Result<AppliedDiff, DiffApplyError> {
    DiffPatchApplier::apply(base, patch)
}

/// Transactionally applies one exact named patch block with default bounds.
///
/// # Errors
///
/// Returns [`DiffApplyError`] for no match, invalid batch names, structure,
/// coordinates, capacities, or any advertised digest.
pub fn apply_named_diff_patch(
    base: impl AsRef<[u8]>,
    patch: &DiffPatch,
    resource_name: &str,
) -> Result<AppliedDiff, DiffApplyError> {
    DiffPatchApplier::apply_named(base, patch, resource_name)
}

/// Atomically applies every installed resource that matches a patch block.
///
/// # Errors
///
/// Returns [`DiffApplyError`] with no owned results when the patch has invalid
/// structure, duplicate names, no match, or any matched candidate fails.
pub fn apply_diff_patch_batch(
    patch: &DiffPatch,
    resources: &[DiffApplyResource<'_>],
) -> Result<Vec<AppliedDiff>, DiffApplyError> {
    DiffPatchApplier::apply_batch(patch, resources)
}

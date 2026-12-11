use std::error::Error;
use std::fmt;
use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::converter::ConversionOptions;
use crate::nodes::SourceSpan;
use crate::parser::ParserOptions;
use crate::validator::ValidationOptions;

use super::framing::ESTIMATED_RULE_BYTES;

/// Concurrency and byte limits for streamed processing.
///
/// All limits are checked before input is read. A physical line may exceed
/// `max_chunk_bytes`, but not `max_line_bytes`; it is then processed as a
/// single-line chunk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ParallelOptions {
    /// Maximum chunk jobs active or waiting for source-order output.
    pub max_tasks: usize,
    /// Preferred maximum bytes in a multi-line chunk.
    pub max_chunk_bytes: usize,
    /// Maximum source bytes in one physical line, including its terminator.
    pub max_line_bytes: usize,
    /// Aggregate reservation budget for jobs and the coordinator.
    pub max_in_flight_bytes: usize,
    /// Maximum retained tolerant diagnostics per worker and final report.
    pub max_diagnostics: usize,
    /// Maximum owned fixed-plus-message bytes retained for diagnostics.
    pub max_diagnostic_bytes: usize,
}

impl Default for ParallelOptions {
    fn default() -> Self {
        Self {
            max_tasks: 4,
            max_chunk_bytes: 64 * 1024,
            max_line_bytes: 1024 * 1024,
            max_in_flight_bytes: 32 * 1024 * 1024,
            max_diagnostics: 256,
            max_diagnostic_bytes: 64 * 1024,
        }
    }
}

impl ParallelOptions {
    /// Validates this configuration without touching a reader or writer.
    ///
    /// # Errors
    ///
    /// Returns [`PipelineErrorKind::InvalidConfiguration`] for zero values,
    /// arithmetic overflow, semaphore overflow, or a budget too small to
    /// contain the configured coordinator and workers.
    pub fn checked(&self) -> Result<&Self, PipelineError> {
        if self.max_tasks == 0
            || self.max_chunk_bytes == 0
            || self.max_line_bytes == 0
            || self.max_in_flight_bytes == 0
            || self.max_diagnostics == 0
            || self.max_diagnostic_bytes == 0
        {
            return Err(config_error("parallel limits must be nonzero"));
        }
        let per_job = self
            .reservation_bytes()
            .ok_or_else(|| config_error("parallel reservation arithmetic overflowed"))?;
        let reservations = self
            .max_tasks
            .checked_add(1)
            .ok_or_else(|| config_error("worker-count arithmetic overflowed"))?;
        let required = per_job
            .checked_mul(reservations)
            .ok_or_else(|| config_error("aggregate reservation arithmetic overflowed"))?;
        if required > self.max_in_flight_bytes {
            return Err(config_error(format!(
                "max_in_flight_bytes must be at least {required} for the configured workers"
            )));
        }
        if self.max_tasks > Semaphore::MAX_PERMITS {
            return Err(config_error("max_tasks exceeds Tokio semaphore capacity"));
        }
        if self.max_diagnostic_bytes < std::mem::size_of::<PipelineDiagnostic>() {
            return Err(config_error(
                "max_diagnostic_bytes cannot retain one diagnostic entry",
            ));
        }
        if self
            .reservation_bytes()
            .is_none_or(|bytes| bytes < 2 * ESTIMATED_RULE_BYTES)
        {
            return Err(config_error(
                "aggregate reservation is too small for a source and terminal AST rule",
            ));
        }
        Ok(self)
    }

    fn bound(&self) -> usize {
        self.max_chunk_bytes.max(self.max_line_bytes)
    }

    pub(super) fn reservation_bytes(&self) -> Option<usize> {
        self.bound()
            .checked_mul(6)?
            .checked_add(self.max_diagnostic_bytes)
    }

    pub(super) fn output_limit(&self) -> Option<usize> {
        self.bound().checked_mul(2)
    }
}

/// Selects strict source-order failure or tolerant diagnostic retention.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum PipelineFailurePolicy {
    /// Stop at the first source-order parse, conversion, validation, or
    /// generation failure.
    #[default]
    Strict,
    /// Retain generator-valid original input where safe and continue.
    Tolerant,
}

/// Parser and optional conversion/validation configuration for the pipeline.
///
/// `failure_policy` is authoritative: parser mode is copied from the policy.
/// Validation, when present, is applied to the final converted output.
#[derive(Clone, Debug)]
pub struct PipelineOptions {
    /// Bounded parallelism and byte accounting.
    pub parallel: ParallelOptions,
    /// Rule parser behavior other than its mode.
    pub parser: ParserOptions,
    /// Optional target conversion stage.
    pub conversion: Option<ConversionOptions>,
    /// Optional concrete compatibility validation stage.
    pub validation: Option<ValidationOptions>,
    /// Strict or tolerant processing policy.
    pub failure_policy: PipelineFailurePolicy,
}

impl Default for PipelineOptions {
    fn default() -> Self {
        Self {
            parallel: ParallelOptions::default(),
            parser: ParserOptions::default(),
            conversion: None,
            validation: None,
            failure_policy: PipelineFailurePolicy::Strict,
        }
    }
}

impl PipelineOptions {
    /// Validates all stage options before input is read or output is written.
    ///
    /// # Errors
    ///
    /// Returns [`PipelineErrorKind::InvalidConfiguration`] for invalid
    /// limits, trust combinations, or conversion/validation target conflicts.
    pub fn checked(&self) -> Result<(), PipelineError> {
        self.parallel.checked()?;
        if let Some(options) = self.conversion.as_ref()
            && options.jsonpath_assignment_allowed
            && (!options.filter_list_trusted || !options.trusted_resource_eligible)
        {
            return Err(config_error(
                "JSONPath conversion permission requires trusted filter-list and trusted-resource eligibility",
            ));
        }
        if let Some(options) = self.validation.as_ref()
            && options.jsonpath_assignment_allowed
            && (!options.filter_list_trusted || !options.trusted_resource_eligible)
        {
            return Err(config_error(
                "JSONPath assignment permission requires trusted filter-list and trusted-resource eligibility",
            ));
        }
        if let (Some(conversion), Some(validation)) =
            (self.conversion.as_ref(), self.validation.as_ref())
            && (conversion.target != validation.platform
                || conversion.platform != validation.target
                || (!conversion.platform.is_built_in()
                    && !Arc::ptr_eq(&conversion.registry, &validation.registry)))
        {
            return Err(config_error(
                "conversion target and validation platform must match",
            ));
        }
        Ok(())
    }
}

/// Machine-readable pipeline failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PipelineErrorKind {
    /// A byte, concurrency, stage, or trust configuration is invalid.
    InvalidConfiguration,
    /// Source bytes were not valid UTF-8.
    InvalidUtf8,
    /// One physical source line exceeded `max_line_bytes`.
    LineTooLarge,
    /// The asynchronous reader failed.
    Read,
    /// The asynchronous writer failed.
    Write,
    /// A blocking worker panicked.
    WorkerPanic,
    /// A strict processing stage failed.
    Processing,
    /// Explicit cancellation was requested.
    Cancellation,
}

/// The stage that produced a processing diagnostic.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PipelineStage {
    /// Syntactic parsing.
    Parse,
    /// Optional semantic conversion.
    Convert,
    /// Optional compatibility validation.
    Validate,
    /// Final AST generation.
    Generate,
}

/// Typed, location-aware pipeline failure.
#[derive(Debug)]
pub struct PipelineError {
    pub(super) kind: PipelineErrorKind,
    pub(super) message: String,
    pub(super) stage: Option<PipelineStage>,
    pub(super) span: Option<SourceSpan>,
    pub(super) source_offset: usize,
    pub(super) sequence: usize,
    pub(super) chunk_index: usize,
    pub(super) rule_index: usize,
    pub(super) source: Option<Box<dyn Error + Send + Sync>>,
}

pub(super) const NO_POSITION: usize = usize::MAX;

impl PipelineError {
    /// Returns the machine-readable classification.
    #[must_use]
    pub const fn kind(&self) -> PipelineErrorKind {
        self.kind
    }

    /// Returns the human-readable message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the failing processing stage, when applicable.
    #[must_use]
    pub const fn stage(&self) -> Option<PipelineStage> {
        self.stage
    }

    /// Returns the narrow AST/source span, when available.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    /// Returns the first relevant global source byte offset.
    #[must_use]
    pub const fn source_offset(&self) -> Option<usize> {
        if self.source_offset == NO_POSITION {
            None
        } else {
            Some(self.source_offset)
        }
    }

    /// Returns the source-ordered chunk sequence.
    #[must_use]
    pub const fn sequence(&self) -> Option<usize> {
        if self.sequence == NO_POSITION {
            None
        } else {
            Some(self.sequence)
        }
    }

    /// Returns the zero-based worker chunk index.
    #[must_use]
    pub const fn chunk_index(&self) -> Option<usize> {
        if self.chunk_index == NO_POSITION {
            None
        } else {
            Some(self.chunk_index)
        }
    }

    /// Returns the rule position within the source chunk.
    #[must_use]
    pub const fn rule_index(&self) -> Option<usize> {
        if self.rule_index == NO_POSITION {
            None
        } else {
            Some(self.rule_index)
        }
    }

    pub(super) fn at_chunk(mut self, chunk_index: usize, source_offset: usize) -> Self {
        self.sequence = chunk_index;
        self.chunk_index = chunk_index;
        if self.source_offset == NO_POSITION {
            self.source_offset = source_offset;
        }
        self
    }
}

impl fmt::Display for PipelineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)?;
        if let Some(offset) = self.source_offset() {
            write!(formatter, " (source byte {offset})")?;
        }
        if let Some(sequence) = self.sequence() {
            write!(formatter, " (sequence {sequence})")?;
        }
        Ok(())
    }
}

impl Error for PipelineError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn Error + 'static))
    }
}

/// Machine-readable class of a retained tolerant diagnostic.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PipelineDiagnosticKind {
    /// Parsing retained an invalid rule.
    Parse,
    /// Conversion failed for one source rule.
    Conversion,
    /// Validation rejected a candidate output.
    Validation,
    /// Validation emitted a non-fatal warning.
    Warning,
    /// Generation failed for a candidate output.
    Generation,
}

/// An owned tolerant diagnostic in source order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipelineDiagnostic {
    /// Global source byte offset of the affected rule.
    pub source_offset: usize,
    /// Source-ordered chunk sequence.
    pub sequence: usize,
    /// Zero-based chunk index.
    pub chunk_index: usize,
    /// Zero-based rule position within the chunk.
    pub rule_index: usize,
    /// Processing stage.
    pub stage: PipelineStage,
    /// Diagnostic classification.
    pub kind: PipelineDiagnosticKind,
    /// Owned diagnostic message.
    pub message: String,
    /// Narrow source range, when retained by the stage.
    pub span: Option<SourceSpan>,
}

/// Summary returned after all output has been written successfully.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipelineReport {
    /// Physical source bytes accepted from the reader.
    pub input_bytes: usize,
    /// Generated bytes written to the writer.
    pub output_bytes: usize,
    /// Number of worker chunks, including a final logical empty source rule.
    pub chunks: usize,
    /// Number of parser input rules.
    pub input_rules: usize,
    /// Number of generated output rules.
    pub output_rules: usize,
    /// Non-fatal validation warnings.
    pub warnings: usize,
    /// Additional rules produced by one-to-many conversion.
    pub conversion_expansion: usize,
    /// Tolerant diagnostics in source order.
    pub diagnostics: Vec<PipelineDiagnostic>,
    /// Diagnostics omitted because the configured retained budget was full.
    pub truncated_diagnostics: usize,
}

impl PipelineReport {
    pub(super) fn empty(options: &ParallelOptions) -> Self {
        let diagnostic_capacity = options
            .max_diagnostics
            .min(options.max_diagnostic_bytes / std::mem::size_of::<PipelineDiagnostic>());
        Self {
            input_bytes: 0,
            output_bytes: 0,
            chunks: 0,
            input_rules: 0,
            output_rules: 0,
            warnings: 0,
            conversion_expansion: 0,
            diagnostics: Vec::with_capacity(diagnostic_capacity),
            truncated_diagnostics: 0,
        }
    }
}

pub(super) fn config_error(message: impl Into<String>) -> PipelineError {
    PipelineError {
        kind: PipelineErrorKind::InvalidConfiguration,
        message: message.into(),
        stage: None,
        span: None,
        source_offset: NO_POSITION,
        sequence: NO_POSITION,
        chunk_index: NO_POSITION,
        rule_index: NO_POSITION,
        source: None,
    }
}

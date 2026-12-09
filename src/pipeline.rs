//! Bounded asynchronous filter-list processing.
//!
//! [`process_filter_list`] incrementally frames UTF-8 input, runs chunk-sized
//! parser/converter/validator/generator jobs on Tokio's blocking pool, and
//! writes completed jobs strictly in source order. The reader and writer stay
//! owned by the coordinator; the function never detaches a writer task.
//!
//! Memory accounting is intentionally conservative. One job reservation is
//! six times the larger of the configured chunk and line limits plus the
//! configured diagnostic byte budget. The source reserve covers a pending
//! line, chunk input, parsed/conversion working copies, and generated output;
//! source structure and line count are preflighted against that reserve.
//! A coordinator diagnostic reservation is admitted in addition to the
//! configured workers. Generated output is appended incrementally and rejected
//! before crossing twice the source bound. Tolerant diagnostics are truncated
//! within their configured byte/count limits and the report records the number
//! omitted.
//!
//! Explicit cancellation stops new input and scheduling, then joins all
//! already-started blocking work before returning [`PipelineErrorKind::Cancellation`].
//! It is not instantaneous. If this future is dropped, it cannot perform that
//! cleanup; already-started `spawn_blocking` work may finish under Tokio, but no
//! writer task continues.

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncBufRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinError, JoinSet};

use crate::converter::{ConversionOptions, convert_rule};
use crate::nodes::{AdblockSyntax, CosmeticRule, NewLine, Rule, SourceSpan};
use crate::parser::{ParseMode, ParserOptions, parse_filter_list_at};
use crate::validator::{ValidationOptions, validate_rule};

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

    fn reservation_bytes(&self) -> Option<usize> {
        self.bound()
            .checked_mul(6)?
            .checked_add(self.max_diagnostic_bytes)
    }

    fn output_limit(&self) -> Option<usize> {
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

/// A thread-safe, explicit cancellation handle for one or more pipelines.
///
/// Cancellation is sticky. Cloning the handle shares state; newly started
/// pipelines observe a prior cancellation immediately.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    inner: Arc<CancellationState>,
}

#[derive(Debug, Default)]
struct CancellationState {
    cancelled: AtomicBool,
    next_waiter: AtomicU64,
    wakers: Mutex<HashMap<u64, Waker>>,
}

impl CancellationToken {
    /// Creates a fresh token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels all pipelines observing this token.
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Release);
        let wakers = self
            .inner
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .map(|(_, waker)| waker)
            .collect::<Vec<_>>();
        for waker in wakers {
            waker.wake();
        }
    }

    /// Returns whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Returns [`PipelineErrorKind::Cancellation`] after cancellation is requested.
    ///
    /// # Errors
    ///
    /// Returns a typed cancellation error when [`Self::is_cancelled`] is true.
    pub fn check(&self) -> Result<(), PipelineError> {
        if self.is_cancelled() {
            Err(cancellation_error())
        } else {
            Ok(())
        }
    }

    fn waiter(&self) -> CancellationWaiter<'_> {
        CancellationWaiter {
            token: self,
            id: self.inner.next_waiter.fetch_add(1, Ordering::Relaxed),
        }
    }
}

struct CancellationWaiter<'a> {
    token: &'a CancellationToken,
    id: u64,
}

impl CancellationWaiter<'_> {
    fn register_waker(&self, waker: &Waker) -> bool {
        if self.token.is_cancelled() {
            return true;
        }
        let mut wakers = self
            .token
            .inner
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if wakers
            .get(&self.id)
            .is_none_or(|registered| !registered.will_wake(waker))
        {
            wakers.insert(self.id, waker.clone());
        }
        drop(wakers);
        self.token.is_cancelled()
    }
}

impl Drop for CancellationWaiter<'_> {
    fn drop(&mut self) {
        self.token
            .inner
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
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
    kind: PipelineErrorKind,
    message: String,
    stage: Option<PipelineStage>,
    span: Option<SourceSpan>,
    source_offset: usize,
    sequence: usize,
    chunk_index: usize,
    rule_index: usize,
    source: Option<Box<dyn Error + Send + Sync>>,
}

const NO_POSITION: usize = usize::MAX;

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

    fn at_chunk(mut self, chunk_index: usize, source_offset: usize) -> Self {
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
    fn empty(options: &ParallelOptions) -> Self {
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

#[derive(Debug)]
struct Chunk {
    sequence: usize,
    source_offset: usize,
    bytes: Vec<u8>,
    final_chunk: bool,
    permit: OwnedSemaphorePermit,
}

struct Framer {
    chunk: Vec<u8>,
    chunk_source_offset: Option<usize>,
    line: Vec<u8>,
    line_source_offset: usize,
    source_offset: usize,
    sequence: usize,
    pending_cr: bool,
    last_line_had_newline: bool,
    pending_line: Option<(usize, Vec<u8>)>,
    eof: bool,
    emitted_terminal_empty: bool,
    chunk_lines: usize,
}

impl Framer {
    fn new() -> Self {
        Self {
            chunk: Vec::new(),
            chunk_source_offset: None,
            line: Vec::new(),
            line_source_offset: 0,
            source_offset: 0,
            sequence: 0,
            pending_cr: false,
            last_line_had_newline: false,
            pending_line: None,
            eof: false,
            emitted_terminal_empty: false,
            chunk_lines: 0,
        }
    }

    fn complete_line(
        &mut self,
        options: &ParallelOptions,
    ) -> Result<Option<ChunkParts>, PipelineError> {
        let line_offset = self.line_source_offset;
        let mut line = std::mem::take(&mut self.line);
        self.last_line_had_newline = matches!(line.last(), Some(b'\r' | b'\n'));
        self.line_source_offset = self.source_offset;
        self.pending_cr = false;

        let line_would_exceed = self.chunk_lines >= max_lines_per_reservation(options);
        if self.chunk.is_empty() {
            self.chunk_source_offset = Some(line_offset);
            self.chunk.append(&mut line);
            self.chunk_lines = 1;
            if self.chunk.len() >= options.max_chunk_bytes {
                return self.take_chunk(false);
            }
            return Ok(None);
        }
        if self
            .chunk
            .len()
            .checked_add(line.len())
            .is_none_or(|length| length > options.max_chunk_bytes)
            || line_would_exceed
        {
            self.pending_line = Some((line_offset, line));
            return self.take_chunk(false);
        }
        self.chunk.append(&mut line);
        self.chunk_lines += 1;
        if self.chunk.len() >= options.max_chunk_bytes {
            self.take_chunk(false)
        } else {
            Ok(None)
        }
    }

    fn take_chunk(&mut self, final_chunk: bool) -> Result<Option<ChunkParts>, PipelineError> {
        if self.chunk.is_empty() && !final_chunk {
            return Ok(None);
        }
        let sequence = self.sequence;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| config_error("chunk sequence overflowed"))?;
        let bytes = std::mem::take(&mut self.chunk);
        self.chunk_lines = 0;
        let source_offset = self
            .chunk_source_offset
            .take()
            .unwrap_or(self.line_source_offset);
        Ok(Some(ChunkParts {
            sequence,
            source_offset,
            bytes,
            final_chunk,
        }))
    }

    fn take_completed_before_error(&mut self) -> Result<Option<ChunkParts>, PipelineError> {
        if self.chunk.is_empty() {
            Ok(None)
        } else {
            self.take_chunk(false)
        }
    }

    async fn next<R>(
        &mut self,
        reader: &mut R,
        permit: OwnedSemaphorePermit,
        options: &ParallelOptions,
        cancellation: Option<&CancellationWaiter<'_>>,
    ) -> Result<Option<Chunk>, PipelineError>
    where
        R: AsyncBufRead + Unpin,
    {
        if let Some((offset, mut line)) = self.pending_line.take() {
            self.chunk_source_offset = Some(offset);
            self.chunk.append(&mut line);
            self.chunk_lines = 1;
            if self.chunk.len() >= options.max_chunk_bytes {
                let parts = self.take_chunk(false)?.expect("nonempty completed chunk");
                return Ok(Some(parts.with_permit(permit)));
            }
        }

        while !self.eof {
            let buffer = poll_fn(|context| {
                poll_fill_buf_copy(
                    reader,
                    cancellation,
                    options.max_line_bytes,
                    self.pending_cr,
                    context,
                )
            })
            .await
            .map_err(|error| error.at_chunk(self.sequence, self.source_offset))?;
            if buffer.is_empty() {
                self.eof = true;
                break;
            }
            let mut consumed = 0;
            while consumed < buffer.len() {
                if self.pending_cr {
                    let following = buffer[consumed];
                    if following == b'\n' {
                        self.push_line_byte(b'\n', options)?;
                        consumed += 1;
                    }
                    if let Some(parts) = self.complete_line(options)? {
                        if following != b'\n' {
                            self.push_line_byte(following, options)?;
                            self.pending_cr = following == b'\r';
                        }
                        return Ok(Some(parts.with_permit(permit)));
                    }
                    if following != b'\n' {
                        self.push_line_byte(following, options)?;
                        consumed += 1;
                        self.pending_cr = following == b'\r';
                    }
                } else if buffer[consumed] == b'\r' {
                    self.push_line_byte(b'\r', options)?;
                    consumed += 1;
                    self.pending_cr = true;
                    if consumed == buffer.len() {
                        break;
                    }
                } else {
                    let byte = buffer[consumed];
                    self.push_line_byte(byte, options)?;
                    consumed += 1;
                    if byte == b'\n'
                        && let Some(parts) = self.complete_line(options)?
                    {
                        return Ok(Some(parts.with_permit(permit)));
                    }
                }
            }
        }

        if self.pending_cr
            && let Some(parts) = self.complete_line(options)?
        {
            return Ok(Some(parts.with_permit(permit)));
        }
        if !self.line.is_empty()
            && let Some(parts) = self.complete_line(options)?
        {
            return Ok(Some(parts.with_permit(permit)));
        }
        if !self.emitted_terminal_empty
            && self.eof
            && self.source_offset > 0
            && self.last_line_had_newline
        {
            self.emitted_terminal_empty = true;
            if !self.chunk.is_empty() {
                let parts = self.take_chunk(true)?.expect("nonempty final chunk");
                return Ok(Some(parts.with_permit(permit)));
            }
            if self.line_source_offset == self.source_offset {
                self.chunk_source_offset = Some(self.source_offset);
                let parts = self.take_chunk(true)?.expect("terminal empty chunk");
                return Ok(Some(parts.with_permit(permit)));
            }
        }
        if !self.chunk.is_empty() {
            let parts = self.take_chunk(true)?.expect("nonempty final chunk");
            return Ok(Some(parts.with_permit(permit)));
        }
        if self.eof && self.source_offset == 0 && !self.emitted_terminal_empty {
            self.emitted_terminal_empty = true;
            self.chunk_source_offset = Some(0);
            let parts = self.take_chunk(true)?.expect("empty input chunk");
            return Ok(Some(parts.with_permit(permit)));
        }
        Ok(None)
    }

    fn push_line_byte(&mut self, byte: u8, options: &ParallelOptions) -> Result<(), PipelineError> {
        if self.line.len() == options.max_line_bytes {
            return Err(PipelineError {
                kind: PipelineErrorKind::LineTooLarge,
                message: format!(
                    "physical source line exceeds max_line_bytes {}",
                    options.max_line_bytes
                ),
                stage: None,
                span: None,
                source_offset: self.line_source_offset,
                sequence: self.sequence,
                chunk_index: self.sequence,
                rule_index: NO_POSITION,
                source: None,
            });
        }
        self.line.push(byte);
        self.source_offset = self
            .source_offset
            .checked_add(1)
            .ok_or_else(|| config_error("input byte offset overflowed"))?;
        Ok(())
    }
}

const ESTIMATED_RULE_BYTES: usize = 512;
const ESTIMATED_AST_TOKEN_BYTES: usize = 512;

fn max_lines_per_reservation(options: &ParallelOptions) -> usize {
    (options
        .reservation_bytes()
        .unwrap_or(2 * ESTIMATED_RULE_BYTES)
        / ESTIMATED_RULE_BYTES)
        .saturating_sub(1)
        .max(1)
}

struct ChunkParts {
    sequence: usize,
    source_offset: usize,
    bytes: Vec<u8>,
    final_chunk: bool,
}

impl ChunkParts {
    fn with_permit(self, permit: OwnedSemaphorePermit) -> Chunk {
        Chunk {
            sequence: self.sequence,
            source_offset: self.source_offset,
            bytes: self.bytes,
            final_chunk: self.final_chunk,
            permit,
        }
    }
}

fn poll_fill_buf_copy<R>(
    reader: &mut R,
    cancellation: Option<&CancellationWaiter<'_>>,
    max_copy_bytes: usize,
    stop_at_first_byte: bool,
    context: &mut Context<'_>,
) -> Poll<Result<Vec<u8>, PipelineError>>
where
    R: AsyncBufRead + Unpin,
{
    if cancellation.is_some_and(|token| token.register_waker(context.waker())) {
        return Poll::Ready(Err(cancellation_error()));
    }
    match Pin::new(&mut *reader).poll_fill_buf(context) {
        Poll::Ready(Ok(buffer)) => {
            let available = buffer.len().min(max_copy_bytes);
            let length = if stop_at_first_byte {
                available.min(1)
            } else {
                buffer[..available]
                    .iter()
                    .position(|byte| matches!(byte, b'\r' | b'\n'))
                    .map_or(available, |index| {
                        let terminator_length = if buffer[index] == b'\r'
                            && index + 1 < available
                            && buffer[index + 1] == b'\n'
                        {
                            2
                        } else {
                            1
                        };
                        index + terminator_length
                    })
            };
            let copied = buffer[..length].to_vec();
            Pin::new(&mut *reader).consume(length);
            Poll::Ready(Ok(copied))
        }
        Poll::Ready(Err(error)) => Poll::Ready(Err(read_error(error))),
        Poll::Pending => Poll::Pending,
    }
}

fn cancellation_error() -> PipelineError {
    PipelineError {
        kind: PipelineErrorKind::Cancellation,
        message: "pipeline cancellation requested".to_owned(),
        stage: None,
        span: None,
        source_offset: NO_POSITION,
        sequence: NO_POSITION,
        chunk_index: NO_POSITION,
        rule_index: NO_POSITION,
        source: None,
    }
}

fn config_error(message: impl Into<String>) -> PipelineError {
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

fn read_error(error: io::Error) -> PipelineError {
    PipelineError {
        kind: PipelineErrorKind::Read,
        message: format!("reader failed: {error}"),
        stage: None,
        span: None,
        source_offset: NO_POSITION,
        sequence: NO_POSITION,
        chunk_index: NO_POSITION,
        rule_index: NO_POSITION,
        source: Some(Box::new(error)),
    }
}

fn write_error(error: io::Error) -> PipelineError {
    PipelineError {
        kind: PipelineErrorKind::Write,
        message: format!("writer failed: {error}"),
        stage: None,
        span: None,
        source_offset: NO_POSITION,
        sequence: NO_POSITION,
        chunk_index: NO_POSITION,
        rule_index: NO_POSITION,
        source: Some(Box::new(error)),
    }
}

async fn write_all_cancellable<W>(
    writer: &mut W,
    bytes: &[u8],
    cancellation: Option<&CancellationWaiter<'_>>,
) -> Result<(), PipelineError>
where
    W: AsyncWrite + Unpin,
{
    let mut offset = 0;
    poll_fn(|context| {
        loop {
            if cancellation.is_some_and(|token| token.register_waker(context.waker())) {
                return Poll::Ready(Err(cancellation_error()));
            }
            if offset == bytes.len() {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut *writer).poll_write(context, &bytes[offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(write_error(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "writer accepted zero bytes",
                    ))));
                }
                Poll::Ready(Ok(count)) => offset += count,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(write_error(error))),
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await
}

async fn flush_cancellable<W>(
    writer: &mut W,
    cancellation: Option<&CancellationWaiter<'_>>,
) -> Result<(), PipelineError>
where
    W: AsyncWrite + Unpin,
{
    poll_fn(|context| {
        if cancellation.is_some_and(|token| token.register_waker(context.waker())) {
            return Poll::Ready(Err(cancellation_error()));
        }
        Pin::new(&mut *writer)
            .poll_flush(context)
            .map_err(write_error)
    })
    .await
}

#[derive(Debug)]
struct Completed {
    sequence: usize,
    source_offset: usize,
    result: Result<WorkerOutput, PipelineError>,
    permit: Option<OwnedSemaphorePermit>,
}

#[derive(Debug)]
struct WorkerOutput {
    bytes: Vec<u8>,
    input_bytes: usize,
    input_rules: usize,
    output_rules: usize,
    conversion_expansion: usize,
    warnings: usize,
    diagnostics: Vec<PipelineDiagnostic>,
    truncated_diagnostics: usize,
}

struct DiagnosticBuffer {
    diagnostics: Vec<PipelineDiagnostic>,
    bytes: usize,
    dropped: usize,
    max_count: usize,
    max_bytes: usize,
}

impl DiagnosticBuffer {
    fn new(options: &ParallelOptions) -> Self {
        let capacity = options
            .max_diagnostics
            .min(options.max_diagnostic_bytes / std::mem::size_of::<PipelineDiagnostic>());
        Self {
            diagnostics: Vec::with_capacity(capacity),
            bytes: 0,
            dropped: 0,
            max_count: capacity,
            max_bytes: options.max_diagnostic_bytes,
        }
    }

    fn push(&mut self, mut diagnostic: PipelineDiagnostic) {
        let fixed = std::mem::size_of::<PipelineDiagnostic>();
        if self.diagnostics.len() >= self.max_count || self.bytes + fixed > self.max_bytes {
            self.dropped += 1;
            return;
        }
        let available_message = self
            .max_bytes
            .saturating_sub(self.bytes)
            .saturating_sub(fixed);
        if diagnostic.message.len() > available_message {
            let boundary = diagnostic
                .message
                .char_indices()
                .filter_map(|(index, character)| {
                    (index + character.len_utf8() <= available_message)
                        .then_some(index + character.len_utf8())
                })
                .next_back()
                .unwrap_or(0);
            diagnostic.message = diagnostic.message[..boundary].to_owned();
            self.dropped += 1;
        }
        self.bytes += fixed + diagnostic.message.len();
        self.diagnostics.push(diagnostic);
    }

    fn finish(self) -> (Vec<PipelineDiagnostic>, usize) {
        (self.diagnostics, self.dropped)
    }
}

fn process_chunk(chunk: Chunk, options: PipelineOptions) -> Completed {
    let Chunk {
        sequence,
        source_offset,
        bytes,
        final_chunk,
        permit,
    } = chunk;
    let result = process_chunk_bytes(sequence, source_offset, bytes, final_chunk, &options);
    Completed {
        sequence,
        source_offset,
        result,
        permit: Some(permit),
    }
}

fn process_chunk_bytes(
    sequence: usize,
    source_offset: usize,
    bytes: Vec<u8>,
    final_chunk: bool,
    options: &PipelineOptions,
) -> Result<WorkerOutput, PipelineError> {
    #[cfg(test)]
    if bytes.starts_with(b"__PIPELINE_WORKER_PANIC__") {
        panic!("injected worker panic");
    }
    #[cfg(test)]
    if bytes.starts_with(b"__PIPELINE_SLOW__") {
        while TEST_FAST_FINISHED.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        TEST_SLOW_FINISHED.store(1, Ordering::Release);
    }
    #[cfg(test)]
    if bytes.starts_with(b"__PIPELINE_FAST__") {
        TEST_FAST_FINISHED.store(1, Ordering::Release);
    }
    #[cfg(test)]
    if bytes.starts_with(b"__PIPELINE_CANCEL_HOLD__") {
        TEST_CANCEL_STARTED.store(1, Ordering::Release);
        while TEST_CANCEL_RELEASE.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        TEST_CANCEL_FINISHED.store(1, Ordering::Release);
    }
    #[cfg(test)]
    if bytes.starts_with(b"__PIPELINE_DROP_HOLD__") {
        TEST_DROP_STARTED.store(1, Ordering::Release);
        while TEST_DROP_RELEASE.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        TEST_DROP_FINISHED.store(1, Ordering::Release);
    }

    let input = std::str::from_utf8(&bytes).map_err(|error| PipelineError {
        kind: PipelineErrorKind::InvalidUtf8,
        message: format!("source chunk is not valid UTF-8: {error}"),
        stage: None,
        span: None,
        source_offset: source_offset.saturating_add(error.valid_up_to()),
        sequence,
        chunk_index: sequence,
        rule_index: NO_POSITION,
        source: Some(Box::new(error)),
    })?;
    let structural_limit = options
        .parallel
        .reservation_bytes()
        .ok_or_else(|| config_error("parallel reservation arithmetic overflowed"))?;
    ensure_structural_reservation(
        input,
        final_chunk,
        structural_limit,
        sequence,
        source_offset,
    )?;
    let mut parser = options.parser.clone();
    parser.include_locations = true;
    parser.mode = match options.failure_policy {
        PipelineFailurePolicy::Strict => ParseMode::Strict,
        PipelineFailurePolicy::Tolerant => ParseMode::Tolerant,
    };
    let mut list = parse_filter_list_at(input, &parser, source_offset).map_err(|error| {
        let (offset, index) =
            parse_error_position(input, source_offset, error.span().map(SourceSpan::start));
        processing_error(
            PipelineStage::Parse,
            error.to_string(),
            error.span(),
            sequence,
            offset,
            index,
            error,
        )
    })?;
    if !final_chunk && list.children.last().is_some_and(is_final_empty_rule) {
        list.children.pop();
    }

    let mut output_rules = Vec::new();
    let mut diagnostics = DiagnosticBuffer::new(&options.parallel);
    let mut conversion_expansion = 0;
    let mut warnings = 0;
    let mut input_rules = 0;

    for (rule_index, source_rule) in list.children.into_iter().enumerate() {
        input_rules += 1;
        let rule_offset = source_rule.span().map_or(source_offset, SourceSpan::start);
        if let Rule::Invalid(invalid) = &source_rule {
            diagnostics.push(PipelineDiagnostic {
                source_offset: rule_offset,
                sequence,
                chunk_index: sequence,
                rule_index,
                stage: PipelineStage::Parse,
                kind: PipelineDiagnosticKind::Parse,
                message: invalid.error.to_string(),
                span: invalid.error.span().or(invalid.metadata.span),
            });
        }

        let original = source_rule.clone();
        let mut candidates = if let Some(conversion) = options.conversion.as_ref() {
            preflight_conversion_reservation(
                &source_rule,
                conversion.target_syntax(),
                options
                    .parallel
                    .output_limit()
                    .ok_or_else(|| config_error("output reservation arithmetic overflowed"))?,
                sequence,
                rule_offset,
                rule_index,
            )?;
            match convert_rule(&source_rule, conversion) {
                Ok(result) => {
                    let mut rules = Vec::with_capacity(result.rules.len());
                    if result.rules.len() > 1 {
                        let count = result.rules.len();
                        for (index, mut converted) in result.rules.into_iter().enumerate() {
                            let newline = if index + 1 == count {
                                source_rule.newline()
                            } else {
                                source_rule.newline().or(Some(NewLine::Lf))
                            };
                            converted.metadata_mut().newline = newline;
                            if let Some(raw) = &mut converted.metadata_mut().raw {
                                raw.newline = newline;
                            }

                            rules.push(converted);
                        }
                    } else {
                        rules.extend(result.rules);
                    }
                    rules
                }
                Err(error) => {
                    if options.failure_policy == PipelineFailurePolicy::Strict {
                        return Err(processing_error(
                            PipelineStage::Convert,
                            error.to_string(),
                            error.span(),
                            sequence,
                            rule_offset,
                            rule_index,
                            error,
                        ));
                    }
                    diagnostics.push(PipelineDiagnostic {
                        source_offset: rule_offset,
                        sequence,
                        chunk_index: sequence,
                        rule_index,
                        stage: PipelineStage::Convert,
                        kind: PipelineDiagnosticKind::Conversion,
                        message: error.to_string(),
                        span: error.span(),
                    });
                    vec![original.clone()]
                }
            }
        } else {
            vec![source_rule]
        };

        if let Some(validation) = options.validation.as_ref() {
            let mut validation_errors = Vec::new();
            for rule in &candidates {
                let result = validate_rule(rule, validation);
                for warning in result.warnings {
                    warnings += 1;
                    diagnostics.push(PipelineDiagnostic {
                        source_offset: rule_offset,
                        sequence,
                        chunk_index: sequence,
                        rule_index,
                        stage: PipelineStage::Validate,
                        kind: PipelineDiagnosticKind::Warning,
                        message: warning.to_string(),
                        span: warning.span(),
                    });
                }
                validation_errors.extend(result.errors);
            }
            if let Some(error) = validation_errors.first() {
                if options.failure_policy == PipelineFailurePolicy::Strict {
                    return Err(processing_error(
                        PipelineStage::Validate,
                        error.to_string(),
                        error.span(),
                        sequence,
                        rule_offset,
                        rule_index,
                        error.clone(),
                    ));
                }
                for error in validation_errors {
                    diagnostics.push(PipelineDiagnostic {
                        source_offset: rule_offset,
                        sequence,
                        chunk_index: sequence,
                        rule_index,
                        stage: PipelineStage::Validate,
                        kind: PipelineDiagnosticKind::Validation,
                        message: error.to_string(),
                        span: error.span(),
                    });
                }
                candidates = vec![original.clone()];
            }
        }

        if let Err(error) = candidates
            .iter()
            .try_for_each(|rule| crate::generator::generate_rule(rule).map(|_| ()))
        {
            if options.failure_policy == PipelineFailurePolicy::Strict {
                return Err(processing_error(
                    PipelineStage::Generate,
                    error.to_string(),
                    error.span(),
                    sequence,
                    rule_offset,
                    rule_index,
                    error,
                ));
            }
            diagnostics.push(PipelineDiagnostic {
                source_offset: rule_offset,
                sequence,
                chunk_index: sequence,
                rule_index,
                stage: PipelineStage::Generate,
                kind: PipelineDiagnosticKind::Generation,
                message: error.to_string(),
                span: error.span(),
            });
            candidates = vec![original];
            if let Err(fallback) = candidates
                .iter()
                .try_for_each(|rule| crate::generator::generate_rule(rule).map(|_| ()))
            {
                return Err(processing_error(
                    PipelineStage::Generate,
                    fallback.to_string(),
                    fallback.span(),
                    sequence,
                    rule_offset,
                    rule_index,
                    fallback,
                ));
            }
        }
        conversion_expansion += candidates.len().saturating_sub(1);
        output_rules.extend(candidates);
    }

    let output_limit = options
        .parallel
        .output_limit()
        .ok_or_else(|| config_error("output reservation arithmetic overflowed"))?;
    let output_rule_count = output_rules.len();
    let mut generated = String::new();
    for (index, rule) in output_rules.iter().enumerate() {
        let rendered = crate::generator::generate_rule(rule).map_err(|error| {
            processing_error(
                PipelineStage::Generate,
                error.to_string(),
                error.span(),
                sequence,
                rule.span().map_or(source_offset, SourceSpan::start),
                index,
                error,
            )
        })?;
        let separator = rule.metadata().newline.map_or(
            if index + 1 < output_rule_count {
                "\n"
            } else {
                ""
            },
            NewLine::as_str,
        );
        let next_length = generated
            .len()
            .checked_add(rendered.len())
            .and_then(|length| length.checked_add(separator.len()))
            .ok_or_else(|| config_error("generated output length overflowed"))?;
        if next_length > output_limit {
            return Err(PipelineError {
                kind: PipelineErrorKind::Processing,
                message: format!(
                    "generated chunk requires {next_length} bytes, exceeding its {output_limit}-byte reservation"
                ),
                stage: Some(PipelineStage::Generate),
                span: rule.span(),
                source_offset,
                sequence,
                chunk_index: sequence,
                rule_index: index,
                source: None,
            });
        }
        generated.push_str(&rendered);
        generated.push_str(separator);
    }
    let output_bytes: Vec<_> = generated.into_bytes();
    let (diagnostics, truncated_diagnostics) = diagnostics.finish();
    Ok(WorkerOutput {
        bytes: output_bytes,
        input_bytes: bytes.len(),
        input_rules,
        output_rules: output_rule_count,
        conversion_expansion,
        warnings,
        diagnostics,
        truncated_diagnostics,
    })
}

fn ensure_structural_reservation(
    input: &str,
    final_chunk: bool,
    reservation: usize,
    sequence: usize,
    source_offset: usize,
) -> Result<(), PipelineError> {
    let structural_nodes = input
        .bytes()
        .filter(|byte| {
            byte.is_ascii_punctuation()
                || (byte.is_ascii_whitespace() && !matches!(byte, b'\r' | b'\n'))
        })
        .count();
    let mut rule_count = crate::tokenizer::lines(input).count();
    if !final_chunk
        && input
            .as_bytes()
            .last()
            .is_some_and(|byte| matches!(byte, b'\r' | b'\n'))
    {
        rule_count = rule_count.saturating_sub(1);
    }
    let estimated = input
        .len()
        .saturating_add(structural_nodes.saturating_mul(ESTIMATED_AST_TOKEN_BYTES))
        .saturating_add(rule_count.saturating_mul(ESTIMATED_RULE_BYTES));
    if estimated > reservation {
        return Err(PipelineError {
            kind: PipelineErrorKind::Processing,
            message: format!(
                "source structure requires an estimated {estimated} bytes beyond the worker reservation"
            ),
            stage: Some(PipelineStage::Parse),
            span: None,
            source_offset,
            sequence,
            chunk_index: sequence,
            rule_index: NO_POSITION,
            source: None,
        });
    }
    Ok(())
}

fn preflight_conversion_reservation(
    rule: &Rule,
    target: AdblockSyntax,
    output_limit: usize,
    sequence: usize,
    source_offset: usize,
    rule_index: usize,
) -> Result<(), PipelineError> {
    let Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)) = rule else {
        return Ok(());
    };
    if scriptlet.metadata.syntax != AdblockSyntax::AdblockPlus
        || target == AdblockSyntax::AdblockPlus
    {
        return Ok(());
    }
    let source_bytes = if let Some(raw) = rule.raw_source() {
        raw.text.len()
    } else if let Some(span) = rule.span() {
        span.len()
    } else {
        crate::generator::generate_rule(rule)
            .map_err(|error| PipelineError {
                kind: PipelineErrorKind::Processing,
                message: format!("conversion preflight could not size source rule: {error}"),
                stage: Some(PipelineStage::Convert),
                span: error.span(),
                source_offset,
                sequence,
                chunk_index: sequence,
                rule_index,
                source: Some(Box::new(error)),
            })?
            .len()
    };
    let source_bytes =
        source_bytes.saturating_add(rule.newline().map_or(0, |newline| newline.as_str().len()));
    let estimated = source_bytes.saturating_mul(scriptlet.body.children.len());
    if estimated > output_limit {
        return Err(PipelineError {
            kind: PipelineErrorKind::Processing,
            message: format!(
                "one-to-many conversion requires an estimated {estimated} bytes beyond the {output_limit}-byte output reservation"
            ),
            stage: Some(PipelineStage::Convert),
            span: rule.span(),
            source_offset,
            sequence,
            chunk_index: sequence,
            rule_index,
            source: None,
        });
    }
    Ok(())
}

fn processing_error<E>(
    stage: PipelineStage,
    message: String,
    span: Option<SourceSpan>,
    sequence: usize,
    source_offset: usize,
    rule_index: usize,
    source: E,
) -> PipelineError
where
    E: Error + Send + Sync + 'static,
{
    PipelineError {
        kind: PipelineErrorKind::Processing,
        message,
        stage: Some(stage),
        span,
        source_offset,
        sequence,
        chunk_index: sequence,
        rule_index,
        source: Some(Box::new(source)),
    }
}

fn is_final_empty_rule(rule: &Rule) -> bool {
    matches!(rule, Rule::Empty(empty) if empty.metadata.newline.is_none())
}

fn parse_error_position(
    input: &str,
    source_offset: usize,
    error_start: Option<usize>,
) -> (usize, usize) {
    let Some(error_start) = error_start else {
        return (source_offset, 0);
    };
    let relative = error_start.saturating_sub(source_offset).min(input.len());
    let rule_index = crate::tokenizer::lines(input)
        .enumerate()
        .find_map(|(index, line)| {
            (relative >= line.span.start() && relative < line.span.end().max(line.span.start() + 1))
                .then_some(index)
        })
        .unwrap_or(0);
    (error_start, rule_index)
}

fn join_panic(sequence: usize, source_offset: usize, error: JoinError) -> PipelineError {
    PipelineError {
        kind: PipelineErrorKind::WorkerPanic,
        message: format!("blocking worker for sequence {sequence} panicked"),
        stage: None,
        span: None,
        source_offset,
        sequence,
        chunk_index: sequence,
        rule_index: NO_POSITION,
        source: Some(Box::new(error)),
    }
}

fn schedule_chunk(join_set: &mut JoinSet<Completed>, chunk: Chunk, options: &PipelineOptions) {
    let worker_options = options.clone();
    join_set.spawn(async move {
        let sequence = chunk.sequence;
        let source_offset = chunk.source_offset;
        match tokio::task::spawn_blocking(move || process_chunk(chunk, worker_options)).await {
            Ok(completed) => completed,
            Err(error) => Completed {
                sequence,
                source_offset,
                result: Err(join_panic(sequence, source_offset, error)),
                permit: None,
            },
        }
    });
}

async fn join_all(join_set: &mut JoinSet<Completed>) {
    while join_set.join_next().await.is_some() {}
}

/// Processes an asynchronous filter list with bounded parallelism.
///
/// CRLF, LF, and CR are recognized across arbitrary [`AsyncBufRead`] buffer
/// boundaries, and newline lexemes are retained. UTF-8 errors, line limits,
/// stage failures, and I/O failures are typed. Results are generated and
/// written only in source order. The final report contains ordered tolerant
/// diagnostics and byte/rule counts.
///
/// `cancellation` is checked before and during cooperative I/O and scheduling.
/// Normal cancellation joins every already-started blocking job before returning
/// [`PipelineErrorKind::Cancellation`]. Cancellation may occur after partial
/// output; it is not rollback. Dropping this future cannot run coordinator
/// cleanup, so started blocking work may finish, although no writer task exists.
///
/// # Errors
///
/// Returns a configuration error before I/O, or a typed read, write, framing,
/// cancellation, worker, or strict-stage error during processing. Tolerant
/// stage diagnostics continue and are returned in [`PipelineReport`].
pub async fn process_filter_list<R, W>(
    reader: &mut R,
    writer: &mut W,
    options: &PipelineOptions,
    cancellation: Option<&CancellationToken>,
) -> Result<PipelineReport, PipelineError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    options.checked()?;
    if let Some(token) = cancellation {
        token.check()?;
    }
    let cancellation_waiter = cancellation.map(CancellationToken::waiter);

    let per_job = options
        .parallel
        .reservation_bytes()
        .ok_or_else(|| config_error("parallel reservation arithmetic overflowed"))?;
    let permits = options
        .parallel
        .max_in_flight_bytes
        .checked_div(per_job)
        .ok_or_else(|| config_error("parallel permit calculation overflowed"))?
        .min(Semaphore::MAX_PERMITS);
    let semaphore = Arc::new(Semaphore::new(permits));
    let permit = || async {
        semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| config_error("reservation semaphore closed"))
    };
    let mut framer = Framer::new();
    let mut join_set = JoinSet::new();
    let mut reorder = BTreeMap::new();
    let mut report = PipelineReport::empty(&options.parallel);
    let mut next_write = 0usize;
    let mut outstanding = 0usize;
    let mut input_done = false;
    let mut terminal_error: Option<PipelineError> = None;

    loop {
        if let Some(token) = cancellation
            && token.is_cancelled()
        {
            let error = cancellation_error();
            join_all(&mut join_set).await;
            return Err(error);
        }

        let mut progressed = false;
        while reorder.contains_key(&next_write) {
            let completed = reorder
                .remove(&next_write)
                .expect("reorder key checked above");
            let Completed {
                sequence,
                source_offset,
                result,
                permit: _permit,
            } = completed;
            let output = match result {
                Ok(output) => output,
                Err(error) => {
                    join_all(&mut join_set).await;
                    return Err(error);
                }
            };
            if let Err(error) =
                write_all_cancellable(writer, &output.bytes, cancellation_waiter.as_ref()).await
            {
                join_all(&mut join_set).await;
                return Err(error.at_chunk(sequence, source_offset));
            }
            report.input_bytes += output.input_bytes;
            report.output_bytes += output.bytes.len();
            report.chunks += 1;
            report.input_rules += output.input_rules;
            report.output_rules += output.output_rules;
            report.warnings += output.warnings;
            report.conversion_expansion += output.conversion_expansion;
            report.truncated_diagnostics += output.truncated_diagnostics;
            let mut report_diagnostics = DiagnosticBuffer {
                diagnostics: std::mem::take(&mut report.diagnostics),
                bytes: 0,
                dropped: report.truncated_diagnostics,
                max_count: options.parallel.max_diagnostics.min(
                    options.parallel.max_diagnostic_bytes
                        / std::mem::size_of::<PipelineDiagnostic>(),
                ),
                max_bytes: options.parallel.max_diagnostic_bytes,
            };
            report_diagnostics.bytes = report_diagnostics
                .diagnostics
                .iter()
                .map(|diagnostic| {
                    std::mem::size_of::<PipelineDiagnostic>() + diagnostic.message.len()
                })
                .sum();
            for diagnostic in output.diagnostics {
                report_diagnostics.push(diagnostic);
            }
            let (diagnostics, dropped) = report_diagnostics.finish();
            report.diagnostics = diagnostics;
            report.truncated_diagnostics = dropped;
            next_write += 1;
            outstanding -= 1;
            progressed = true;
        }

        if input_done && outstanding == 0 {
            if let Some(error) = terminal_error.take() {
                return Err(error);
            }
            flush_cancellable(writer, cancellation_waiter.as_ref()).await?;
            return Ok(report);
        }

        if !input_done && outstanding < options.parallel.max_tasks {
            let reservation = match permit().await {
                Ok(value) => value,
                Err(error) => {
                    join_all(&mut join_set).await;
                    return Err(error);
                }
            };
            match framer
                .next(
                    reader,
                    reservation,
                    &options.parallel,
                    cancellation_waiter.as_ref(),
                )
                .await
            {
                Ok(Some(chunk)) => {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        drop(chunk);
                        join_all(&mut join_set).await;
                        return Err(cancellation_error());
                    }
                    schedule_chunk(&mut join_set, chunk, options);
                    outstanding += 1;
                    progressed = true;
                }
                Ok(None) => {
                    input_done = true;
                }
                Err(error) => {
                    if terminal_error.is_none() {
                        terminal_error = Some(error);
                    }
                    input_done = true;
                    let completed_chunk = match framer.take_completed_before_error() {
                        Ok(parts) => parts,
                        Err(error) => {
                            join_all(&mut join_set).await;
                            return Err(error);
                        }
                    };
                    if let Some(parts) = completed_chunk {
                        match permit().await {
                            Ok(reservation) => {
                                schedule_chunk(
                                    &mut join_set,
                                    parts.with_permit(reservation),
                                    options,
                                );
                                outstanding += 1;
                            }
                            Err(error) => {
                                join_all(&mut join_set).await;
                                return Err(error);
                            }
                        }
                    }
                }
            }
        } else if let Some(result) = join_set.join_next().await {
            progressed = true;
            match result {
                Ok(completed) => {
                    reorder.insert(completed.sequence, completed);
                }
                Err(error) => {
                    join_all(&mut join_set).await;
                    return Err(PipelineError {
                        kind: PipelineErrorKind::WorkerPanic,
                        message: format!("worker coordinator task failed: {error}"),
                        stage: None,
                        span: None,
                        source_offset: NO_POSITION,
                        sequence: NO_POSITION,
                        chunk_index: NO_POSITION,
                        rule_index: NO_POSITION,
                        source: Some(Box::new(error)),
                    });
                }
            }
        }

        if !progressed && !join_set.is_empty() {
            match join_set.join_next().await {
                Some(Ok(completed)) => {
                    reorder.insert(completed.sequence, completed);
                }
                Some(Err(error)) => {
                    join_all(&mut join_set).await;
                    return Err(join_panic(next_write, 0, error));
                }
                None => {}
            }
        }
    }
}

#[cfg(test)]
static TEST_FAST_FINISHED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_SLOW_FINISHED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_CANCEL_STARTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_CANCEL_RELEASE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_CANCEL_FINISHED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_DROP_STARTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_DROP_RELEASE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TEST_DROP_FINISHED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deterministically_reorders_blocking_results_in_source_order() {
        TEST_FAST_FINISHED.store(0, Ordering::SeqCst);
        TEST_SLOW_FINISHED.store(0, Ordering::SeqCst);
        let input = "__PIPELINE_SLOW__\n__PIPELINE_FAST__\n";
        let (mut reader, mut writer) = (tokio::io::BufReader::new(input.as_bytes()), Vec::new());
        let options = PipelineOptions {
            parallel: ParallelOptions {
                max_tasks: 2,
                max_chunk_bytes: 4,
                max_line_bytes: 64,
                max_in_flight_bytes: (6 * 64 + 64 * 1024) * 3,
                ..ParallelOptions::default()
            },
            ..PipelineOptions::default()
        };
        process_filter_list(&mut reader, &mut writer, &options, None)
            .await
            .expect("pipeline");
        assert_eq!(String::from_utf8(writer).unwrap(), input);
        assert_eq!(TEST_FAST_FINISHED.load(Ordering::Acquire), 1);
        assert_eq!(TEST_SLOW_FINISHED.load(Ordering::Acquire), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_panic_is_typed_and_other_workers_are_joined() {
        let input = "one\n__PIPELINE_WORKER_PANIC__\nthree\n";
        let mut reader = tokio::io::BufReader::new(input.as_bytes());
        let mut writer = Vec::new();
        let options = PipelineOptions {
            parallel: ParallelOptions {
                max_tasks: 2,
                max_chunk_bytes: 4,
                max_line_bytes: 64,
                max_in_flight_bytes: (6 * 64 + 64 * 1024) * 3,
                ..ParallelOptions::default()
            },
            ..PipelineOptions::default()
        };
        let error = process_filter_list(&mut reader, &mut writer, &options, None)
            .await
            .expect_err("panic");
        assert_eq!(error.kind(), PipelineErrorKind::WorkerPanic);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_waits_for_the_active_blocking_worker() {
        TEST_CANCEL_STARTED.store(0, Ordering::SeqCst);
        TEST_CANCEL_RELEASE.store(0, Ordering::SeqCst);
        TEST_CANCEL_FINISHED.store(0, Ordering::SeqCst);
        let token = CancellationToken::new();
        let task_token = token.clone();
        let task = tokio::spawn(async move {
            let mut reader = tokio::io::BufReader::new(&b"__PIPELINE_CANCEL_HOLD__"[..]);
            let mut writer = Vec::new();
            let result = process_filter_list(
                &mut reader,
                &mut writer,
                &PipelineOptions::default(),
                Some(&task_token),
            )
            .await;
            (result.map(|_| ()), writer)
        });
        while TEST_CANCEL_STARTED.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
        token.cancel();
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        TEST_CANCEL_RELEASE.store(1, Ordering::Release);
        let (result, writer) = task.await.expect("coordinator");
        assert_eq!(
            result.expect_err("cancelled").kind(),
            PipelineErrorKind::Cancellation
        );
        assert_eq!(TEST_CANCEL_FINISHED.load(Ordering::Acquire), 1);
        assert!(writer.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_future_does_not_detach_or_continue_a_writer() {
        TEST_DROP_STARTED.store(0, Ordering::SeqCst);
        TEST_DROP_RELEASE.store(0, Ordering::SeqCst);
        TEST_DROP_FINISHED.store(0, Ordering::SeqCst);
        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let task_writes = writes.clone();
        let task = tokio::spawn(async move {
            let mut reader = tokio::io::BufReader::new(&b"__PIPELINE_DROP_HOLD__"[..]);
            let mut writer = CountingWriter(task_writes);
            process_filter_list(&mut reader, &mut writer, &PipelineOptions::default(), None).await
        });
        while TEST_DROP_STARTED.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        TEST_DROP_RELEASE.store(1, Ordering::Release);
        while TEST_DROP_FINISHED.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(writes.load(Ordering::Acquire), 0);
    }

    struct CountingWriter(Arc<std::sync::atomic::AtomicUsize>);

    impl tokio::io::AsyncWrite for CountingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.fetch_add(1, Ordering::AcqRel);
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn public_report_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<PipelineDiagnostic>();
        assert_send_sync::<PipelineReport>();
        assert_send_sync::<PipelineOptions>();
    }

    #[test]
    fn cancellation_waiter_registration_is_removed_on_drop() {
        let token = CancellationToken::new();
        {
            let waiter = token.waiter();
            assert!(!waiter.register_waker(Waker::noop()));
            assert_eq!(token.inner.wakers.lock().unwrap().len(), 1);
        }
        assert!(token.inner.wakers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn tokio_writer_is_constructible_in_tests() {
        let mut bytes = &b"x"[..];
        let mut output = Vec::new();
        bytes.read_to_end(&mut output).await.unwrap();
        assert_eq!(output, b"x");
    }
}

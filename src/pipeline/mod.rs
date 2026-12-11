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

mod api;
mod cancellation;
mod framing;
mod io;
mod scheduler;
mod worker;

pub use api::{
    ParallelOptions, PipelineDiagnostic, PipelineDiagnosticKind, PipelineError, PipelineErrorKind,
    PipelineFailurePolicy, PipelineOptions, PipelineReport, PipelineStage,
};
pub use cancellation::CancellationToken;
pub use scheduler::process_filter_list;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::io::{AsyncBufRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio::task::{JoinError, JoinSet};

use super::api::{
    NO_POSITION, PipelineDiagnostic, PipelineError, PipelineErrorKind, PipelineOptions,
    PipelineReport, config_error,
};
use super::cancellation::CancellationToken;
use super::framing::{Chunk, Framer};
use super::io::{cancellation_error, flush_cancellable, write_all_cancellable};
use super::worker::{Completed, DiagnosticBuffer, process_chunk};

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

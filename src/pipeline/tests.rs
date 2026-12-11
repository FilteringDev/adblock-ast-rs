#[cfg(test)]
pub(super) static TEST_FAST_FINISHED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(super) static TEST_SLOW_FINISHED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(super) static TEST_CANCEL_STARTED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(super) static TEST_CANCEL_RELEASE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(super) static TEST_CANCEL_FINISHED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(super) static TEST_DROP_STARTED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(super) static TEST_DROP_RELEASE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(super) static TEST_DROP_FINISHED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};

use tokio::io::AsyncReadExt;

use super::*;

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
        assert_eq!(token.registered_waiter_count(), 1);
    }
    assert_eq!(token.registered_waiter_count(), 0);
}

#[tokio::test]
async fn tokio_writer_is_constructible_in_tests() {
    let mut bytes = &b"x"[..];
    let mut output = Vec::new();
    bytes.read_to_end(&mut output).await.unwrap();
    assert_eq!(output, b"x");
}

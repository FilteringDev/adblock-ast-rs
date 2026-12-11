use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncBufRead, AsyncWrite};

use super::api::{NO_POSITION, PipelineError, PipelineErrorKind};
use super::cancellation::CancellationWaiter;

pub(super) fn poll_fill_buf_copy<R>(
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

pub(super) fn cancellation_error() -> PipelineError {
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

pub(super) async fn write_all_cancellable<W>(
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

pub(super) async fn flush_cancellable<W>(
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

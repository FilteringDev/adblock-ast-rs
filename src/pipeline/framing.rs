use std::future::poll_fn;

use tokio::io::AsyncBufRead;
use tokio::sync::OwnedSemaphorePermit;

use super::api::{NO_POSITION, ParallelOptions, PipelineError, PipelineErrorKind, config_error};
use super::cancellation::CancellationWaiter;
use super::io::poll_fill_buf_copy;

#[derive(Debug)]
pub(super) struct Chunk {
    pub(super) sequence: usize,
    pub(super) source_offset: usize,
    pub(super) bytes: Vec<u8>,
    pub(super) final_chunk: bool,
    pub(super) permit: OwnedSemaphorePermit,
}

pub(super) struct Framer {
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
    pub(super) fn new() -> Self {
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

    pub(super) fn take_completed_before_error(
        &mut self,
    ) -> Result<Option<ChunkParts>, PipelineError> {
        if self.chunk.is_empty() {
            Ok(None)
        } else {
            self.take_chunk(false)
        }
    }

    pub(super) async fn next<R>(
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

pub(super) const ESTIMATED_RULE_BYTES: usize = 512;
pub(super) const ESTIMATED_AST_TOKEN_BYTES: usize = 512;

fn max_lines_per_reservation(options: &ParallelOptions) -> usize {
    (options
        .reservation_bytes()
        .unwrap_or(2 * ESTIMATED_RULE_BYTES)
        / ESTIMATED_RULE_BYTES)
        .saturating_sub(1)
        .max(1)
}

pub(super) struct ChunkParts {
    sequence: usize,
    source_offset: usize,
    bytes: Vec<u8>,
    final_chunk: bool,
}

impl ChunkParts {
    pub(super) fn with_permit(self, permit: OwnedSemaphorePermit) -> Chunk {
        Chunk {
            sequence: self.sequence,
            source_offset: self.source_offset,
            bytes: self.bytes,
            final_chunk: self.final_chunk,
            permit,
        }
    }
}

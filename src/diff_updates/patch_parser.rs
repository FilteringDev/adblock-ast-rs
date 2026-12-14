use std::sync::Arc;

use crate::errors::{DiffPatchParseError, DiffPatchParseErrorKind};
use crate::nodes::SourceSpan;

use super::patch_model::{
    DiffBlock, DiffDirective, DiffField, DiffFieldRecord, DiffInvalidRecord, DiffLineEnding,
    DiffPatch, DiffPatchSource, DiffPayloadLine, RcsEdit, RcsEditKind,
};

/// A thread-safe callback notified for each tolerant patch diagnostic.
pub type DiffPatchParseErrorHandler = dyn Fn(&DiffPatchParseError) + Send + Sync;

/// Strict or tolerant differential-patch parsing.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum DiffPatchParseMode {
    /// Stop at the first syntax or capacity failure.
    #[default]
    Strict,
    /// Retain invalid blocks and records and continue where framing permits.
    Tolerant,
}

/// Bounded options for differential-patch parsing.
#[derive(Clone)]
pub struct DiffPatchParseOptions {
    /// Strict or tolerant recovery.
    pub mode: DiffPatchParseMode,
    /// Retain half-open UTF-8 byte spans.
    pub include_locations: bool,
    /// Retain exact raw records and complete patch text.
    pub include_raw: bool,
    /// Maximum admitted source bytes.
    pub max_source_bytes: usize,
    /// Maximum number of directive-framed blocks.
    pub max_blocks: usize,
    /// Maximum fields on one directive.
    pub max_fields_per_directive: usize,
    /// Maximum RCS edit commands in one block.
    pub max_edits_per_block: usize,
    /// Maximum retained add-payload bytes in one block.
    pub max_payload_bytes: usize,
    /// Optional callback invoked for recoverable tolerant diagnostics.
    pub on_parse_error: Option<Arc<DiffPatchParseErrorHandler>>,
}

impl Default for DiffPatchParseOptions {
    fn default() -> Self {
        Self {
            mode: DiffPatchParseMode::Strict,
            include_locations: true,
            include_raw: true,
            max_source_bytes: 16 * 1024 * 1024,
            max_blocks: 1_024,
            max_fields_per_directive: 1_024,
            max_edits_per_block: 65_536,
            max_payload_bytes: 16 * 1024 * 1024,
            on_parse_error: None,
        }
    }
}

impl std::fmt::Debug for DiffPatchParseOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DiffPatchParseOptions")
            .field("mode", &self.mode)
            .field("include_locations", &self.include_locations)
            .field("include_raw", &self.include_raw)
            .field("max_source_bytes", &self.max_source_bytes)
            .field("max_blocks", &self.max_blocks)
            .field("max_fields_per_directive", &self.max_fields_per_directive)
            .field("max_edits_per_block", &self.max_edits_per_block)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("on_parse_error", &self.on_parse_error.is_some())
            .finish()
    }
}

impl DiffPatchParseOptions {
    /// Adds a thread-safe tolerant-mode diagnostic callback.
    #[must_use]
    pub fn with_parse_error_handler(mut self, handler: Arc<DiffPatchParseErrorHandler>) -> Self {
        self.on_parse_error = Some(handler);
        self
    }
}

/// Parser for bare or directive-framed RCS patch files.
#[derive(Copy, Clone, Debug, Default)]
pub struct DiffPatchParser;

impl DiffPatchParser {
    /// Strictly parses a patch using default bounded options.
    ///
    /// # Errors
    ///
    /// Returns a typed error for malformed framing, directives, RCS commands,
    /// values, duplicate recognized fields, or capacity overflow.
    pub fn parse(input: impl AsRef<str>) -> Result<DiffPatch, DiffPatchParseError> {
        Self::parse_with_options(input, &DiffPatchParseOptions::default())
    }

    /// Parses a patch with absolute byte spans and default options.
    ///
    /// # Errors
    ///
    /// Returns a typed parse or source-offset failure.
    pub fn parse_at(
        input: impl AsRef<str>,
        base_offset: usize,
    ) -> Result<DiffPatch, DiffPatchParseError> {
        Self::parse_at_with_options(input, base_offset, &DiffPatchParseOptions::default())
    }

    /// Parses a patch with caller-selected strict/tolerant and bounds.
    ///
    /// # Errors
    ///
    /// Strict mode returns the first error. Tolerant mode returns an owned AST
    /// with inapplicable invalid blocks unless an offset itself cannot be
    /// represented.
    pub fn parse_with_options(
        input: impl AsRef<str>,
        options: &DiffPatchParseOptions,
    ) -> Result<DiffPatch, DiffPatchParseError> {
        Self::parse_at_with_options(input, 0, options)
    }

    /// Parses with absolute byte spans and caller-selected options.
    ///
    /// # Errors
    ///
    /// See [`parse_with_options`](Self::parse_with_options).
    pub fn parse_at_with_options(
        input: impl AsRef<str>,
        base_offset: usize,
        options: &DiffPatchParseOptions,
    ) -> Result<DiffPatch, DiffPatchParseError> {
        parse(input.as_ref(), base_offset, options)
    }
}

struct Parser<'a> {
    input: &'a str,
    base_offset: usize,
    options: &'a DiffPatchParseOptions,
    diagnostics: Vec<DiffPatchParseError>,
}

impl<'a> Parser<'a> {
    fn parse(mut self) -> Result<DiffPatch, DiffPatchParseError> {
        let source_end = match self.base_offset.checked_add(self.input.len()) {
            Some(end) => end,
            None => {
                return Err(DiffPatchParseError::new(
                    DiffPatchParseErrorKind::CapacityOverflow,
                    "patch source offset overflow",
                ));
            }
        };
        if self.input.len() > self.options.max_source_bytes {
            return Err(self.capacity(
                "patch source bytes",
                self.input.len(),
                self.options.max_source_bytes,
                0,
                self.input.len(),
            ));
        }
        let mut blocks = Vec::new();
        let mut cursor = 0;
        let mut directive_blocks = false;
        while cursor < self.input.len() {
            if blocks.len() >= self.options.max_blocks {
                let error = self.capacity(
                    "patch blocks",
                    blocks.len() + 1,
                    self.options.max_blocks,
                    cursor,
                    self.input.len(),
                );
                return self.finish_capacity(error, blocks);
            }
            let directive_record = record_at(self.input, cursor);
            if directive_record.content.starts_with("diff ") {
                directive_blocks = true;
                let directive_result = self.parse_directive(directive_record)?;
                if let Some(lines) = directive_result.lines {
                    let body_start = directive_record.raw_end;
                    let (body_end, framing_error) = framed_end(self.input, body_start, lines);
                    let mut local_errors = directive_result.diagnostics;
                    if let Some(error) = framing_error {
                        let error = self.error(
                            DiffPatchParseErrorKind::InvalidFraming,
                            error,
                            body_start,
                            body_end,
                        );
                        if self.options.mode == DiffPatchParseMode::Strict {
                            return Err(error);
                        }
                        self.notify(&error);
                        local_errors.push(error);
                    }
                    let (edits, invalid_records, mut body_errors, consumed_end) =
                        self.parse_body(body_start, body_end, true)?;
                    local_errors.append(&mut body_errors);
                    let source_end_block = consumed_end.max(body_end);
                    let block = DiffBlock::from_parts(
                        Some(directive_result.directive),
                        edits,
                        invalid_records,
                        local_errors.clone(),
                        self.source(cursor, source_end_block),
                    );
                    self.extend_diagnostics(&local_errors);
                    blocks.push(block);
                    cursor = source_end_block;
                } else {
                    let error = self.error(
                        DiffPatchParseErrorKind::MissingLines,
                        "diff directive requires one valid lines field",
                        cursor,
                        directive_record.content_end.max(directive_record.raw_end),
                    );
                    let mut local_errors = directive_result.diagnostics;
                    self.notify(&error);
                    local_errors.push(error);
                    let invalid = DiffInvalidRecord::new(
                        self.source(cursor, self.input.len()),
                        DiffLineEnding::Unterminated,
                        local_errors
                            .last()
                            .expect("missing-lines diagnostic")
                            .clone(),
                    );
                    let block = DiffBlock::from_parts(
                        Some(directive_result.directive),
                        Vec::new(),
                        vec![invalid],
                        local_errors.clone(),
                        self.source(cursor, self.input.len()),
                    );
                    self.extend_diagnostics(&local_errors);
                    blocks.push(block);
                    cursor = self.input.len();
                }
            } else {
                if directive_blocks || !blocks.is_empty() {
                    let error = self.error(
                        DiffPatchParseErrorKind::InvalidFraming,
                        "data after a directive-framed block is not a new diff directive",
                        cursor,
                        self.input.len(),
                    );
                    if self.options.mode == DiffPatchParseMode::Strict {
                        return Err(error);
                    }
                    let invalid = DiffInvalidRecord::new(
                        self.source(cursor, self.input.len()),
                        DiffLineEnding::Unterminated,
                        error.clone(),
                    );
                    let block = DiffBlock::from_parts(
                        None,
                        Vec::new(),
                        vec![invalid],
                        vec![error.clone()],
                        self.source(cursor, self.input.len()),
                    );
                    self.notify(&error);
                    self.extend_diagnostics(&[error]);
                    blocks.push(block);
                    break;
                }
                let (edits, invalid_records, local_errors, consumed_end) =
                    self.parse_body(cursor, self.input.len(), false)?;
                let block = DiffBlock::from_parts(
                    None,
                    edits,
                    invalid_records,
                    local_errors.clone(),
                    self.source(cursor, consumed_end),
                );
                self.extend_diagnostics(&local_errors);
                blocks.push(block);
                cursor = consumed_end;
            }
        }

        if self.options.mode == DiffPatchParseMode::Strict
            && let Some(error) = self.diagnostics.first()
        {
            return Err(error.clone());
        }
        Ok(DiffPatch::from_parts(
            blocks,
            self.diagnostics,
            DiffPatchSource {
                raw: self.options.include_raw.then(|| self.input.to_owned()),
                span: self
                    .options
                    .include_locations
                    .then(|| SourceSpan::new(self.base_offset, source_end).expect("checked span")),
            },
        ))
    }

    fn finish_capacity(
        mut self,
        error: DiffPatchParseError,
        mut blocks: Vec<DiffBlock>,
    ) -> Result<DiffPatch, DiffPatchParseError> {
        if self.options.mode == DiffPatchParseMode::Strict {
            return Err(error);
        }
        let cursor = blocks
            .last()
            .and_then(|block| block.source().span)
            .map_or(0, |span| span.end().saturating_sub(self.base_offset));
        let invalid = DiffInvalidRecord::new(
            self.source(cursor, self.input.len()),
            DiffLineEnding::Unterminated,
            error.clone(),
        );
        blocks.push(DiffBlock::from_parts(
            None,
            Vec::new(),
            vec![invalid],
            vec![error.clone()],
            self.source(cursor, self.input.len()),
        ));
        self.notify(&error);
        self.diagnostics.push(error);
        let source = self.source(0, self.input.len());
        Ok(DiffPatch::from_parts(blocks, self.diagnostics, source))
    }

    fn parse_directive(
        &mut self,
        record: Record<'a>,
    ) -> Result<DirectiveResult, DiffPatchParseError> {
        let mut fields = Vec::new();
        let mut diagnostics = Vec::new();
        let mut names = [0; 4];
        let body = &record.content["diff ".len()..];
        if let Some(relative) = body.find('\r') {
            let start = record.content_start + "diff ".len() + relative;
            self.report_directive(
                self.error(
                    DiffPatchParseErrorKind::InvalidLineEnding,
                    "bare CR cannot frame a diff directive",
                    start,
                    start + 1,
                ),
                &mut diagnostics,
            )?;
        }
        let mut scan = 0;
        while scan < body.len() {
            while scan < body.len() && body.as_bytes()[scan].is_ascii_whitespace() {
                scan += 1;
            }
            let part_start = scan;
            while scan < body.len() && !body.as_bytes()[scan].is_ascii_whitespace() {
                scan += 1;
            }
            if part_start == scan {
                break;
            }
            let part = &body[part_start..scan];
            if fields.len() >= self.options.max_fields_per_directive {
                let error = self.capacity(
                    "directive fields",
                    fields.len() + 1,
                    self.options.max_fields_per_directive,
                    record.content_start + "diff ".len(),
                    record.content_end,
                );
                self.report_directive(error.clone(), &mut diagnostics)?;
                break;
            }
            let field_start = record.content_start + "diff ".len() + part_start;
            let Some((name, value)) = part.split_once(':') else {
                let error = self.error(
                    DiffPatchParseErrorKind::InvalidField,
                    "diff field must use name:value syntax",
                    field_start,
                    field_start + part.len(),
                );
                self.report_directive(error, &mut diagnostics)?;
                continue;
            };
            if name.is_empty() {
                let error = self.error(
                    DiffPatchParseErrorKind::InvalidField,
                    "diff field name cannot be empty",
                    field_start,
                    field_start + 1,
                );
                self.report_directive(error, &mut diagnostics)?;
                continue;
            }
            let kind_index = recognized_index(name);
            let duplicate = kind_index.is_some_and(|index| {
                let duplicate = names[index] != 0;
                names[index] += 1;
                duplicate
            });
            if duplicate {
                let error = self.error(
                    DiffPatchParseErrorKind::DuplicateField,
                    format!("duplicate recognized diff field `{name}`"),
                    field_start,
                    field_start + part.len(),
                );
                self.report_directive(error, &mut diagnostics)?;
            }
            let (field, invalid) = parse_field(name, value);
            if let Some((kind, message)) = invalid {
                self.report_directive(
                    self.error(kind, message, field_start, field_start + part.len()),
                    &mut diagnostics,
                )?;
            }
            fields.push(DiffFieldRecord::from_parts(
                field,
                self.source(field_start, field_start + part.len()),
            ));
        }
        if fields.iter().enumerate().any(|(index, field)| {
            matches!(field.field(), DiffField::Sha256(_)) && index + 1 != fields.len()
        }) {
            self.report_directive(
                self.error(
                    DiffPatchParseErrorKind::InvalidField,
                    "diff sha256 field must be the final directive field",
                    record.content_start,
                    record.content_end,
                ),
                &mut diagnostics,
            )?;
        }
        let lines = if fields
            .iter()
            .filter(|record| matches!(record.field(), DiffField::Lines(_)))
            .count()
            == 1
        {
            fields.iter().find_map(|record| match record.field() {
                DiffField::Lines(value) => Some(*value),
                _ => None,
            })
        } else {
            None
        };
        let directive = DiffDirective::from_parts(
            fields,
            record.line_ending,
            self.source(record.start, record.raw_end),
        );
        Ok(DirectiveResult {
            directive,
            lines,
            diagnostics,
        })
    }

    fn parse_body(
        &mut self,
        start: usize,
        mut end: usize,
        can_consume_unterminated_payload: bool,
    ) -> Result<BodyResult, DiffPatchParseError> {
        let mut cursor = start;
        let mut edits = Vec::new();
        let mut invalid_records = Vec::new();
        let mut diagnostics = Vec::new();
        let mut payload_bytes: usize = 0;
        while cursor < end {
            let record = record_at_range(self.input, cursor, end);
            let control = record.content;
            if control.contains('\r') {
                let error = self.error(
                    DiffPatchParseErrorKind::InvalidLineEnding,
                    "bare CR cannot frame a patch control record",
                    record.start,
                    record.content_end,
                );
                self.recover_record(record, error, &mut invalid_records, &mut diagnostics)?;
                cursor = record.raw_end;
                continue;
            }
            let parsed = parse_command(control);
            let (kind, position, count) = match parsed {
                Ok(Some(parsed)) => parsed,
                Ok(None) => {
                    let error = self.error(
                        DiffPatchParseErrorKind::InvalidCommand,
                        "expected RCS aN C or dN C command",
                        record.start,
                        record.content_end,
                    );
                    self.recover_record(record, error, &mut invalid_records, &mut diagnostics)?;
                    cursor = record.raw_end;
                    continue;
                }
                Err(kind) => {
                    let error = self.error(
                        kind,
                        "RCS position and operation count must be representable unsigned integers",
                        record.start,
                        record.content_end,
                    );
                    self.recover_record(record, error, &mut invalid_records, &mut diagnostics)?;
                    cursor = record.raw_end;
                    continue;
                }
            };
            if count == 0 {
                let error = self.error(
                    DiffPatchParseErrorKind::InvalidCount,
                    "RCS operation count must be positive",
                    record.start,
                    record.content_end,
                );
                self.recover_record(record, error, &mut invalid_records, &mut diagnostics)?;
                cursor = record.raw_end;
                continue;
            }
            if edits.len() >= self.options.max_edits_per_block {
                let error = self.capacity(
                    "RCS edits",
                    edits.len() + 1,
                    self.options.max_edits_per_block,
                    record.start,
                    record.content_end,
                );
                self.recover_record(record, error, &mut invalid_records, &mut diagnostics)?;
                break;
            }
            let command_cursor = record.raw_end;
            cursor = command_cursor;
            let mut payload = Vec::new();
            for _ in 0..count {
                if kind == RcsEditKind::Delete {
                    break;
                }
                if cursor >= end
                    && can_consume_unterminated_payload
                    && end < self.input.len()
                    && !self.input[end..].contains('\n')
                {
                    end = self.input.len();
                }
                if cursor >= end {
                    let error = self.error(
                        DiffPatchParseErrorKind::TruncatedPayload,
                        format!("RCS add command declares {count} payload records"),
                        record.start,
                        record.raw_end,
                    );
                    diagnostics.push(error.clone());
                    self.notify(&error);
                    if self.options.mode == DiffPatchParseMode::Strict {
                        return Err(error);
                    }
                    break;
                }
                let payload_record = record_at_range(self.input, cursor, end);
                let raw_len = payload_record.raw_end - payload_record.start;
                if payload_bytes.saturating_add(raw_len) > self.options.max_payload_bytes {
                    let error = self.capacity(
                        "add payload bytes",
                        payload_bytes.saturating_add(raw_len),
                        self.options.max_payload_bytes,
                        payload_record.start,
                        payload_record.raw_end,
                    );
                    diagnostics.push(error.clone());
                    self.notify(&error);
                    if self.options.mode == DiffPatchParseMode::Strict {
                        return Err(error);
                    }
                    cursor = payload_record.raw_end;
                    break;
                }
                payload_bytes += raw_len;
                payload.push(DiffPayloadLine::from_parts(
                    payload_record.content.to_owned(),
                    payload_record.line_ending,
                    self.source(payload_record.start, payload_record.raw_end),
                ));
                cursor = payload_record.raw_end;
            }
            if kind == RcsEditKind::Add && payload.len() != count {
                invalid_records.push(DiffInvalidRecord::new(
                    self.source(record.start, record.raw_end),
                    record.line_ending,
                    diagnostics.last().cloned().unwrap_or_else(|| {
                        self.error(
                            DiffPatchParseErrorKind::TruncatedPayload,
                            "RCS add payload is incomplete",
                            record.start,
                            record.raw_end,
                        )
                    }),
                ));
            } else {
                edits.push(RcsEdit::from_parts(
                    kind,
                    position,
                    count,
                    payload,
                    record.line_ending,
                    self.source(record.start, cursor),
                ));
            }
        }
        Ok((edits, invalid_records, diagnostics, cursor))
    }

    fn recover_record(
        &mut self,
        record: Record<'a>,
        error: DiffPatchParseError,
        invalid_records: &mut Vec<DiffInvalidRecord>,
        diagnostics: &mut Vec<DiffPatchParseError>,
    ) -> Result<(), DiffPatchParseError> {
        diagnostics.push(error.clone());
        self.notify(&error);
        invalid_records.push(DiffInvalidRecord::new(
            self.source(record.start, record.raw_end),
            record.line_ending,
            error.clone(),
        ));
        if self.options.mode == DiffPatchParseMode::Strict {
            Err(error)
        } else {
            Ok(())
        }
    }

    fn report_directive(
        &mut self,
        error: DiffPatchParseError,
        diagnostics: &mut Vec<DiffPatchParseError>,
    ) -> Result<(), DiffPatchParseError> {
        diagnostics.push(error.clone());
        self.notify(&error);
        if self.options.mode == DiffPatchParseMode::Strict {
            Err(error)
        } else {
            Ok(())
        }
    }

    fn extend_diagnostics(&mut self, diagnostics: &[DiffPatchParseError]) {
        for diagnostic in diagnostics {
            if !self.diagnostics.contains(diagnostic) {
                self.diagnostics.push(diagnostic.clone());
            }
        }
    }

    fn notify(&self, error: &DiffPatchParseError) {
        if self.options.mode == DiffPatchParseMode::Tolerant
            && let Some(callback) = &self.options.on_parse_error
        {
            callback(error);
        }
    }

    fn source(&self, start: usize, end: usize) -> DiffPatchSource {
        DiffPatchSource {
            raw: self
                .options
                .include_raw
                .then(|| self.input[start..end].to_owned()),
            span: self.options.include_locations.then(|| {
                SourceSpan::new(
                    self.base_offset
                        .checked_add(start)
                        .expect("source end checked"),
                    self.base_offset
                        .checked_add(end)
                        .expect("source end checked"),
                )
                .expect("ordered source range")
            }),
        }
    }

    fn error(
        &self,
        kind: DiffPatchParseErrorKind,
        message: impl Into<String>,
        start: usize,
        end: usize,
    ) -> DiffPatchParseError {
        let error = DiffPatchParseError::new(kind, message);
        if self.options.include_locations {
            match (
                self.base_offset.checked_add(start),
                self.base_offset.checked_add(end),
            ) {
                (Some(start), Some(end)) => {
                    error.with_span(SourceSpan::new(start, end).expect("ordered source range"))
                }
                _ => error,
            }
        } else {
            error
        }
    }

    fn capacity(
        &self,
        region: &str,
        requested: usize,
        limit: usize,
        start: usize,
        end: usize,
    ) -> DiffPatchParseError {
        self.error(
            DiffPatchParseErrorKind::CapacityOverflow,
            format!("{region} capacity exceeded: requested {requested}, limit {limit}"),
            start,
            end,
        )
    }
}

type BodyResult = (
    Vec<RcsEdit>,
    Vec<DiffInvalidRecord>,
    Vec<DiffPatchParseError>,
    usize,
);

struct DirectiveResult {
    directive: DiffDirective,
    lines: Option<usize>,
    diagnostics: Vec<DiffPatchParseError>,
}

#[derive(Copy, Clone, Debug)]
struct Record<'a> {
    content: &'a str,
    start: usize,
    content_start: usize,
    content_end: usize,
    raw_end: usize,
    line_ending: DiffLineEnding,
}

fn record_at(input: &str, start: usize) -> Record<'_> {
    record_at_range(input, start, input.len())
}

fn record_at_range(input: &str, start: usize, end: usize) -> Record<'_> {
    let relative_lf = input[start..end].find('\n');
    let Some(relative_lf) = relative_lf else {
        return Record {
            content: &input[start..end],
            start,
            content_start: start,
            content_end: end,
            raw_end: end,
            line_ending: DiffLineEnding::Unterminated,
        };
    };
    let lf = start + relative_lf;
    let (content_end, line_ending) = if lf > start && input.as_bytes()[lf - 1] == b'\r' {
        (lf - 1, DiffLineEnding::CrLf)
    } else {
        (lf, DiffLineEnding::Lf)
    };
    Record {
        content: &input[start..content_end],
        start,
        content_start: start,
        content_end,
        raw_end: lf + 1,
        line_ending,
    }
}

fn framed_end(input: &str, start: usize, lines: usize) -> (usize, Option<&'static str>) {
    let mut offset = start;
    for _ in 0..lines {
        let Some(next) = input[offset..].find('\n') else {
            return (
                input.len(),
                Some("declared lines exceed available LF bytes"),
            );
        };
        offset += next + 1;
    }
    if !input[offset..].contains('\n') {
        offset = input.len();
    }
    (offset, None)
}

fn parse_command(
    record: &str,
) -> Result<Option<(RcsEditKind, usize, usize)>, DiffPatchParseErrorKind> {
    let Some(command) = record.as_bytes().first().copied() else {
        return Ok(None);
    };
    let kind = match command {
        b'a' => RcsEditKind::Add,
        b'd' => RcsEditKind::Delete,
        _ => return Ok(None),
    };
    let Some(rest) = record.get(1..) else {
        return Ok(None);
    };
    let mut pieces = rest.split(' ');
    let (Some(position), Some(count)) = (pieces.next(), pieces.next()) else {
        return Ok(None);
    };
    if pieces.next().is_some() || rest.contains('\t') {
        return Ok(None);
    }
    if position.is_empty()
        || count.is_empty()
        || !position.bytes().all(|byte| byte.is_ascii_digit())
        || !count.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(DiffPatchParseErrorKind::InvalidCount);
    }
    let position = position
        .parse()
        .map_err(|_| DiffPatchParseErrorKind::InvalidCount)?;
    let count = count
        .parse()
        .map_err(|_| DiffPatchParseErrorKind::InvalidCount)?;
    Ok(Some((kind, position, count)))
}

fn parse_field(name: &str, value: &str) -> (DiffField, Option<(DiffPatchParseErrorKind, String)>) {
    match name {
        "name" => {
            if is_name(value) {
                (DiffField::Name(value.to_owned()), None)
            } else {
                (
                    DiffField::Invalid {
                        name: name.to_owned(),
                        value: value.to_owned(),
                    },
                    Some((
                        DiffPatchParseErrorKind::InvalidField,
                        "diff name must contain 1-64 ASCII letters, digits, `_`, or `-`".to_owned(),
                    )),
                )
            }
        }
        "checksum" => {
            if valid_hex(value, 40) {
                (DiffField::Checksum(value.to_owned()), None)
            } else {
                (
                    DiffField::Invalid {
                        name: name.to_owned(),
                        value: value.to_owned(),
                    },
                    Some((
                        DiffPatchParseErrorKind::InvalidField,
                        "checksum must contain exactly 40 hexadecimal bytes".to_owned(),
                    )),
                )
            }
        }
        "sha256" => {
            if valid_hex(value, 64) {
                (DiffField::Sha256(value.to_owned()), None)
            } else {
                (
                    DiffField::Invalid {
                        name: name.to_owned(),
                        value: value.to_owned(),
                    },
                    Some((
                        DiffPatchParseErrorKind::InvalidField,
                        "sha256 must contain exactly 64 hexadecimal bytes".to_owned(),
                    )),
                )
            }
        }
        "lines" => match value.parse::<usize>() {
            Ok(lines) => (DiffField::Lines(lines), None),
            Err(_) => (
                DiffField::Invalid {
                    name: name.to_owned(),
                    value: value.to_owned(),
                },
                Some((
                    DiffPatchParseErrorKind::InvalidCount,
                    "lines must be an unsigned representable integer".to_owned(),
                )),
            ),
        },
        _ => (
            DiffField::Unknown {
                name: name.to_owned(),
                value: value.to_owned(),
            },
            None,
        ),
    }
}

fn recognized_index(name: &str) -> Option<usize> {
    match name {
        "name" => Some(0),
        "checksum" => Some(1),
        "lines" => Some(2),
        "sha256" => Some(3),
        _ => None,
    }
}

fn is_name(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn parse(
    input: &str,
    base_offset: usize,
    options: &DiffPatchParseOptions,
) -> Result<DiffPatch, DiffPatchParseError> {
    Parser {
        input,
        base_offset,
        options,
        diagnostics: Vec::new(),
    }
    .parse()
}

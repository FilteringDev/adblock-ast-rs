use std::error::Error;
#[cfg(test)]
use std::sync::atomic::Ordering;

use tokio::sync::OwnedSemaphorePermit;

use crate::converter::convert_rule;
use crate::nodes::{AdblockSyntax, CosmeticRule, NewLine, Rule, SourceSpan};
use crate::parser::{ParseMode, parse_filter_list_at};
use crate::validator::validate_rule;

use super::api::{
    NO_POSITION, ParallelOptions, PipelineDiagnostic, PipelineDiagnosticKind, PipelineError,
    PipelineErrorKind, PipelineFailurePolicy, PipelineOptions, PipelineStage, config_error,
};
use super::framing::{Chunk, ESTIMATED_AST_TOKEN_BYTES, ESTIMATED_RULE_BYTES};

#[derive(Debug)]
pub(super) struct Completed {
    pub(super) sequence: usize,
    pub(super) source_offset: usize,
    pub(super) result: Result<WorkerOutput, PipelineError>,
    pub(super) permit: Option<OwnedSemaphorePermit>,
}

#[derive(Debug)]
pub(super) struct WorkerOutput {
    pub(super) bytes: Vec<u8>,
    pub(super) input_bytes: usize,
    pub(super) input_rules: usize,
    pub(super) output_rules: usize,
    pub(super) conversion_expansion: usize,
    pub(super) warnings: usize,
    pub(super) diagnostics: Vec<PipelineDiagnostic>,
    pub(super) truncated_diagnostics: usize,
}

pub(super) struct DiagnosticBuffer {
    pub(super) diagnostics: Vec<PipelineDiagnostic>,
    pub(super) bytes: usize,
    pub(super) dropped: usize,
    pub(super) max_count: usize,
    pub(super) max_bytes: usize,
}

impl DiagnosticBuffer {
    pub(super) fn new(options: &ParallelOptions) -> Self {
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

    pub(super) fn push(&mut self, mut diagnostic: PipelineDiagnostic) {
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

    pub(super) fn finish(self) -> (Vec<PipelineDiagnostic>, usize) {
        (self.diagnostics, self.dropped)
    }
}

pub(super) fn process_chunk(chunk: Chunk, options: PipelineOptions) -> Completed {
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
        while super::tests::TEST_FAST_FINISHED.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        super::tests::TEST_SLOW_FINISHED.store(1, Ordering::Release);
    }
    #[cfg(test)]
    if bytes.starts_with(b"__PIPELINE_FAST__") {
        super::tests::TEST_FAST_FINISHED.store(1, Ordering::Release);
    }
    #[cfg(test)]
    if bytes.starts_with(b"__PIPELINE_CANCEL_HOLD__") {
        super::tests::TEST_CANCEL_STARTED.store(1, Ordering::Release);
        while super::tests::TEST_CANCEL_RELEASE.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        super::tests::TEST_CANCEL_FINISHED.store(1, Ordering::Release);
    }
    #[cfg(test)]
    if bytes.starts_with(b"__PIPELINE_DROP_HOLD__") {
        super::tests::TEST_DROP_STARTED.store(1, Ordering::Release);
        while super::tests::TEST_DROP_RELEASE.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        super::tests::TEST_DROP_FINISHED.store(1, Ordering::Release);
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

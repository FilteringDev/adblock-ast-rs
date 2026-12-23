#![cfg(feature = "tokio-pipeline")]

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use adblock_ast::compatibility_tables::{
    Platform, PlatformDefinition, PlatformRegistry, SpecificPlatform,
};
use adblock_ast::converter::ConversionOptions;
use adblock_ast::generator::generate_filter_list;
use adblock_ast::parser::{ParseMode, ParserOptions, parse_filter_list};
use adblock_ast::pipeline::{
    CancellationToken, ParallelOptions, PipelineDiagnostic, PipelineDiagnosticKind,
    PipelineErrorKind, PipelineFailurePolicy, PipelineOptions, PipelineStage, process_filter_list,
};
use adblock_ast::validator::ValidationOptions;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

fn parallel(max_tasks: usize, max_chunk: usize, max_line: usize) -> ParallelOptions {
    ParallelOptions {
        max_tasks,
        max_chunk_bytes: max_chunk,
        max_line_bytes: max_line,
        max_in_flight_bytes: 6 * max_chunk.max(max_line) * (max_tasks + 1)
            + 64 * 1024 * (max_tasks + 1),
        ..ParallelOptions::default()
    }
}

async fn run(
    input: &[u8],
    options: &PipelineOptions,
) -> (String, adblock_ast::pipeline::PipelineReport) {
    let mut reader = tokio::io::BufReader::new(input);
    let mut writer = Vec::new();
    let report = process_filter_list(&mut reader, &mut writer, options, None)
        .await
        .expect("pipeline succeeds");
    (String::from_utf8(writer).unwrap(), report)
}

#[tokio::test]
async fn current_thread_matches_synchronous_newline_framing() {
    let input = b"! header\r\nads\n# comment\rtail";
    let options = PipelineOptions {
        parallel: parallel(2, 8, 64),
        ..PipelineOptions::default()
    };
    let (output, report) = run(input, &options).await;
    let list = parse_filter_list(std::str::from_utf8(input).unwrap(), &options.parser).unwrap();
    assert_eq!(output, generate_filter_list(&list).unwrap());
    assert_eq!(report.input_bytes, input.len());
    assert_eq!(report.output_bytes, output.len());
    assert_eq!(report.input_rules, 4);
}

#[test]
fn conversion_and_validation_require_the_same_registry_target() {
    let registry = Arc::new(
        PlatformRegistry::builder()
            .with_platform(PlatformDefinition::new(
                "custom_adg",
                SpecificPlatform::AdgExtChrome,
            ))
            .build()
            .unwrap(),
    );
    let options = PipelineOptions {
        conversion: Some(
            ConversionOptions::for_platform(Platform::custom("custom_adg"), Arc::clone(&registry))
                .unwrap(),
        ),
        validation: Some(ValidationOptions::default()),
        ..PipelineOptions::default()
    };
    assert_eq!(
        options.checked().expect_err("target mismatch").kind(),
        PipelineErrorKind::InvalidConfiguration
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_thread_matches_conversion_expansion_and_no_final_newline() {
    let input = "! header\r\n#$#log; log\r\nx##+js(ubo-aopr.js, ad)\rfinal";
    let options = PipelineOptions {
        parallel: parallel(3, 12, 128),
        conversion: Some(
            ConversionOptions::default()
                .with_filter_list_trusted(true)
                .with_trusted_resource_eligible(true),
        ),
        ..PipelineOptions::default()
    };
    let (output, report) = run(input.as_bytes(), &options).await;
    assert_eq!(
        output,
        "! header\r\n#%#//scriptlet('log')\r\n#%#//scriptlet('log')\r\nx#%#//scriptlet('abort-on-property-read', 'ad')\rfinal"
    );
    assert_eq!(report.conversion_expansion, 1);
    assert_eq!(report.output_rules, 5);
}

#[tokio::test]
async fn conversion_preflight_scales_from_the_rule_not_the_whole_chunk() {
    let long_comment = format!("!{}", "a".repeat(60 * 1024));
    let calls = std::iter::repeat_n("log", 40)
        .collect::<Vec<_>>()
        .join("; ");
    let input = format!("{long_comment}\n#$#{calls}");
    let options = PipelineOptions {
        parallel: parallel(1, 32 * 1024, 70 * 1024),
        conversion: Some(
            ConversionOptions::default()
                .with_filter_list_trusted(true)
                .with_trusted_resource_eligible(true),
        ),
        ..PipelineOptions::default()
    };
    let (output, report) = run(input.as_bytes(), &options).await;
    assert!(output.starts_with(&long_comment));
    assert_eq!(report.conversion_expansion, 39);
}

#[tokio::test]
async fn strict_and_tolerant_parse_failure_policies_are_distinct() {
    let input = b"first\nads$\nlast";
    let strict = PipelineOptions {
        parallel: parallel(2, 32, 64),
        ..PipelineOptions::default()
    };
    let mut reader = tokio::io::BufReader::new(&input[..]);
    let mut writer = Vec::new();
    let error = process_filter_list(&mut reader, &mut writer, &strict, None)
        .await
        .expect_err("strict parse");
    assert_eq!(error.kind(), PipelineErrorKind::Processing);
    assert_eq!(error.source_offset(), Some(10));
    assert_eq!(error.rule_index(), Some(1));
    assert_eq!(error.span().unwrap().start(), 10);

    let tolerant = PipelineOptions {
        parser: ParserOptions {
            mode: ParseMode::Strict,
            ..ParserOptions::default()
        },
        failure_policy: PipelineFailurePolicy::Tolerant,
        parallel: parallel(2, 8, 32),
        ..PipelineOptions::default()
    };
    let (output, report) = run(input, &tolerant).await;
    assert_eq!(output, "first\nads$\nlast");
    assert_eq!(report.diagnostics[0].kind, PipelineDiagnosticKind::Parse);
}

#[tokio::test]
async fn validation_warnings_continue_and_errors_follow_policy() {
    let warning = PipelineOptions {
        parallel: parallel(1, 32, 64),
        validation: Some(ValidationOptions::default()),
        ..PipelineOptions::default()
    };
    let (output, report) = run(b"ads$empty", &warning).await;
    assert_eq!(output, "ads$empty");
    assert_eq!(report.warnings, 1);
    assert_eq!(report.diagnostics[0].kind, PipelineDiagnosticKind::Warning);

    let tolerant = PipelineOptions {
        failure_policy: PipelineFailurePolicy::Tolerant,
        parallel: parallel(1, 32, 64),
        validation: Some(ValidationOptions::default()),
        ..PipelineOptions::default()
    };
    let (output, report) = run(b"ads$DefinitelyUnknown\nok", &tolerant).await;
    assert_eq!(output, "ads$DefinitelyUnknown\nok");
    assert_eq!(
        report.diagnostics[0].kind,
        PipelineDiagnosticKind::Validation
    );

    let mut strict = tolerant;
    strict.failure_policy = PipelineFailurePolicy::Strict;
    let mut reader = tokio::io::BufReader::new(&b"ads$DefinitelyUnknown\n"[..]);
    let mut writer = Vec::new();
    let error = process_filter_list(&mut reader, &mut writer, &strict, None)
        .await
        .expect_err("strict validation");
    assert_eq!(error.kind(), PipelineErrorKind::Processing);
}

#[tokio::test]
async fn conversion_error_is_diagnostic_only_in_tolerant_mode() {
    let options = PipelineOptions {
        parallel: parallel(1, 64, 96),
        parser: ParserOptions {
            parse_host_rules: true,
            ..ParserOptions::default()
        },
        conversion: Some(ConversionOptions::new(SpecificPlatform::AdgExtChrome)),
        failure_policy: PipelineFailurePolicy::Tolerant,
        ..PipelineOptions::default()
    };
    let (output, report) = run(b"0.0.0.0 ads.example\nok", &options).await;
    assert_eq!(output, "0.0.0.0 ads.example\nok");
    assert_eq!(
        report.diagnostics[0].kind,
        PipelineDiagnosticKind::Conversion
    );
}

#[derive(Debug)]
struct SegmentedReader {
    segments: Vec<&'static [u8]>,
    index: usize,
    offset: usize,
    fail_at_end: bool,
}

impl SegmentedReader {
    fn new(segments: Vec<&'static [u8]>) -> Self {
        Self {
            segments,
            index: 0,
            offset: 0,
            fail_at_end: false,
        }
    }

    fn failing(segments: Vec<&'static [u8]>) -> Self {
        Self {
            fail_at_end: true,
            ..Self::new(segments)
        }
    }

    fn advance_segments(&mut self) {
        while self
            .segments
            .get(self.index)
            .is_some_and(|segment| self.offset == segment.len())
        {
            self.index += 1;
            self.offset = 0;
        }
    }
}

impl AsyncRead for SegmentedReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.advance_segments();
        let Some(segment) = self.segments.get(self.index) else {
            return Poll::Ready(if self.fail_at_end {
                Err(io::Error::other("reader failure"))
            } else {
                Ok(())
            });
        };
        let length = buffer.remaining().min(segment.len() - self.offset);
        buffer.put_slice(&segment[self.offset..self.offset + length]);
        self.offset += length;
        Poll::Ready(Ok(()))
    }
}

impl AsyncBufRead for SegmentedReader {
    fn poll_fill_buf(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        self.advance_segments();
        let this = self.get_mut();
        let Some(segment) = this.segments.get(this.index) else {
            return Poll::Ready(if this.fail_at_end {
                Err(io::Error::other("reader failure"))
            } else {
                Ok(&[])
            });
        };
        Poll::Ready(Ok(&segment[this.offset..]))
    }

    fn consume(mut self: Pin<&mut Self>, amount: usize) {
        self.offset += amount;
        self.advance_segments();
    }
}

#[tokio::test]
async fn crlf_split_across_buffers_and_partial_cr_at_eof_are_exact() {
    let mut reader = SegmentedReader::new(vec![b"one\r", b"\ntwo\r", b"three"]);
    let mut writer = Vec::new();
    let report = process_filter_list(&mut reader, &mut writer, &PipelineOptions::default(), None)
        .await
        .unwrap();
    assert_eq!(writer, b"one\r\ntwo\rthree");
    assert_eq!(report.input_bytes, b"one\r\ntwo\rthree".len());

    let (output, _) = run(b"final\r", &PipelineOptions::default()).await;
    assert_eq!(output, "final\r");
}

#[tokio::test]
async fn invalid_utf8_oversized_line_and_invalid_limits_are_typed() {
    let mut reader = tokio::io::BufReader::new(&b"valid\n\xff"[..]);
    let mut writer = Vec::new();
    let error = process_filter_list(&mut reader, &mut writer, &PipelineOptions::default(), None)
        .await
        .expect_err("UTF-8");
    assert_eq!(error.kind(), PipelineErrorKind::InvalidUtf8);

    let options = PipelineOptions {
        parallel: parallel(1, 16, 4),
        ..PipelineOptions::default()
    };
    let mut reader = tokio::io::BufReader::new(&b"12345\n"[..]);
    let error = process_filter_list(&mut reader, &mut writer, &options, None)
        .await
        .expect_err("line");
    assert_eq!(error.kind(), PipelineErrorKind::LineTooLarge);
    assert_eq!(error.source_offset(), Some(0));

    for parallel in [
        ParallelOptions {
            max_tasks: 0,
            ..ParallelOptions::default()
        },
        ParallelOptions {
            max_tasks: 2,
            max_chunk_bytes: 1,
            max_line_bytes: 1,
            max_in_flight_bytes: 1,
            ..ParallelOptions::default()
        },
        ParallelOptions {
            max_tasks: usize::MAX,
            max_chunk_bytes: usize::MAX,
            max_line_bytes: 1,
            max_in_flight_bytes: usize::MAX,
            ..ParallelOptions::default()
        },
    ] {
        let options = PipelineOptions {
            parallel,
            ..PipelineOptions::default()
        };
        let mut reader = FailingOnRead;
        let error = process_filter_list(&mut reader, &mut Vec::new(), &options, None)
            .await
            .expect_err("configuration is checked first");
        assert_eq!(error.kind(), PipelineErrorKind::InvalidConfiguration);
    }
}

#[derive(Debug)]
struct FailingOnRead;

impl AsyncRead for FailingOnRead {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("must not read")))
    }
}

impl AsyncBufRead for FailingOnRead {
    fn poll_fill_buf(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        Poll::Ready(Err(io::Error::other("must not read")))
    }

    fn consume(self: Pin<&mut Self>, _amount: usize) {}
}

#[derive(Debug)]
struct FailingWriter {
    remaining: usize,
}

impl AsyncWrite for FailingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.remaining == 0 {
            return Poll::Ready(Err(io::Error::other("writer failure")));
        }
        let length = self.remaining.min(bytes.len());
        self.remaining -= length;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn reader_writer_and_cancellation_failures_are_typed() {
    let mut reader = SegmentedReader::failing(vec![b"one\n"]);
    let mut writer = Vec::new();
    let error = process_filter_list(&mut reader, &mut writer, &PipelineOptions::default(), None)
        .await
        .expect_err("reader");
    assert_eq!(error.kind(), PipelineErrorKind::Read);

    let mut reader = tokio::io::BufReader::new(&b"one\ntwo\n"[..]);
    let mut writer = FailingWriter { remaining: 1 };
    let error = process_filter_list(&mut reader, &mut writer, &PipelineOptions::default(), None)
        .await
        .expect_err("writer");
    assert_eq!(error.kind(), PipelineErrorKind::Write);

    let token = CancellationToken::new();
    token.cancel();
    let mut reader = FailingOnRead;
    let error = process_filter_list(
        &mut reader,
        &mut Vec::new(),
        &PipelineOptions::default(),
        Some(&token),
    )
    .await
    .expect_err("cancelled");
    assert_eq!(error.kind(), PipelineErrorKind::Cancellation);
}

#[tokio::test]
async fn shared_cancellation_wakes_all_pending_pipelines() {
    let token = CancellationToken::new();
    let first = {
        let token = token.clone();
        tokio::spawn(async move {
            process_filter_list(
                &mut NeverReader,
                &mut Vec::new(),
                &PipelineOptions::default(),
                Some(&token),
            )
            .await
            .expect_err("cancelled")
        })
    };
    let second = {
        let token = token.clone();
        tokio::spawn(async move {
            process_filter_list(
                &mut NeverReader,
                &mut Vec::new(),
                &PipelineOptions::default(),
                Some(&token),
            )
            .await
            .expect_err("cancelled")
        })
    };
    tokio::task::yield_now().await;
    token.cancel();
    for _ in 0..1_000 {
        if first.is_finished() && second.is_finished() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(first.is_finished(), "first pipeline was not woken");
    assert!(second.is_finished(), "second pipeline was not woken");
    assert_eq!(first.await.unwrap().kind(), PipelineErrorKind::Cancellation);
    assert_eq!(
        second.await.unwrap().kind(),
        PipelineErrorKind::Cancellation
    );
}

struct NeverReader;

impl AsyncRead for NeverReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncBufRead for NeverReader {
    fn poll_fill_buf(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        Poll::Pending
    }

    fn consume(self: Pin<&mut Self>, _amount: usize) {}
}

#[tokio::test]
async fn retained_diagnostics_obey_the_configured_bound() {
    let options = PipelineOptions {
        parallel: ParallelOptions {
            max_diagnostics: 2,
            max_diagnostic_bytes: 64 * 1024,
            max_in_flight_bytes: (6 * 128 + 64 * 1024) * 2,
            max_tasks: 1,
            max_chunk_bytes: 128,
            max_line_bytes: 128,
        },
        failure_policy: PipelineFailurePolicy::Tolerant,
        ..PipelineOptions::default()
    };
    let input = "ads$\n".repeat(32);
    let (_, report) = run(input.as_bytes(), &options).await;
    assert!(report.diagnostics.len() <= 2);
    assert!(report.truncated_diagnostics > 0);
    let retained = report
        .diagnostics
        .iter()
        .map(|diagnostic| std::mem::size_of_val(diagnostic) + diagnostic.message.len())
        .sum::<usize>();
    assert!(retained <= options.parallel.max_diagnostic_bytes);

    let diagnostic_bytes = std::mem::size_of::<PipelineDiagnostic>() + 8;
    let options = PipelineOptions {
        parallel: ParallelOptions {
            max_diagnostics: 1,
            max_diagnostic_bytes: diagnostic_bytes,
            max_in_flight_bytes: (6 * 1024 + diagnostic_bytes) * 2,
            max_tasks: 1,
            max_chunk_bytes: 1024,
            max_line_bytes: 1024,
        },
        failure_policy: PipelineFailurePolicy::Tolerant,
        ..PipelineOptions::default()
    };
    let (_, report) = run(b"ads$", &options).await;
    assert_eq!(report.diagnostics.len(), 1);
    assert!(report.diagnostics[0].message.len() <= 8);
    assert!(report.truncated_diagnostics > 0);
}

#[tokio::test]
async fn earlier_processing_error_precedes_later_reader_failure() {
    let options = PipelineOptions {
        parallel: parallel(1, 64, 64),
        ..PipelineOptions::default()
    };
    let mut reader = SegmentedReader::failing(vec![b"ads$\n"]);
    let mut writer = Vec::new();
    let error = process_filter_list(&mut reader, &mut writer, &options, None)
        .await
        .expect_err("strict parser error");
    assert_eq!(error.kind(), PipelineErrorKind::Processing);
    assert_eq!(error.stage(), Some(PipelineStage::Parse));
    assert_eq!(error.rule_index(), Some(0));
}

#[tokio::test]
async fn max_tasks_and_reorder_storage_stay_bounded() {
    let input: String = (0..128).map(|index| format!("rule-{index}\n")).collect();
    let options = PipelineOptions {
        parallel: parallel(2, 12, 32),
        ..PipelineOptions::default()
    };
    let (output, report) = run(input.as_bytes(), &options).await;
    assert_eq!(output, input);
    assert!(report.chunks >= 10);
    assert_eq!(report.input_rules, 129);
    options
        .parallel
        .checked()
        .expect("aggregate reservation checked");
}

#[tokio::test]
async fn generated_output_cannot_exceed_its_reserved_working_space() {
    let options = PipelineOptions {
        parallel: parallel(1, 16, 128),
        conversion: Some(
            ConversionOptions::default()
                .with_filter_list_trusted(true)
                .with_trusted_resource_eligible(true),
        ),
        ..PipelineOptions::default()
    };
    let source = format!("#$#{}", "log; ".repeat(20));
    assert!(source.len() < 128);
    let mut reader = tokio::io::BufReader::new(source.as_bytes());
    let mut writer = Vec::new();
    let error = process_filter_list(&mut reader, &mut writer, &options, None)
        .await
        .expect_err("expanded output must fit a bounded reservation");
    assert_eq!(error.kind(), PipelineErrorKind::Processing);
    assert!(error.message().contains("reservation"));
}

#[tokio::test]
async fn structured_selector_ast_nodes_are_preflighted_before_parsing() {
    let classes = (0..40).map(|_| ".a").collect::<String>();
    let source = format!("example.org$$div{classes}");
    let options = PipelineOptions {
        parallel: ParallelOptions {
            max_tasks: 1,
            max_chunk_bytes: 1024,
            max_line_bytes: 1024,
            max_diagnostics: 2,
            max_diagnostic_bytes: 4096,
            max_in_flight_bytes: (6 * 1024 + 4096) * 2,
        },
        parser: ParserOptions {
            parse_html_filtering_bodies: true,
            ..ParserOptions::default()
        },
        ..PipelineOptions::default()
    };
    let mut reader = tokio::io::BufReader::new(source.as_bytes());
    let error = process_filter_list(&mut reader, &mut Vec::new(), &options, None)
        .await
        .expect_err("selector AST reservation");
    assert_eq!(error.kind(), PipelineErrorKind::Processing);
    assert_eq!(error.stage(), Some(PipelineStage::Parse));
}

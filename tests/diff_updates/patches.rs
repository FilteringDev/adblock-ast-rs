use std::sync::{Arc, Mutex};

use adblock_ast::diff_updates::{
    DiffBlock, DiffDigestAlgorithm, DiffDirective, DiffField, DiffFieldRecord, DiffLineEnding,
    DiffPatch, DiffPatchGenerateOptions, DiffPatchGenerator, DiffPatchParseErrorHandler,
    DiffPatchParseErrorKind, DiffPatchParseMode, DiffPatchParseOptions, DiffPatchParser,
    DiffPayloadLine, RcsDiffGenerator, RcsEdit, RcsEditKind, generate_diff_patch, parse_diff_patch,
    parse_diff_patch_at,
};

const CHECKSUM: &str = "e3c9c883378dc2a3aec9f71578c849891243bc2c";
const SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn parses_bare_unsigned_rcs_and_consumes_add_payload_by_count() {
    let input = "a0 3\na1 7\ndiff name:payload lines:0\ndiff\n";
    let patch = parse_diff_patch(input).unwrap();
    assert_eq!(patch.blocks().len(), 1);
    assert!(patch.blocks()[0].directive().is_none());
    assert_eq!(patch.blocks()[0].edits().len(), 1);
    let edit = &patch.blocks()[0].edits()[0];
    assert_eq!(edit.kind(), RcsEditKind::Add);
    assert_eq!(edit.count(), 3);
    assert_eq!(
        edit.payload()
            .iter()
            .map(DiffPayloadLine::text)
            .collect::<Vec<_>>(),
        ["a1 7", "diff name:payload lines:0", "diff"]
    );
    assert_eq!(generate_diff_patch(&patch).unwrap(), input);
    assert_eq!(
        RcsDiffGenerator::generate(patch.blocks()[0].edits()).unwrap(),
        input
    );
}

#[test]
fn parses_directives_batches_unknown_fields_and_digest_spelling() {
    let input = format!(
        "diff name:list1 checksum:{CHECKSUM} future:value lines:4 sha256:{SHA256}\r\n\
d2 1\r\n\
a2 2\r\n\
diff name:payload\r\n\
a9 1\r\n\
diff name:list2 checksum:{CHECKSUM} lines:0\r\n"
    );
    let patch = parse_diff_patch(&input).unwrap();
    assert_eq!(patch.blocks().len(), 2);
    let directive = patch.blocks()[0].directive().unwrap();
    assert_eq!(directive.name(), Some("list1"));
    assert_eq!(directive.checksum(), Some(CHECKSUM));
    assert_eq!(directive.sha256(), Some(SHA256));
    assert_eq!(directive.lines(), Some(4));
    assert!(matches!(
        directive.fields()[2].field(),
        DiffField::Unknown { .. }
    ));
    assert_eq!(
        patch.blocks()[0].edits()[1].payload()[0].text(),
        "diff name:payload"
    );
    let analysis = patch.analysis();
    assert_eq!(analysis.batch_names(), ["list1", "list2"]);
    assert_eq!(analysis.operation_count(), 2);
    assert_eq!(analysis.added_line_count(), 2);
    assert_eq!(analysis.deleted_line_count(), 1);
    assert_eq!(
        analysis.digest_algorithms(),
        [DiffDigestAlgorithm::Sha1, DiffDigestAlgorithm::Sha256]
    );
    assert!(analysis.has_directives());
    assert!(analysis.is_validation_ready());
    assert_eq!(
        DiffPatchGenerator::generate_preserving_raw(&patch).unwrap(),
        input
    );
}

#[test]
fn frames_lines_by_lf_and_preserves_unterminated_and_crlf_payload() {
    let crlf = format!("diff checksum:{CHECKSUM} lines:2\r\na0 1\r\nx\r\n");
    let patch = parse_diff_patch(&crlf).unwrap();
    let payload = &patch.blocks()[0].edits()[0].payload()[0];
    assert_eq!(payload.line_ending(), DiffLineEnding::CrLf);
    assert_eq!(payload.text(), "x");

    let unterminated = "diff lines:1\na0 1\nlast";
    let patch = parse_diff_patch(unterminated).unwrap();
    assert_eq!(
        patch.blocks()[0].edits()[0].payload()[0].line_ending(),
        DiffLineEnding::Unterminated
    );
    assert_eq!(
        DiffPatchGenerator::generate_preserving_raw(&patch).unwrap(),
        unterminated
    );
    assert_eq!(generate_diff_patch(&patch).unwrap(), unterminated);
}

#[test]
fn strict_errors_and_tolerant_records_are_inapplicable() {
    let duplicate = "diff name:a name:b lines:0\n";
    assert_eq!(
        DiffPatchParser::parse(duplicate)
            .expect_err("duplicate")
            .kind(),
        DiffPatchParseErrorKind::DuplicateField
    );

    let errors = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&errors);
    let handler: Arc<DiffPatchParseErrorHandler> = Arc::new(move |error| {
        captured.lock().unwrap().push(error.kind());
    });
    let options = DiffPatchParseOptions {
        mode: DiffPatchParseMode::Tolerant,
        ..DiffPatchParseOptions::default().with_parse_error_handler(handler)
    };
    let patch = DiffPatchParser::parse_with_options(duplicate, &options).unwrap();
    assert!(!patch.is_applicable());
    assert!(!patch.blocks()[0].is_applicable());
    assert_eq!(
        errors.lock().unwrap().as_slice(),
        [DiffPatchParseErrorKind::DuplicateField]
    );
    assert!(DiffPatchGenerator::generate(&patch).is_err());

    for (input, kind) in [
        ("diff name:x\n", DiffPatchParseErrorKind::MissingLines),
        ("a0 0\n", DiffPatchParseErrorKind::InvalidCount),
        ("a0 2\nonly\n", DiffPatchParseErrorKind::TruncatedPayload),
        (
            "a0 1\rbogus\npayload\n",
            DiffPatchParseErrorKind::InvalidLineEnding,
        ),
    ] {
        let error = parse_diff_patch(input).expect_err(input);
        assert_eq!(error.kind(), kind, "{input}");
    }
}

#[test]
fn rejects_malformed_counts_framing_and_preserves_unknown_order() {
    for input in [
        "diff lines:x\n",
        "diff lines:1844674407370955161600000\n",
        "diff lines:3\na0 1\nx\n",
        "d0 x\n",
    ] {
        assert!(parse_diff_patch(input).is_err(), "{input}");
    }
    let input = "diff z:last a:first lines:0 q:middle\n";
    let patch = parse_diff_patch(input).unwrap();
    let names: Vec<_> = patch.blocks()[0]
        .directive()
        .unwrap()
        .fields()
        .iter()
        .map(|field| field.field().name())
        .collect();
    assert_eq!(names, ["z", "a", "lines", "q"]);
    assert_eq!(generate_diff_patch(&patch).unwrap(), input);
}

#[test]
fn tracks_utf8_spans_offsets_capacity_and_empty_input() {
    assert!(parse_diff_patch("").unwrap().is_empty());
    let input = "diff name:ré lines:0\n";
    assert!(parse_diff_patch(input).is_err());

    let input = "a0 1\né\n";
    let patch = parse_diff_patch_at(input, 10).unwrap();
    let span = patch.source().span.unwrap();
    assert_eq!(span.start(), 10);
    assert_eq!(span.end(), 10 + input.len());
    let edit = &patch.blocks()[0].edits()[0];
    assert_eq!(edit.source().span.unwrap().start(), 10);
    assert_eq!(edit.source().span.unwrap().end(), 10 + input.len());
    let payload = &edit.payload()[0];
    assert_eq!(payload.source().span.unwrap().end(), 10 + input.len());

    let options = DiffPatchParseOptions {
        max_source_bytes: 4,
        ..DiffPatchParseOptions::default()
    };
    assert_eq!(
        DiffPatchParser::parse_with_options("a0 1\nx\n", &options)
            .expect_err("capacity")
            .kind(),
        DiffPatchParseErrorKind::CapacityOverflow
    );
}

#[test]
fn constructs_canonical_directed_ast_and_bounds_generation() {
    let directive = DiffDirective::new(vec![
        DiffFieldRecord::new(DiffField::Unknown {
            name: "future".to_owned(),
            value: "kept".to_owned(),
        }),
        DiffFieldRecord::new(DiffField::Lines(2)),
    ]);
    let block = DiffBlock::directed(
        directive,
        vec![RcsEdit::add(
            0,
            vec![DiffPayloadLine::new("x", DiffLineEnding::Lf)],
        )],
    );
    let patch = DiffPatch::new(vec![block]);
    assert_eq!(
        generate_diff_patch(&patch).unwrap(),
        "diff future:kept lines:2\na0 1\nx\n"
    );
    let options = DiffPatchGenerateOptions {
        max_output_bytes: 3,
        preserve_raw: false,
        ..DiffPatchGenerateOptions::default()
    };
    assert!(DiffPatchGenerator::generate_with_options(&patch, &options).is_err());
}

#[test]
fn parse_at_offset_overflow_is_an_error_without_panicking() {
    for options in [
        DiffPatchParseOptions::default(),
        DiffPatchParseOptions {
            mode: DiffPatchParseMode::Tolerant,
            max_source_bytes: 0,
            ..DiffPatchParseOptions::default()
        },
    ] {
        let error = DiffPatchParser::parse_at_with_options("x", usize::MAX, &options)
            .expect_err("overflow");
        assert_eq!(error.kind(), DiffPatchParseErrorKind::CapacityOverflow);
        assert!(error.span().is_none());
    }
}

#[test]
fn lines_framing_retains_an_unterminated_final_control_record() {
    let input = "diff lines:0\nd7 1";
    let patch = parse_diff_patch(input).unwrap();
    assert!(patch.is_applicable());
    let edit = &patch.blocks()[0].edits()[0];
    assert_eq!(edit.kind(), RcsEditKind::Delete);
    assert_eq!(edit.line_ending(), DiffLineEnding::Unterminated);
    assert_eq!(generate_diff_patch(&patch).unwrap(), input);

    let invalid = parse_diff_patch("diff lines:1\nd7 1").expect_err("missing LF");
    assert_eq!(invalid.kind(), DiffPatchParseErrorKind::InvalidFraming);
}

#[test]
fn generation_rejects_nonsole_unsigned_and_nonfinal_unterminated_payload() {
    let unsigned = DiffPatch::new(vec![
        DiffBlock::unsigned(vec![RcsEdit::delete(0, 1)]),
        DiffBlock::directed(
            DiffDirective::new(vec![DiffFieldRecord::new(DiffField::Lines(0))]),
            Vec::new(),
        ),
    ]);
    assert!(!unsigned.is_applicable());
    assert!(DiffPatchGenerator::generate(&unsigned).is_err());

    let unterminated = DiffPatch::new(vec![
        DiffBlock::directed(
            DiffDirective::new(vec![DiffFieldRecord::new(DiffField::Lines(1))]),
            vec![RcsEdit::add(
                0,
                vec![DiffPayloadLine::new("x", DiffLineEnding::Unterminated)],
            )],
        ),
        DiffBlock::directed(
            DiffDirective::new(vec![DiffFieldRecord::new(DiffField::Lines(0))]),
            Vec::new(),
        ),
    ]);
    assert!(!unterminated.is_applicable());
    assert!(DiffPatchGenerator::generate(&unterminated).is_err());
}

#[test]
fn analysis_counts_saturate_for_constructed_extreme_values() {
    let patch = DiffPatch::new(vec![DiffBlock::unsigned(vec![
        RcsEdit::delete(0, usize::MAX),
        RcsEdit::delete(0, usize::MAX),
    ])]);
    let analysis = patch.analysis();
    assert_eq!(analysis.deleted_line_count(), usize::MAX);
    assert_eq!(analysis.added_line_count(), 0);
    assert_eq!(analysis.operation_count(), 2);
}

#[test]
fn tolerant_framing_and_missing_lines_callbacks_fire_once() {
    for (input, expected) in [
        ("diff name:x\n", DiffPatchParseErrorKind::MissingLines),
        (
            "diff lines:1\nd1 1",
            DiffPatchParseErrorKind::InvalidFraming,
        ),
    ] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&seen);
        let handler: Arc<DiffPatchParseErrorHandler> =
            Arc::new(move |error| captured.lock().unwrap().push(error.kind()));
        let options = DiffPatchParseOptions {
            mode: DiffPatchParseMode::Tolerant,
            ..DiffPatchParseOptions::default().with_parse_error_handler(handler)
        };
        let patch = DiffPatchParser::parse_with_options(input, &options).unwrap();
        assert!(!patch.is_applicable());
        assert_eq!(seen.lock().unwrap().as_slice(), [expected], "{input}");
    }
}

#[test]
fn constructed_invalid_structures_are_not_applicable_or_validation_ready() {
    let valid_line = DiffFieldRecord::new(DiffField::Lines(0));
    let cases = [
        DiffBlock::directed(DiffDirective::new(vec![]), Vec::new()),
        DiffBlock::directed(
            DiffDirective::new(vec![
                DiffFieldRecord::new(DiffField::Lines(0)),
                DiffFieldRecord::new(DiffField::Lines(0)),
            ]),
            Vec::new(),
        ),
        DiffBlock::directed(
            DiffDirective::new(vec![DiffFieldRecord::new(DiffField::Name(
                "bad name".to_owned(),
            ))]),
            Vec::new(),
        ),
        DiffBlock::directed(
            DiffDirective::new(vec![valid_line]),
            vec![RcsEdit::delete(0, 0)],
        ),
        DiffBlock::directed(
            DiffDirective::new(vec![DiffFieldRecord::new(DiffField::Lines(1))]),
            vec![RcsEdit::add(
                0,
                vec![DiffPayloadLine::new("embedded\nline", DiffLineEnding::Lf)],
            )],
        ),
    ];

    for block in cases {
        assert!(!block.is_applicable());
        let patch = DiffPatch::new(vec![block]);
        assert!(!patch.is_applicable());
        assert!(!patch.analysis().is_validation_ready());
        assert!(DiffPatchGenerator::generate(&patch).is_err());
    }
}

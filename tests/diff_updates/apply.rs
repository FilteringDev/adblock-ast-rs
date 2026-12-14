use adblock_ast::diff_updates::{
    AppliedDiff, DiffApplyErrorKind, DiffApplyResource, DiffDigestAlgorithm, DiffLineEnding,
    DiffPatch, DiffPatchApplier, DiffPatchApplyOptions, DiffPatchParseMode, DiffPatchParseOptions,
    DiffPatchParser, DiffPayloadLine, RcsEdit, calculate_diff_digest, parse_diff_patch,
    parse_diff_patch_at,
};
use adblock_ast::errors::DiffApplyErrorKind as PublicDiffApplyErrorKind;

fn signed_patch(resource: Option<&str>, body: &str, output: &[u8]) -> DiffPatch {
    let name = resource.map_or_else(String::new, |name| format!("name:{name} "));
    let checksum = calculate_diff_digest(DiffDigestAlgorithm::Sha1, output).to_lower_hex();
    let sha256 = calculate_diff_digest(DiffDigestAlgorithm::Sha256, output).to_lower_hex();
    parse_diff_patch(format!(
        "diff {name}checksum:{checksum} lines:{} sha256:{sha256}\n{body}",
        body.bytes().filter(|byte| *byte == b'\n').count()
    ))
    .unwrap()
}

#[test]
fn applies_add_delete_replace_and_moving_original_offsets_exactly() {
    let base = b"a\r\nb\nc\rd";
    let patch = parse_diff_patch("d2 1\na2 2\nX\r\nY\na4 1\nZ\n").unwrap();
    let applied = DiffPatchApplier::apply(base, &patch).unwrap();

    assert_eq!(applied.bytes(), b"a\r\nX\r\nY\nc\rdZ\n");
    assert_eq!(applied.edits_applied(), 3);
    assert!(!applied.verification().has_expectations());
}

#[test]
fn reference_style_replacement_uses_delete_then_add_original_coordinates() {
    let patch = parse_diff_patch("d1 3\na3 3\nx\ny\nz\n").unwrap();
    let applied = DiffPatchApplier::apply(b"a\nb\nc\n", &patch).unwrap();
    assert_eq!(applied.bytes(), b"x\ny\nz\n");
}

#[test]
fn preserves_mixed_eol_bare_cr_invalid_utf8_and_final_unterminated_data() {
    let base = [0xff, b'\r', b'x', b'\n', b'y'];
    let patch = parse_diff_patch("a0 1\nhead\r\nd3 1\na3 1\nlast").unwrap();
    let applied = DiffPatchApplier::apply(base, &patch).unwrap();

    assert_eq!(applied.bytes(), b"head\r\n\xff\rx\nlast");
    assert_eq!(applied.into_bytes(), b"head\r\n\xff\rx\nlast");
}

#[test]
fn preserves_final_newline_transitions_in_added_payload() {
    let terminated = parse_diff_patch("d1 1\na1 1\nonly\n").unwrap();
    assert_eq!(
        DiffPatchApplier::apply(b"old", &terminated)
            .unwrap()
            .bytes(),
        b"only\n"
    );

    let unterminated = parse_diff_patch("d1 1\na1 1\nonly").unwrap();
    assert_eq!(
        DiffPatchApplier::apply(b"old\n", &unterminated)
            .unwrap()
            .bytes(),
        b"only"
    );
}

#[test]
fn verifies_unsigned_sha1_and_sha256_candidates_exactly() {
    let output = b"abc\r\ndef";
    let body = "a0 2\nabc\r\ndef";
    let signed = signed_patch(None, body, output);
    let applied = DiffPatchApplier::apply([], &signed).unwrap();
    assert_eq!(applied.bytes(), output);
    assert!(applied.verification().is_match());
    assert_eq!(applied.verification().comparisons().len(), 2);

    let unsigned_directive = parse_diff_patch("diff lines:2\na0 1\nabc\n").unwrap();
    let applied = DiffPatchApplier::apply([], &unsigned_directive).unwrap();
    assert_eq!(applied.bytes(), b"abc\n");
    assert!(!applied.verification().has_expectations());
}

#[test]
fn reports_every_digest_mismatch_without_exposing_a_candidate() {
    let checksum = "0".repeat(40);
    let sha256 = "0".repeat(64);
    let patch = parse_diff_patch(format!(
        "diff checksum:{checksum} lines:2 sha256:{sha256}\na0 1\nabc\n"
    ))
    .unwrap();
    let error = DiffPatchApplier::apply([], &patch).unwrap_err();

    assert_eq!(error.kind(), DiffApplyErrorKind::DigestMismatch);
    assert_eq!(
        error
            .digest_mismatches()
            .iter()
            .map(|mismatch| mismatch.algorithm())
            .collect::<Vec<_>>(),
        [DiffDigestAlgorithm::Sha1, DiffDigestAlgorithm::Sha256]
    );
    assert!(error.span().is_some());
}

#[test]
fn exact_named_selection_and_atomic_batch_apply_every_match() {
    let patch_a = signed_patch(Some("list-a"), "a0 1\nA\n", b"A\n");
    let patch_b = signed_patch(Some("list-b"), "a0 1\nB", b"B");
    let body_a = patch_a.source().raw.as_deref().unwrap();
    let body_b = patch_b.source().raw.as_deref().unwrap();
    let batch = parse_diff_patch(format!("{body_a}{body_b}")).unwrap();
    let resources = [
        DiffApplyResource::named("missing", b"ignored"),
        DiffApplyResource::named("list-b", b""),
        DiffApplyResource::named("list-a", b""),
    ];

    let selected = DiffPatchApplier::apply_named([], &batch, "list-b").unwrap();
    assert_eq!(selected.resource_name(), Some("list-b"));
    assert_eq!(selected.bytes(), b"B");

    let applied = DiffPatchApplier::apply_batch(&batch, &resources).unwrap();
    assert_eq!(
        applied
            .iter()
            .map(|result| (result.resource_name(), result.bytes()))
            .collect::<Vec<_>>(),
        [(Some("list-b"), b"B".as_slice()), (Some("list-a"), b"A\n")]
    );
}

#[test]
fn batch_rejects_no_match_duplicate_patch_and_duplicate_resource_names() {
    let patch = parse_diff_patch(
        "diff name:a lines:0\n\
         diff name:a lines:0\n",
    )
    .unwrap();
    let duplicate_patch =
        DiffPatchApplier::apply_batch(&patch, &[DiffApplyResource::named("a", b"")]).unwrap_err();
    assert_eq!(duplicate_patch.kind(), DiffApplyErrorKind::DuplicateName);
    assert_eq!(duplicate_patch.duplicate_name(), Some("a"));

    let valid = parse_diff_patch("diff name:a lines:0\n").unwrap();
    let duplicate_resources = DiffPatchApplier::apply_batch(
        &valid,
        &[
            DiffApplyResource::named("a", b""),
            DiffApplyResource::named("a", b""),
        ],
    )
    .unwrap_err();
    assert_eq!(
        duplicate_resources.kind(),
        DiffApplyErrorKind::DuplicateName
    );

    let no_match =
        DiffPatchApplier::apply_batch(&valid, &[DiffApplyResource::named("other", b"unchanged")])
            .unwrap_err();
    assert_eq!(no_match.kind(), PublicDiffApplyErrorKind::NoMatch);
}

#[test]
fn batch_digest_failure_aborts_all_owned_results() {
    let a = signed_patch(Some("a"), "a0 1\nA\n", b"A\n");
    let a_raw = a.source().raw.as_deref().unwrap();
    let batch = parse_diff_patch(format!(
        "{a_raw}diff name:b checksum:{} lines:2\na0 1\nB\n",
        "0".repeat(40)
    ))
    .unwrap();
    let resources = [
        DiffApplyResource::named("a", b""),
        DiffApplyResource::named("b", b""),
    ];
    let result = DiffPatchApplier::apply_batch(&batch, &resources);

    assert_eq!(
        result.expect_err("second candidate must fail").kind(),
        DiffApplyErrorKind::DigestMismatch
    );
    assert_eq!(resources[0].bytes(), b"");
    assert_eq!(resources[1].bytes(), b"");
}

#[test]
fn rejects_invalid_ranges_monotonicity_zero_counts_and_tolerant_records() {
    for (body, kind) in [
        ("d4 1\n", DiffApplyErrorKind::OutOfRange),
        ("d2 1\na1 1\nx\n", DiffApplyErrorKind::NonMonotonic),
        ("d1 1\nd1 1\n", DiffApplyErrorKind::NonMonotonic),
    ] {
        let patch = parse_diff_patch(body).unwrap();
        assert_eq!(
            DiffPatchApplier::apply(b"a\nb\nc\n", &patch)
                .unwrap_err()
                .kind(),
            kind
        );
    }

    let zero = DiffPatch::new(vec![adblock_ast::diff_updates::DiffBlock::unsigned(vec![
        RcsEdit::delete(1, 0),
    ])]);
    assert_eq!(
        DiffPatchApplier::apply(b"x\n", &zero).unwrap_err().kind(),
        DiffApplyErrorKind::InvalidPatch
    );

    let options = DiffPatchParseOptions {
        mode: DiffPatchParseMode::Tolerant,
        ..DiffPatchParseOptions::default()
    };
    let malformed = DiffPatchParser::parse_with_options("diff lines:bad\n", &options).unwrap();
    assert_eq!(
        DiffPatchApplier::apply(b"", &malformed).unwrap_err().kind(),
        DiffApplyErrorKind::InvalidPatch
    );
}

#[test]
fn propagates_edit_spans_and_enforces_all_capacity_bounds() {
    let patch = parse_diff_patch_at("d2 1\n", 100).unwrap();
    let error = DiffPatchApplier::apply(b"x\n", &patch).unwrap_err();
    assert_eq!(error.kind(), DiffApplyErrorKind::OutOfRange);
    assert_eq!(error.span().unwrap().start(), 100);

    let cases = [
        DiffPatchApplyOptions {
            max_input_bytes: 0,
            ..DiffPatchApplyOptions::default()
        },
        DiffPatchApplyOptions {
            max_output_bytes: 0,
            ..DiffPatchApplyOptions::default()
        },
        DiffPatchApplyOptions {
            max_edits: 0,
            ..DiffPatchApplyOptions::default()
        },
        DiffPatchApplyOptions {
            max_lines: 0,
            ..DiffPatchApplyOptions::default()
        },
    ];
    let patch = parse_diff_patch("a0 1\nx\n").unwrap();
    for options in cases {
        assert_eq!(
            DiffPatchApplier::apply_with_options(b"x", &patch, &options)
                .unwrap_err()
                .kind(),
            DiffApplyErrorKind::CapacityOverflow
        );
    }

    let batch = parse_diff_patch("diff name:x lines:0\n").unwrap();
    let resources = [
        DiffApplyResource::named("x", b""),
        DiffApplyResource::named("other", b""),
    ];
    let options = DiffPatchApplyOptions {
        max_resources: 1,
        ..DiffPatchApplyOptions::default()
    };
    assert_eq!(
        DiffPatchApplier::apply_batch_with_options(&batch, &resources, &options)
            .unwrap_err()
            .kind(),
        DiffApplyErrorKind::CapacityOverflow
    );
}

#[test]
fn constructed_payload_line_endings_are_result_bytes_not_parser_line_syntax() {
    let output = parse_diff_patch("a0 3\na\r\nb\nc").unwrap();
    let applied: AppliedDiff = DiffPatchApplier::apply([], &output).unwrap();
    assert_eq!(applied.bytes(), b"a\r\nb\nc");

    let constructed = DiffPatch::new(vec![adblock_ast::diff_updates::DiffBlock::unsigned(vec![
        RcsEdit::add(
            0,
            vec![
                DiffPayloadLine::new("a", DiffLineEnding::CrLf),
                DiffPayloadLine::new("b", DiffLineEnding::Lf),
                DiffPayloadLine::new("c", DiffLineEnding::Unterminated),
            ],
        ),
    ])]);
    assert_eq!(
        DiffPatchApplier::apply([], &constructed).unwrap().bytes(),
        b"a\r\nb\nc"
    );
}

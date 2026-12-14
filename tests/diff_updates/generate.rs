use adblock_ast::diff_updates::{
    DiffDigestAlgorithm, DiffPatchApplier, DiffPatchDigestConfig, DiffPatchEqualPolicy,
    DiffPatchGenerateOptions, DiffPatchGenerationErrorKind, DiffPatchGenerator, RcsEditKind,
    parse_diff_patch,
};

fn round_trip(source: &[u8], target: &[u8], options: &DiffPatchGenerateOptions) {
    let patch = DiffPatchGenerator::between_with_options(source, target, None, options).unwrap();
    let applied = DiffPatchApplier::apply(source, &patch).unwrap();
    assert_eq!(
        applied.bytes(),
        target,
        "source={source:?}, target={target:?}"
    );
    let first = DiffPatchGenerator::generate_bytes_with_options(&patch, options).unwrap();
    let second = DiffPatchGenerator::between_with_options(source, target, None, options).unwrap();
    assert_eq!(
        first,
        DiffPatchGenerator::generate_bytes_with_options(&second, options).unwrap()
    );
    if !first.is_empty()
        && let Ok(text) = std::str::from_utf8(&first)
    {
        let reparsed = parse_diff_patch(text).unwrap();
        assert_eq!(
            DiffPatchApplier::apply(source, &reparsed).unwrap().bytes(),
            target
        );
    }
}

#[test]
fn generates_deterministic_original_coordinate_replacements_and_command_payloads() {
    let source = b"one\ntwo\nthree\nfour\n";
    let target = b"one\ndiff\n\0a1 7\nfour\n";
    let patch = DiffPatchGenerator::between(source, target, None).unwrap();
    let edits = patch.blocks()[0].edits();
    assert_eq!(
        edits
            .iter()
            .map(|edit| (edit.kind(), edit.position(), edit.count()))
            .collect::<Vec<_>>(),
        [(RcsEditKind::Delete, 2, 2), (RcsEditKind::Add, 3, 2)]
    );
    assert_eq!(
        DiffPatchGenerator::generate_bytes(&patch).unwrap(),
        format!(
            "diff checksum:{} lines:4\nd2 2\na3 2\ndiff\n\0a1 7\n",
            adblock_ast::diff_updates::calculate_diff_digest(DiffDigestAlgorithm::Sha1, target)
                .to_lower_hex()
        )
        .as_bytes()
    );
    assert_eq!(
        DiffPatchApplier::apply(source, &patch).unwrap().bytes(),
        target
    );
}

#[test]
fn round_trips_repeats_inserts_deletes_and_reorderings() {
    let options = DiffPatchGenerateOptions::default().with_digests(DiffPatchDigestConfig::None);
    for (source, target) in [
        (b"a\na\nb\n".as_slice(), b"a\nb\na\n".as_slice()),
        (b"a\nb\nc\n", b"a\nnew\nb\nc\n"),
        (b"a\nb\nc\n", b"a\nc\n"),
        (b"a\nb\nc\n", b"c\nb\na\n"),
        (b"x\nx\nx\n", b"x\n"),
        (b"", b"a\nb\n"),
        (b"a\nb\n", b""),
    ] {
        round_trip(source, target, &options);
    }
}

#[test]
fn preserves_all_exact_eol_non_utf8_and_final_newline_states() {
    let options =
        DiffPatchGenerateOptions::default().with_digests(DiffPatchDigestConfig::Sha1AndSha256);
    let cases: &[(&[u8], &[u8])] = &[
        (b"a\r\nb\nc\rd", b"a\r\nx\ry\n"),
        (b"old\n", b"new"),
        (b"old", b"new\n"),
        (b"same\rkeep\n", b"same\rkeep\n"),
        (b"\xff\r\nbase\n", b"\xff\r\nadded\x80\nbase"),
        (b"a\nold\r", b"a\nnew\r"),
    ];
    for &(source, target) in cases {
        round_trip(source, target, &options);
    }
    let binary = DiffPatchGenerator::between(b"", b"\xff\x80\n", Some("binary")).unwrap();
    assert_eq!(
        DiffPatchGenerator::generate_bytes(&binary).unwrap(),
        [
            b"diff name:binary checksum:".as_slice(),
            adblock_ast::diff_updates::calculate_diff_digest(
                DiffDigestAlgorithm::Sha1,
                b"\xff\x80\n"
            )
            .to_lower_hex()
            .as_bytes(),
            b" lines:2\na0 1\n\xff\x80\n".as_slice(),
        ]
        .concat()
    );
    assert_eq!(
        DiffPatchApplier::apply_named([], &binary, "binary")
            .unwrap()
            .bytes(),
        b"\xff\x80\n"
    );
}

#[test]
fn exhaustive_small_generated_corpus_round_trips() {
    let options = DiffPatchGenerateOptions::default().with_digests(DiffPatchDigestConfig::None);
    let mut snapshots = vec![Vec::new()];
    for length in 1..=3 {
        for mask in 0..(1 << length) {
            let mut bytes = Vec::new();
            for index in 0..length {
                bytes.extend_from_slice(if mask & (1 << index) == 0 {
                    b"a\n"
                } else {
                    b"b\n"
                });
            }
            snapshots.push(bytes.clone());
            bytes.pop();
            snapshots.push(bytes);
        }
    }
    for source in &snapshots {
        for target in &snapshots {
            round_trip(source, target, &options);
        }
    }
}

#[test]
fn large_prefix_change_stays_linear_in_the_matching_region() {
    let source = b"same\n".repeat(50_000);
    let mut target = source.clone();
    target.extend_from_slice(b"inserted");
    let options = DiffPatchGenerateOptions::default()
        .with_digests(DiffPatchDigestConfig::None)
        .with_max_internal_work(50_001);
    round_trip(&source, &target, &options);
}

#[test]
fn equal_snapshots_obey_explicit_directive_policy() {
    let source = b"same\r\n";
    let empty = DiffPatchGenerator::between(source, source, Some("same")).unwrap();
    assert_eq!(empty.blocks().len(), 1);
    assert!(empty.blocks()[0].directive().is_none());
    assert!(empty.blocks()[0].edits().is_empty());
    assert!(
        DiffPatchGenerator::generate_bytes(&empty)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        DiffPatchApplier::apply(source, &empty).unwrap().bytes(),
        source
    );

    let options = DiffPatchGenerateOptions::default()
        .with_equal_policy(DiffPatchEqualPolicy::Directive)
        .with_digests(DiffPatchDigestConfig::Sha1AndSha256);
    let directed =
        DiffPatchGenerator::between_with_options(source, source, Some("same"), &options).unwrap();
    let directive = directed.blocks()[0].directive().unwrap();
    assert_eq!(directive.name(), Some("same"));
    assert_eq!(directive.lines(), Some(0));
    assert!(directive.checksum().is_some());
    assert!(directive.sha256().is_some());
    assert_eq!(
        DiffPatchApplier::apply_named(source, &directed, "same")
            .unwrap()
            .bytes(),
        source
    );
}

#[test]
fn equal_directive_policy_without_name_or_digest_emits_lines_zero() {
    let options = DiffPatchGenerateOptions::default()
        .with_equal_policy(DiffPatchEqualPolicy::Directive)
        .with_digests(DiffPatchDigestConfig::None);
    let patch =
        DiffPatchGenerator::between_with_options(b"same\n", b"same\n", None, &options).unwrap();
    let directive = patch.blocks()[0].directive().expect("directed block");
    assert!(patch.blocks()[0].edits().is_empty());
    assert_eq!(directive.name(), None);
    assert_eq!(directive.checksum(), None);
    assert_eq!(directive.sha256(), None);
    assert_eq!(directive.lines(), Some(0));
    assert_eq!(
        DiffPatchGenerator::generate_bytes_with_options(&patch, &options).unwrap(),
        b"diff lines:0\n"
    );
    assert_eq!(
        DiffPatchApplier::apply(b"same\n", &patch).unwrap().bytes(),
        b"same\n"
    );
}

#[test]
fn zero_limits_allow_only_attempted_no_work_empty_results() {
    let options = DiffPatchGenerateOptions {
        max_lines: 0,
        max_edits: 0,
        max_internal_work: 0,
        max_output_bytes: 0,
        ..DiffPatchGenerateOptions::default()
    };
    let patch = DiffPatchGenerator::between_with_options([], [], None, &options).unwrap();
    assert!(patch.blocks()[0].edits().is_empty());
    assert!(
        DiffPatchGenerator::generate_bytes_with_options(&patch, &options)
            .unwrap()
            .is_empty()
    );

    let capacity_cases = [
        (
            DiffPatchGenerateOptions::default().with_max_lines(0),
            b"x\n".as_slice(),
            b"x\n".as_slice(),
        ),
        (
            DiffPatchGenerateOptions::default().with_max_edits(0),
            b"".as_slice(),
            b"x\n".as_slice(),
        ),
        (
            DiffPatchGenerateOptions::default().with_max_output_bytes(0),
            b"".as_slice(),
            b"x\n".as_slice(),
        ),
    ];
    for (options, source, target) in capacity_cases {
        assert_eq!(
            DiffPatchGenerator::between_with_options(source, target, None, &options)
                .unwrap_err()
                .kind(),
            DiffPatchGenerationErrorKind::CapacityOverflow
        );
    }
    let no_work = DiffPatchGenerateOptions::default().with_max_internal_work(0);
    assert_eq!(
        DiffPatchGenerator::between_with_options(b"a\n", b"x\n", None, &no_work)
            .unwrap_err()
            .kind(),
        DiffPatchGenerationErrorKind::WorkLimitExceeded
    );
}

#[test]
fn equal_snapshots_validate_line_capacity_before_the_empty_fast_path() {
    let options = DiffPatchGenerateOptions::default().with_max_lines(0);
    let error = DiffPatchGenerator::between_with_options(b"x\n", b"x\n", None, &options)
        .expect_err("one equal line must exceed the zero-line limit");
    assert_eq!(error.kind(), DiffPatchGenerationErrorKind::CapacityOverflow);
}

#[test]
fn rejects_name_framing_and_each_generator_capacity() {
    assert_eq!(
        DiffPatchGenerator::between([], [], Some("bad name"))
            .unwrap_err()
            .kind(),
        DiffPatchGenerationErrorKind::InvalidInput
    );

    let cases = [
        DiffPatchGenerateOptions::default().with_max_bytes(1),
        DiffPatchGenerateOptions::default().with_max_lines(1),
        DiffPatchGenerateOptions::default().with_max_edits(1),
        DiffPatchGenerateOptions::default().with_max_internal_work(1),
        DiffPatchGenerateOptions::default().with_max_output_bytes(1),
    ];
    let expected = [
        DiffPatchGenerationErrorKind::CapacityOverflow,
        DiffPatchGenerationErrorKind::CapacityOverflow,
        DiffPatchGenerationErrorKind::CapacityOverflow,
        DiffPatchGenerationErrorKind::WorkLimitExceeded,
        DiffPatchGenerationErrorKind::CapacityOverflow,
    ];
    for (options, kind) in cases.into_iter().zip(expected) {
        assert_eq!(
            DiffPatchGenerator::between_with_options(b"a\nb\n", b"x\ny\nz\n", None, &options)
                .unwrap_err()
                .kind(),
            kind
        );
    }

    round_trip(
        b"keep\nx\rmiddle\n",
        b"keep\nnew\rmiddle\n",
        &DiffPatchGenerateOptions::default().with_digests(DiffPatchDigestConfig::None),
    );
}

#[test]
fn digest_configuration_cannot_request_sha256_without_sha1() {
    let configurations = [
        DiffPatchDigestConfig::None,
        DiffPatchDigestConfig::Sha1,
        DiffPatchDigestConfig::Sha1AndSha256,
    ];
    for configuration in configurations {
        let options = DiffPatchGenerateOptions::default().with_digests(configuration);
        let patch = DiffPatchGenerator::between_with_options(b"", b"x\n", None, &options).unwrap();
        let directive = patch.blocks()[0].directive();
        match configuration {
            DiffPatchDigestConfig::None => assert!(directive.is_none()),
            DiffPatchDigestConfig::Sha1 => {
                let directive = directive.unwrap();
                assert!(directive.checksum().is_some());
                assert!(directive.sha256().is_none());
            }
            DiffPatchDigestConfig::Sha1AndSha256 => {
                let directive = directive.unwrap();
                assert!(directive.checksum().is_some());
                assert!(directive.sha256().is_some());
            }
        }
    }
}

use adblock_ast::diff_updates::{
    DiffBlock, DiffDigest, DiffDigestAlgorithm, DiffDigestErrorKind, DiffDigestExpectations,
    DiffDigestHexCase, DiffDirective, DiffField, DiffFieldRecord, DiffPatch, DiffPatchGenerator,
    DiffPatchParseMode, DiffPatchParseOptions, DiffPatchParser, calculate_diff_digest,
    generate_diff_patch, parse_diff_patch, verify_diff_digests,
};

const SHA1_ABC: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn calculates_published_vectors_and_encodes_both_hex_cases() {
    for algorithm in [DiffDigestAlgorithm::Sha1, DiffDigestAlgorithm::Sha256] {
        let expected = match algorithm {
            DiffDigestAlgorithm::Sha1 => SHA1_ABC,
            DiffDigestAlgorithm::Sha256 => SHA256_ABC,
        };
        let digest = calculate_diff_digest(algorithm, b"abc");
        assert_eq!(digest.algorithm(), algorithm);
        assert_eq!(digest.to_lower_hex(), expected);
        assert_eq!(digest.to_upper_hex(), expected.to_ascii_uppercase());
        assert_eq!(
            digest.to_hex(DiffDigestHexCase::Lowercase),
            digest.to_lower_hex()
        );
        assert_eq!(
            DiffDigest::parse(algorithm, &expected.to_ascii_uppercase()).unwrap(),
            digest
        );
    }

    assert_eq!(
        calculate_diff_digest(DiffDigestAlgorithm::Sha1, b"").to_lower_hex(),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        calculate_diff_digest(DiffDigestAlgorithm::Sha256, b"").to_lower_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn hashes_exact_eol_utf8_blank_and_unterminated_bytes() {
    let vectors: [(&[u8], &str, &str); 6] = [
        (
            b"! Title\r\n||example.org^\r\n",
            "3aabf615f7e3547f73499c3daef46b70aa57bab0",
            "e99ff673184a00c3473ba8f912fdf352f05a248a127e29739400291518196431",
        ),
        (
            b"! Title\n||example.org^\n",
            "58a81f38dbdbe816681a502e051042377d8c29c9",
            "31ad9be3718956ba5ec0490e11c1e92daeeddaa9b0349be39acc99c6b5cab65b",
        ),
        (
            b"! Title\r||example.org^\r",
            "330299547c4fb903ee22677fdb3f08f9286a2e6d",
            "c71f460b12e102462b11ed1f34c221e1dc0476c7bb9fdea6fb6cae625cc48a93",
        ),
        (
            "! Title\n||éxample.org^".as_bytes(),
            "21d31d019230b2e6adf14544c58498e9dfda6a73",
            "5ecf2601ee890cd6f4afa8e6c4c0822e011c99936cf0c5c6a1c2dabe9e7e8946",
        ),
        (
            b"\n\n",
            "71853c6197a6a7f222db0f1978c7cb232b87c5ee",
            "75a11da44c802486bc6f65640aa48a730f0f684c5c07a42ba3cd1735eb3fb070",
        ),
        (
            b"||example.org^",
            "1fe5222e0345700ccce0bd907f81b361b7856dc9",
            "e58d8c6b661ce61a7c593c2b8486353880d6be89b9ed962691ec53f88eaac81e",
        ),
    ];

    for (bytes, sha1, sha256) in vectors {
        assert_eq!(
            calculate_diff_digest(DiffDigestAlgorithm::Sha1, bytes).to_lower_hex(),
            sha1
        );
        assert_eq!(
            calculate_diff_digest(DiffDigestAlgorithm::Sha256, bytes).to_lower_hex(),
            sha256
        );
    }
}

#[test]
fn parses_typed_expectations_accepting_uppercase_and_rejecting_malformed_values() {
    let directive = parse_diff_patch(format!(
        "diff checksum:{} lines:0 sha256:{}\n",
        SHA1_ABC.to_ascii_uppercase(),
        SHA256_ABC.to_ascii_uppercase()
    ))
    .unwrap();
    let expectations =
        DiffDigestExpectations::from_directive(directive.blocks()[0].directive().unwrap()).unwrap();
    assert_eq!(
        expectations
            .sha1()
            .unwrap()
            .to_hex(DiffDigestHexCase::Lowercase),
        SHA1_ABC
    );
    assert_eq!(
        expectations
            .sha256()
            .unwrap()
            .to_hex(DiffDigestHexCase::Lowercase),
        SHA256_ABC
    );
    assert!(
        verify_diff_digests(directive.blocks()[0].directive().unwrap(), b"abc")
            .unwrap()
            .is_match()
    );

    for (value, expected_kind) in [
        ("a", DiffDigestErrorKind::InvalidLength),
        (
            "g9993e364706816aba3e25717850c26c9cd0d89d",
            DiffDigestErrorKind::InvalidHex,
        ),
    ] {
        assert_eq!(
            DiffDigest::parse(DiffDigestAlgorithm::Sha1, value)
                .unwrap_err()
                .kind(),
            expected_kind
        );
    }
}

#[test]
fn absent_digests_are_unsigned_and_both_mismatches_are_reported() {
    let unsigned = DiffDirective::new(vec![DiffFieldRecord::new(DiffField::Lines(0))]);
    let absent = verify_diff_digests(&unsigned, b"abc").unwrap();
    assert!(!absent.is_match());
    assert!(!absent.has_expectations());
    assert_eq!(absent.comparisons(), []);

    let expected = DiffDirective::new(vec![
        DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        DiffFieldRecord::new(DiffField::Lines(0)),
        DiffFieldRecord::new(DiffField::Sha256(SHA256_ABC.to_owned())),
    ]);
    let matched = verify_diff_digests(&expected, b"abc").unwrap();
    assert!(matched.is_match());
    assert_eq!(matched.comparisons().len(), 2);
    assert_eq!(matched.mismatches().count(), 0);

    let one_sha1_mismatch = DiffDirective::new(vec![
        DiffFieldRecord::new(DiffField::Checksum("0".repeat(40))),
        DiffFieldRecord::new(DiffField::Lines(0)),
        DiffFieldRecord::new(DiffField::Sha256(SHA256_ABC.to_owned())),
    ]);
    let verification = verify_diff_digests(&one_sha1_mismatch, b"abc").unwrap();
    assert!(!verification.is_match());
    assert_eq!(
        verification.mismatches().next().unwrap().algorithm(),
        DiffDigestAlgorithm::Sha1
    );

    let one_sha256_mismatch = DiffDirective::new(vec![
        DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        DiffFieldRecord::new(DiffField::Lines(0)),
        DiffFieldRecord::new(DiffField::Sha256("0".repeat(64))),
    ]);
    let verification = verify_diff_digests(&one_sha256_mismatch, b"abc").unwrap();
    assert!(!verification.is_match());
    assert_eq!(
        verification.mismatches().next().unwrap().algorithm(),
        DiffDigestAlgorithm::Sha256
    );

    let both_mismatch = DiffDirective::new(vec![
        DiffFieldRecord::new(DiffField::Checksum("0".repeat(40))),
        DiffFieldRecord::new(DiffField::Lines(0)),
        DiffFieldRecord::new(DiffField::Sha256("0".repeat(64))),
    ]);
    let verification = verify_diff_digests(&both_mismatch, b"abc").unwrap();
    assert!(!verification.is_match());
    assert_eq!(
        verification
            .mismatches()
            .map(|comparison| comparison.algorithm())
            .collect::<Vec<_>>(),
        [DiffDigestAlgorithm::Sha1, DiffDigestAlgorithm::Sha256]
    );
}

#[test]
fn rejects_constructed_duplicate_and_tolerant_invalid_digest_fields() {
    let duplicate = DiffDirective::new(vec![
        DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
    ]);
    assert_eq!(
        DiffDigestExpectations::from_directive(&duplicate)
            .unwrap_err()
            .kind(),
        DiffDigestErrorKind::DuplicateField
    );
    for fields in [
        vec![
            DiffFieldRecord::new(DiffField::Name("list".to_owned())),
            DiffFieldRecord::new(DiffField::Name("other".to_owned())),
            DiffFieldRecord::new(DiffField::Lines(0)),
            DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        ],
        vec![
            DiffFieldRecord::new(DiffField::Name("list".to_owned())),
            DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
            DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
            DiffFieldRecord::new(DiffField::Lines(0)),
        ],
        vec![
            DiffFieldRecord::new(DiffField::Lines(0)),
            DiffFieldRecord::new(DiffField::Lines(0)),
            DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        ],
        vec![
            DiffFieldRecord::new(DiffField::Lines(0)),
            DiffFieldRecord::new(DiffField::Sha256(SHA256_ABC.to_owned())),
            DiffFieldRecord::new(DiffField::Sha256(SHA256_ABC.to_owned())),
        ],
        vec![
            DiffFieldRecord::new(DiffField::Sha256(SHA256_ABC.to_owned())),
            DiffFieldRecord::new(DiffField::Lines(0)),
        ],
        vec![DiffFieldRecord::new(DiffField::Checksum(
            SHA1_ABC.to_owned(),
        ))],
        vec![
            DiffFieldRecord::new(DiffField::Name("bad name".to_owned())),
            DiffFieldRecord::new(DiffField::Lines(0)),
            DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        ],
        vec![
            DiffFieldRecord::new(DiffField::Invalid {
                name: "name".to_owned(),
                value: "bad name".to_owned(),
            }),
            DiffFieldRecord::new(DiffField::Lines(0)),
            DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        ],
        vec![
            DiffFieldRecord::new(DiffField::Invalid {
                name: "lines".to_owned(),
                value: "zero".to_owned(),
            }),
            DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        ],
        vec![
            DiffFieldRecord::new(DiffField::Unknown {
                name: "name".to_owned(),
                value: "list".to_owned(),
            }),
            DiffFieldRecord::new(DiffField::Lines(0)),
            DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        ],
        vec![
            DiffFieldRecord::new(DiffField::Unknown {
                name: "lines".to_owned(),
                value: "0".to_owned(),
            }),
            DiffFieldRecord::new(DiffField::Checksum(SHA1_ABC.to_owned())),
        ],
    ] {
        let invalid = DiffDirective::new(fields);
        assert!(
            verify_diff_digests(&invalid, b"abc").is_err(),
            "invalid directive bypassed digest validation: {invalid:?}"
        );
    }

    let options = DiffPatchParseOptions {
        mode: DiffPatchParseMode::Tolerant,
        ..DiffPatchParseOptions::default()
    };
    let patch =
        DiffPatchParser::parse_with_options("diff checksum:invalid lines:0\n", &options).unwrap();
    assert!(!patch.is_applicable());
    assert_eq!(
        DiffDigestExpectations::from_directive(patch.blocks()[0].directive().unwrap())
            .unwrap_err()
            .kind(),
        DiffDigestErrorKind::InvalidLength
    );
    let mistyped = DiffDirective::new(vec![DiffFieldRecord::new(DiffField::Unknown {
        name: "checksum".to_owned(),
        value: SHA1_ABC.to_owned(),
    })]);
    assert_eq!(
        DiffDigestExpectations::from_directive(&mistyped)
            .unwrap_err()
            .kind(),
        DiffDigestErrorKind::InvalidField
    );

    for input in [
        format!("diff checksum:{SHA1_ABC} checksum:{SHA1_ABC} lines:0\n"),
        format!("diff lines:0 sha256:{SHA256_ABC} sha256:{SHA256_ABC}\n"),
    ] {
        assert!(
            parse_diff_patch(&input).is_err(),
            "strict parser accepted duplicate digest field"
        );
    }
    assert!(parse_diff_patch("diff checksum:invalid lines:0\n").is_err());
    assert!(parse_diff_patch("diff sha256:invalid lines:0\n").is_err());
}

#[test]
fn strict_and_constructed_ast_require_sha256_to_be_final() {
    let unordered = format!("diff lines:0 sha256:{SHA256_ABC} future:value\n");
    assert_eq!(
        parse_diff_patch(&unordered).unwrap_err().kind(),
        adblock_ast::diff_updates::DiffPatchParseErrorKind::InvalidField
    );

    let options = DiffPatchParseOptions {
        mode: DiffPatchParseMode::Tolerant,
        include_raw: true,
        ..DiffPatchParseOptions::default()
    };
    let parsed = DiffPatchParser::parse_with_options(&unordered, &options).unwrap();
    assert!(!parsed.is_applicable());
    assert!(
        DiffDigestExpectations::from_directive(parsed.blocks()[0].directive().unwrap()).is_err()
    );
    assert!(DiffPatchGenerator::generate_preserving_raw(&parsed).is_err());

    let constructed = DiffPatch::new(vec![DiffBlock::directed(
        DiffDirective::new(vec![
            DiffFieldRecord::new(DiffField::Lines(0)),
            DiffFieldRecord::new(DiffField::Sha256(SHA256_ABC.to_owned())),
            DiffFieldRecord::new(DiffField::Unknown {
                name: "future".to_owned(),
                value: "value".to_owned(),
            }),
        ]),
        Vec::new(),
    )]);
    assert!(!constructed.is_applicable());
    assert!(generate_diff_patch(&constructed).is_err());
}

#[test]
fn builds_verified_fields_and_places_sha256_after_lines() {
    let sha1 = calculate_diff_digest(DiffDigestAlgorithm::Sha1, b"abc");
    let sha256 = calculate_diff_digest(DiffDigestAlgorithm::Sha256, b"abc");
    let directive = DiffDirective::new(vec![
        DiffFieldRecord::new(DiffField::Unknown {
            name: "future-a".to_owned(),
            value: "one".to_owned(),
        }),
        sha1.to_field_record(DiffDigestHexCase::Lowercase),
        DiffFieldRecord::new(DiffField::Lines(0)),
        DiffFieldRecord::new(DiffField::Unknown {
            name: "future-b".to_owned(),
            value: "two".to_owned(),
        }),
        sha256.to_field_record(DiffDigestHexCase::Uppercase),
    ]);
    let patch = DiffPatch::new(vec![DiffBlock::directed(directive, Vec::new())]);
    assert_eq!(
        generate_diff_patch(&patch).unwrap(),
        format!(
            "diff future-a:one checksum:{SHA1_ABC} lines:0 future-b:two sha256:{}\n",
            SHA256_ABC.to_ascii_uppercase()
        )
    );
}

#[test]
fn raw_generation_preserves_digest_casing_and_legacy_sha1_prefix() {
    let input = format!(
        "diff checksum:{} lines:0 sha256:{}\n",
        SHA1_ABC.to_ascii_uppercase(),
        SHA256_ABC.to_ascii_uppercase()
    );
    let patch = parse_diff_patch(&input).unwrap();
    assert_eq!(
        DiffPatchGenerator::generate_preserving_raw(&patch).unwrap(),
        input
    );
    assert_eq!(
        generate_diff_patch(&patch).unwrap(),
        format!(
            "diff checksum:{} lines:0 sha256:{}\n",
            SHA1_ABC.to_ascii_uppercase(),
            SHA256_ABC.to_ascii_uppercase()
        )
    );

    fn legacy_checksum(directive: &str) -> &str {
        directive
            .split_ascii_whitespace()
            .find_map(|field| field.strip_prefix("checksum:"))
            .unwrap()
    }

    assert_eq!(
        legacy_checksum(&input[..input.len() - 1]),
        SHA1_ABC.to_ascii_uppercase()
    );
    let canonical_without_extension = format!("diff checksum:{SHA1_ABC} lines:0\n");
    let legacy_patch = parse_diff_patch(&canonical_without_extension).unwrap();
    assert_eq!(
        DiffPatchGenerator::generate(&legacy_patch).unwrap(),
        canonical_without_extension
    );
}

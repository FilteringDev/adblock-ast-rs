use adblock_ast::diff_updates::{
    DiffPath, DiffPathAnalysisErrorKind, DiffPathErrorKind, DiffPathParser, DiffPathState,
    DiffResolution, analyze_filter_list, analyze_filter_list_at, parse_diff_path,
};
use adblock_ast::generator::{generate_comment_rule, generate_filter_list};
use adblock_ast::nodes::{CommentRule, Rule};
use adblock_ast::parser::{ParserOptions, parse_filter_list};

#[test]
fn filter_list_recognizes_and_round_trips_diff_path_line_endings() {
    for newline in ["\n", "\r\n", "\r"] {
        let input = format!(
            "! diff-path: ../patches/list_v1.0-m-28334180-60.patch#list-1{newline}||example.org^{newline}"
        );
        let list = parse_filter_list(&input, &ParserOptions::default()).expect("filter list");
        let Rule::Comment(CommentRule::Metadata(metadata)) = &list.children[0] else {
            panic!("Diff-Path must be recognized as metadata");
        };
        assert_eq!(metadata.header.value, "diff-path");
        assert_eq!(metadata.header.raw.as_deref(), Some("diff-path"));
        assert_eq!(
            metadata.metadata.newline.map(|value| value.as_str()),
            Some(newline)
        );
        assert_eq!(generate_filter_list(&list).expect("generated list"), input);
    }
}

#[test]
fn parses_default_and_explicit_filename_resolutions() {
    assert_eq!(
        parse_diff_path("list-0001-002.patch").unwrap().to_string(),
        "list-0001-002.patch"
    );
    let cases = [
        (
            "list1_v1.0.0-472236-1.patch",
            DiffResolution::Hours,
            None,
            472_236,
            1,
            1_700_053_200,
        ),
        (
            "list1_v1.0.0-m-28334180-60.patch#list1",
            DiffResolution::Minutes,
            Some(DiffResolution::Minutes),
            28_334_180,
            60,
            1_700_054_400,
        ),
        (
            "name-s-1700000000-30.patch",
            DiffResolution::Seconds,
            Some(DiffResolution::Seconds),
            1_700_000_000,
            30,
            1_700_000_030,
        ),
        (
            "name-h-472236-1.patch",
            DiffResolution::Hours,
            Some(DiffResolution::Hours),
            472_236,
            1,
            1_700_053_200,
        ),
    ];

    for (text, effective, explicit, timestamp, expiration, expires_at) in cases {
        let path = parse_diff_path(text).expect(text);
        assert_eq!(path.effective_resolution(), effective);
        assert_eq!(path.resolution(), explicit);
        assert_eq!(path.timestamp(), timestamp);
        assert_eq!(path.expiration(), expiration);
        assert_eq!(path.expires_at_seconds(), expires_at);
        assert_eq!(path.to_string(), text);
    }
}

#[test]
fn supports_admitted_relative_directories_and_separates_resource() {
    for (text, directory, reference, resource) in [
        (
            "list-1-1.patch#resource_1",
            "",
            "list-1-1.patch",
            Some("resource_1"),
        ),
        (
            "/patches/list-1-1.patch",
            "/patches/",
            "/patches/list-1-1.patch",
            None,
        ),
        (
            "./patches/list-1-1.patch",
            "./patches/",
            "./patches/list-1-1.patch",
            None,
        ),
        (
            "../patches/list-1-1.patch",
            "../patches/",
            "../patches/list-1-1.patch",
            None,
        ),
        (
            "patches/archive/list-1-1.patch",
            "patches/archive/",
            "patches/archive/list-1-1.patch",
            None,
        ),
    ] {
        let path = parse_diff_path(text).expect(text);
        assert_eq!(path.directory(), directory);
        assert_eq!(path.reference(), reference);
        assert_eq!(path.resource_name(), resource);
    }
}

#[test]
fn rejects_ambiguous_references_and_invalid_names() {
    for text in [
        "//host/list-1-1.patch",
        "https://host/list-1-1.patch",
        r"patches\list-1-1.patch",
        "patches/%6cist-1-1.patch",
        "patches/list-1-1.patch?query=1",
        "patches/list-1-1.patch##resource",
        "patches/lïst-1-1.patch",
        "patches//list-1-1.patch",
        "patches/name here-1-1.patch",
        "patches/-1-1.patch",
        "patches/bad-name-1-1.patch",
        "list-1-1.patch#bad.resource",
    ] {
        assert!(parse_diff_path(text).is_err(), "{text}");
    }

    let long_name = "a".repeat(65);
    let long_name_path = format!("{long_name}-1-1.patch");
    assert_eq!(
        parse_diff_path(&long_name_path)
            .expect_err("invalid patch name")
            .kind(),
        DiffPathErrorKind::InvalidPatchName
    );
    for resource in ["a".repeat(65), String::from("bad.resource")] {
        let text = format!("list-1-1.patch#{resource}");
        assert_eq!(
            parse_diff_path(&text).expect_err("invalid resource").kind(),
            DiffPathErrorKind::InvalidResourceName
        );
    }
}

#[test]
fn rejects_malformed_overflowing_and_zero_numeric_parts() {
    assert_eq!(
        parse_diff_path("list-x-1.patch")
            .expect_err("malformed timestamp")
            .kind(),
        DiffPathErrorKind::InvalidTimestamp
    );
    assert_eq!(
        parse_diff_path("list-1-x.patch")
            .expect_err("malformed expiration")
            .kind(),
        DiffPathErrorKind::InvalidExpiration
    );
    assert_eq!(
        parse_diff_path("list-18446744073709551616-1.patch")
            .expect_err("timestamp range")
            .kind(),
        DiffPathErrorKind::TimestampOverflow
    );
    assert_eq!(
        parse_diff_path("list-18446744073709551615-1.patch")
            .expect_err("timestamp scaling")
            .kind(),
        DiffPathErrorKind::TimestampOverflow
    );
    assert_eq!(
        parse_diff_path("list-s-1-18446744073709551616.patch")
            .expect_err("expiration range")
            .kind(),
        DiffPathErrorKind::ExpirationOverflow
    );
    assert_eq!(
        parse_diff_path("list-1-0.patch")
            .expect_err("zero expiration")
            .kind(),
        DiffPathErrorKind::InvalidExpiration
    );
}

#[test]
fn analysis_reports_missing_duplicate_invalid_and_expiry() {
    let missing = parse_filter_list("! Title: Example\n", &ParserOptions::default()).unwrap();
    assert_eq!(
        analyze_filter_list(&missing).unwrap().state(),
        DiffPathState::Missing
    );

    let duplicate = parse_filter_list(
        "! Diff-Path: one-1-1.patch\n! diff-path: two-2-2.patch\n",
        &ParserOptions::default(),
    )
    .unwrap();
    let error = analyze_filter_list(&duplicate).expect_err("duplicate header");
    assert_eq!(error.kind(), DiffPathAnalysisErrorKind::DuplicateMetadata);
    assert_eq!(error.spans().len(), 2);

    let invalid =
        parse_filter_list("! Diff-Path: one-0-0.patch\n", &ParserOptions::default()).unwrap();
    let error = analyze_filter_list(&invalid).expect_err("invalid path");
    assert_eq!(error.kind(), DiffPathAnalysisErrorKind::InvalidPath);
    assert_eq!(
        error.path_error().expect("path error").kind(),
        DiffPathErrorKind::InvalidExpiration
    );

    let valid = parse_filter_list(
        "! Diff-Path: one-s-100-10.patch\n",
        &ParserOptions::default(),
    )
    .unwrap();
    assert_eq!(
        analyze_filter_list_at(&valid, 109).unwrap().state(),
        DiffPathState::Unexpired
    );
    assert_eq!(
        analyze_filter_list_at(&valid, 110).unwrap().state(),
        DiffPathState::Expired
    );
}

#[test]
fn preserves_exact_source_facts_and_constructs_canonical_metadata() {
    let prefix = "! Title: x\r\n";
    let line = "! DiFf-PaTh: ../patches/list-m-10-20.patch#resource_1";
    let input = format!("{prefix}{line}\r\n");
    let list = parse_filter_list(&input, &ParserOptions::default()).unwrap();
    let analysis = analyze_filter_list(&list).unwrap();
    let path = analysis.path().expect("path");
    let source = path.source();
    assert_eq!(source.header_raw.as_deref(), Some("DiFf-PaTh"));
    assert_eq!(
        source.raw.as_deref(),
        Some("../patches/list-m-10-20.patch#resource_1")
    );
    assert_eq!(source.rule_raw.as_deref(), Some(line));
    assert_eq!(source.rule_span.unwrap().start(), prefix.len());
    assert_eq!(source.patch_name_span.unwrap().start(), prefix.len() + 24);
    assert_eq!(
        source.resource_name_span.unwrap().end(),
        prefix.len() + line.len()
    );

    let constructed = DiffPath::from_parts(
        "../patches/",
        "list",
        Some(DiffResolution::Minutes),
        10,
        20,
        Some("resource_1".to_owned()),
    )
    .unwrap();
    let rule = CommentRule::Metadata(constructed.to_metadata_comment());
    assert_eq!(
        generate_comment_rule(&rule).unwrap(),
        "! Diff-Path: ../patches/list-m-10-20.patch#resource_1"
    );

    let offset = 100;
    let direct = DiffPathParser::parse_at("list-s-2-3.patch", offset).unwrap();
    assert_eq!(direct.source().span.unwrap().start(), offset);
    assert_eq!(direct.source().timestamp_span.unwrap().start(), offset + 7);
}

#[test]
fn locationless_metadata_does_not_fabricate_diff_path_source_facts() {
    let options = ParserOptions {
        include_locations: false,
        include_raw: false,
        ..ParserOptions::default()
    };
    let valid = parse_filter_list(
        "! Diff-Path: patches/list-m-10-20.patch#resource_1\n",
        &options,
    )
    .unwrap();
    let analysis = analyze_filter_list(&valid).unwrap();
    let source = analysis.path().expect("path").source();
    assert!(source.raw.is_none());
    assert!(source.span.is_none());
    assert!(source.header_raw.is_none());
    assert!(source.header_span.is_none());
    assert!(source.rule_raw.is_none());
    assert!(source.rule_span.is_none());
    assert!(source.reference_span.is_none());
    assert!(source.patch_name_span.is_none());
    assert!(source.resolution_span.is_none());
    assert!(source.timestamp_span.is_none());
    assert!(source.expiration_span.is_none());
    assert!(source.resource_name_span.is_none());

    let invalid = parse_filter_list("! Diff-Path: list-1-0.patch\n", &options).unwrap();
    let error = analyze_filter_list(&invalid).expect_err("invalid path");
    assert!(error.path_error().expect("path error").span().is_none());
}

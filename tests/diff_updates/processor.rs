use adblock_ast::diff_updates::{
    DiffPatchEqualPolicy, DiffPatchGenerateOptions, DiffPatchGenerator, DiffReferencePolicy,
    DiffUpdateCompletionKind, DiffUpdateErrorKind, DiffUpdateFetchResponse, DiffUpdateOptions,
    DiffUpdateProcessor, DiffUpdateResource, DiffUpdateScheduleKind, DiffUpdateStep,
    DiffUpdateTransportError, DiffUpdateTransportErrorKind, generate_diff_patch,
};

const NOW: u64 = 150;
const FULL_SYNC: u64 = 10_000;

fn list(path: &str, content: &str) -> Vec<u8> {
    format!("! Diff-Path: {path}\n{content}\n").into_bytes()
}

fn without_metadata(content: &str) -> Vec<u8> {
    format!("{content}\n").into_bytes()
}

fn resource(url: &str, name: &str, path: &str, content: &str) -> DiffUpdateResource {
    DiffUpdateResource::named(url, name, list(path, content))
}

fn patch(source: &[u8], target: &[u8], name: Option<&str>) -> Vec<u8> {
    let generated = DiffPatchGenerator::between_with_options(
        source,
        target,
        name,
        &DiffPatchGenerateOptions {
            equal: DiffPatchEqualPolicy::Directive,
            ..DiffPatchGenerateOptions::default()
        },
    )
    .unwrap();
    generate_diff_patch(&generated).unwrap().into_bytes()
}

fn batch(parts: &[(&[u8], &[u8], &str)]) -> Vec<u8> {
    let mut output = Vec::new();
    for (source, target, name) in parts {
        output.extend(patch(source, target, Some(name)));
    }
    output
}

fn fetch(step: DiffUpdateStep) -> adblock_ast::diff_updates::DiffUpdateFetchPlan {
    match step {
        DiffUpdateStep::Fetch(plan) => plan,
        other => panic!("expected fetch plan, got {other:?}"),
    }
}

fn complete(step: DiffUpdateStep) -> adblock_ast::diff_updates::DiffUpdateResult {
    match step {
        DiffUpdateStep::Complete(result) => result,
        other => panic!("expected completion, got {other:?}"),
    }
}

fn failed(step: DiffUpdateStep) -> adblock_ast::diff_updates::DiffUpdateFailure {
    match step {
        DiffUpdateStep::Failed(failure) => failure,
        other => panic!("expected failure, got {other:?}"),
    }
}

fn start_one() -> (DiffUpdateProcessor, DiffUpdateResource) {
    let installed = resource(
        "https://example.com/lists/list.txt",
        "main",
        "patch1-s-100-100.patch#main",
        "old",
    );
    (
        DiffUpdateProcessor::start(vec![installed.clone()], DiffUpdateOptions::default()),
        installed,
    )
}

#[test]
fn emits_canonical_relative_and_root_plans_without_transport() {
    let a = resource(
        "HTTP://Example.COM:80/a/dir/list.txt",
        "a",
        "../patches/./one-s-100-100.patch#a",
        "old",
    );
    let b = resource(
        "http://example.com/a/other.txt",
        "b",
        "/root/two-s-100-100.patch#b",
        "old",
    );
    let mut processor =
        DiffUpdateProcessor::start(vec![a, b.clone()], DiffUpdateOptions::default());

    let first = fetch(processor.poll(NOW, FULL_SYNC));
    assert_eq!(
        first.url(),
        "http://example.com/a/patches/one-s-100-100.patch"
    );
    let first_id = first.request_id();
    assert_eq!(fetch(processor.poll(NOW, FULL_SYNC)).request_id(), first_id);

    let mut root = DiffUpdateProcessor::start(vec![b], DiffUpdateOptions::default());
    assert_eq!(
        fetch(root.poll(NOW, FULL_SYNC)).url(),
        "http://example.com/root/two-s-100-100.patch"
    );

    let directory_base = resource(
        "https://example.com/lists/",
        "directory",
        "child-s-100-100.patch#directory",
        "old",
    );
    let mut directory =
        DiffUpdateProcessor::start(vec![directory_base], DiffUpdateOptions::default());
    assert_eq!(
        fetch(directory.poll(NOW, FULL_SYNC)).url(),
        "https://example.com/lists/child-s-100-100.patch"
    );
}

#[test]
fn adguard_profile_admits_only_opted_in_absolute_references() {
    let installed = resource(
        "https://example.com/lists/list.txt",
        "main",
        "https://updates.example/patches/one-s-100-100.patch#main",
        "old",
    );
    let mut generic =
        DiffUpdateProcessor::start(vec![installed.clone()], DiffUpdateOptions::default());
    assert_eq!(
        failed(generic.poll(NOW, FULL_SYNC)).error().kind(),
        DiffUpdateErrorKind::DiffPath
    );

    let mut adguard = DiffUpdateProcessor::start(
        vec![installed],
        DiffUpdateOptions {
            reference_policy: DiffReferencePolicy::AdGuard,
            ..DiffUpdateOptions::default()
        },
    );
    assert_eq!(
        fetch(adguard.poll(NOW, FULL_SYNC)).url(),
        "https://updates.example/patches/one-s-100-100.patch"
    );
    for reference in [
        "ftp://updates.example/patch-s-100-100.patch#main",
        "https://updates-s-100-100.patch#main",
        "https://updates.example/a//patch-s-100-100.patch#main",
        "https://user@updates.example/patch-s-100-100.patch#main",
        "https://updates.example/patch-s-100-100.patch?token=secret#main",
    ] {
        let invalid = resource(
            "https://example.com/lists/list.txt",
            "main",
            reference,
            "old",
        );
        let mut processor = DiffUpdateProcessor::start(
            vec![invalid],
            DiffUpdateOptions {
                reference_policy: DiffReferencePolicy::AdGuard,
                ..DiffUpdateOptions::default()
            },
        );
        assert_eq!(
            failed(processor.poll(NOW, FULL_SYNC)).error().kind(),
            DiffUpdateErrorKind::DiffPath
        );
    }
}

#[test]
fn unavailable_responses_retry_at_least_thirty_minutes_and_rollback() {
    for response in [
        DiffUpdateFetchResponse::not_found(0),
        DiffUpdateFetchResponse::no_content(0),
        DiffUpdateFetchResponse::success(0, []),
    ] {
        let (mut processor, installed) = start_one();
        fetch(processor.poll(NOW, FULL_SYNC));
        let result = complete(processor.accept_response(response, NOW, FULL_SYNC));
        assert_eq!(result.kind(), DiffUpdateCompletionKind::Unavailable);
        assert_eq!(
            result.schedule().kind(),
            DiffUpdateScheduleKind::UnavailableRetry
        );
        assert_eq!(result.schedule().at_unix_seconds(), NOW + 30 * 60);
        assert_eq!(result.resources(), [installed]);
    }
}

#[test]
fn rejects_mismatched_request_id_without_consuming_active_plan() {
    let (mut processor, installed) = start_one();
    let plan = fetch(processor.poll(NOW, FULL_SYNC));

    let mismatch = failed(processor.accept_response(
        DiffUpdateFetchResponse::not_found(plan.request_id() + 1),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(
        mismatch.error().kind(),
        DiffUpdateErrorKind::RequestMismatch
    );
    assert_eq!(mismatch.resources(), [installed]);

    let retained = fetch(processor.poll(NOW, FULL_SYNC));
    assert_eq!(retained.request_id(), plan.request_id());
    assert_eq!(retained.url(), plan.url());
    let result = complete(processor.accept_response(
        DiffUpdateFetchResponse::not_found(retained.request_id()),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(result.kind(), DiffUpdateCompletionKind::Unavailable);
}

#[test]
fn applies_exact_bytes_then_schedules_next_path_expiry() {
    let (mut processor, installed) = start_one();
    fetch(processor.poll(NOW, FULL_SYNC));
    let target = list("next-s-200-100.patch#main", "new");
    let response = patch(installed.snapshot(), &target, Some("main"));

    let result = complete(processor.accept_response(
        DiffUpdateFetchResponse::success(0, response),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(result.kind(), DiffUpdateCompletionKind::Updated);
    assert_eq!(result.resources()[0].snapshot(), target);
    assert_eq!(
        result.schedule().kind(),
        DiffUpdateScheduleKind::NextPathExpiration
    );
    assert_eq!(result.schedule().at_unix_seconds(), 300);
}

#[test]
fn keeps_current_future_path_without_emitting_a_fetch() {
    let installed = resource(
        "https://example.com/list.txt",
        "main",
        "future-s-200-100.patch#main",
        "current",
    );
    let mut processor =
        DiffUpdateProcessor::start(vec![installed.clone()], DiffUpdateOptions::default());
    let result = complete(processor.poll(NOW, FULL_SYNC));
    assert_eq!(result.kind(), DiffUpdateCompletionKind::Current);
    assert_eq!(result.resources(), [installed]);
    assert_eq!(result.schedule().at_unix_seconds(), 300);
}

#[test]
fn follows_multiple_steps_and_rolls_every_step_back_on_unavailable() {
    let (mut processor, installed) = start_one();
    fetch(processor.poll(NOW, FULL_SYNC));
    let target_1 = list("patch2-s-100-100.patch#main", "middle");
    let next = fetch(processor.accept_response(
        DiffUpdateFetchResponse::success(0, patch(installed.snapshot(), &target_1, Some("main"))),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(
        next.url(),
        "https://example.com/lists/patch2-s-100-100.patch"
    );

    let result = complete(processor.accept_response(
        DiffUpdateFetchResponse::not_found(next.request_id()),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(result.kind(), DiffUpdateCompletionKind::Unavailable);
    assert_eq!(result.resources(), [installed]);
}

#[test]
fn transport_parse_apply_digest_and_post_patch_failures_keep_originals() {
    let responses = [
        DiffUpdateFetchResponse::error(
            0,
            DiffUpdateTransportError::new(DiffUpdateTransportErrorKind::Timeout, "deadline"),
        ),
        DiffUpdateFetchResponse::success(0, b"not-a-patch".to_vec()),
    ];
    for response in responses {
        let (mut processor, installed) = start_one();
        fetch(processor.poll(NOW, FULL_SYNC));
        let failure = failed(processor.accept_response(response, NOW, FULL_SYNC));
        assert_eq!(failure.resources(), [installed]);
        assert_eq!(failure.schedule().at_unix_seconds(), FULL_SYNC);
        assert_eq!(
            failure.schedule().kind(),
            DiffUpdateScheduleKind::FullSyncFallback
        );
    }

    let (mut processor, installed) = start_one();
    fetch(processor.poll(NOW, FULL_SYNC));
    let target = list("next-s-200-100.patch#main", "new");
    let bad_digest = String::from_utf8(patch(installed.snapshot(), &target, Some("main")))
        .unwrap()
        .replace(
            &adblock_ast::diff_updates::calculate_diff_digest(
                adblock_ast::diff_updates::DiffDigestAlgorithm::Sha1,
                &target,
            )
            .to_lower_hex(),
            &"0".repeat(40),
        );
    let failure = failed(processor.accept_response(
        DiffUpdateFetchResponse::success(0, bad_digest),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(failure.error().kind(), DiffUpdateErrorKind::PatchApply);
    assert_eq!(failure.resources(), [installed]);

    for invalid_target in [
        without_metadata("new"),
        b"! Diff-Path: bad\nnew\n".to_vec(),
        b"! Diff-Path: one-s-200-100.patch#main\n! Diff-Path: two-s-200-100.patch#main\n".to_vec(),
    ] {
        let (mut processor, installed) = start_one();
        fetch(processor.poll(NOW, FULL_SYNC));
        let failure = failed(processor.accept_response(
            DiffUpdateFetchResponse::success(
                0,
                patch(installed.snapshot(), &invalid_target, Some("main")),
            ),
            NOW,
            FULL_SYNC,
        ));
        assert_eq!(failure.error().kind(), DiffUpdateErrorKind::DiffPath);
        assert_eq!(failure.resources(), [installed]);
    }
}

#[test]
fn deduplicates_same_fetch_url_and_commits_named_batch_atomically() {
    let a = resource(
        "https://EXAMPLE.com:443/first.txt",
        "a",
        "/patch/shared-s-100-100.patch#a",
        "old-a",
    );
    let b = resource(
        "https://example.com/second.txt",
        "b",
        "/patch/shared-s-100-100.patch#b",
        "old-b",
    );
    let originals = vec![a.clone(), b.clone()];
    let mut processor = DiffUpdateProcessor::start(originals.clone(), DiffUpdateOptions::default());
    let plan = fetch(processor.poll(NOW, FULL_SYNC));
    assert_eq!(
        plan.url(),
        "https://example.com/patch/shared-s-100-100.patch"
    );
    assert_eq!(plan.selectors(), &[Some("a".into()), Some("b".into())]);

    let target_a = list("/nexta-s-200-100.patch#a", "new-a");
    let target_b = list("/nextb-s-200-100.patch#b", "new-b");
    let response = batch(&[
        (a.snapshot(), &target_a, "a"),
        (b.snapshot(), &target_b, "b"),
    ]);
    let result = complete(processor.accept_response(
        DiffUpdateFetchResponse::success(0, response),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(result.resources()[0].snapshot(), target_a);
    assert_eq!(result.resources()[1].snapshot(), target_b);
}

#[test]
fn batch_exact_name_unknown_duplicate_and_matched_failure_are_atomic() {
    let a = resource(
        "https://example.com/a.txt",
        "a",
        "/same-s-100-100.patch#a",
        "old-a",
    );
    let b = resource(
        "https://example.com/b.txt",
        "b",
        "/same-s-100-100.patch#b",
        "old-b",
    );
    let originals = vec![a.clone(), b.clone()];
    let target_a = list("/futurea-s-200-100.patch#a", "new-a");
    let mut processor = DiffUpdateProcessor::start(originals.clone(), DiffUpdateOptions::default());
    fetch(processor.poll(NOW, FULL_SYNC));
    let failure = failed(processor.accept_response(
        DiffUpdateFetchResponse::success(0, batch(&[(a.snapshot(), &target_a, "other")])),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(failure.error().kind(), DiffUpdateErrorKind::PatchApply);
    assert_eq!(failure.resources(), originals);

    let duplicate = format!(
        "{}{}",
        String::from_utf8(patch(a.snapshot(), &target_a, Some("a"))).unwrap(),
        String::from_utf8(patch(a.snapshot(), &target_a, Some("a"))).unwrap(),
    );
    let mut processor = DiffUpdateProcessor::start(vec![a.clone()], DiffUpdateOptions::default());
    fetch(processor.poll(NOW, FULL_SYNC));
    let failure = failed(processor.accept_response(
        DiffUpdateFetchResponse::success(0, duplicate),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(failure.error().kind(), DiffUpdateErrorKind::PatchApply);

    let target_b = list("/futureb-s-200-100.patch#b", "new-b");
    let mut bad = batch(&[
        (a.snapshot(), &target_a, "a"),
        (b.snapshot(), &target_b, "b"),
    ]);
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let mut processor = DiffUpdateProcessor::start(originals.clone(), DiffUpdateOptions::default());
    fetch(processor.poll(NOW, FULL_SYNC));
    let failure =
        failed(processor.accept_response(DiffUpdateFetchResponse::success(0, bad), NOW, FULL_SYNC));
    assert_eq!(failure.resources(), originals);
}

#[test]
fn partial_block_batch_rejects_missing_active_selector_atomically() {
    let a = resource(
        "https://example.com/a.txt",
        "a",
        "/same-s-100-100.patch#a",
        "old-a",
    );
    let b = resource(
        "https://example.com/b.txt",
        "b",
        "/same-s-100-100.patch#b",
        "old-b",
    );
    let originals = vec![a.clone(), b];
    let mut processor = DiffUpdateProcessor::start(originals.clone(), DiffUpdateOptions::default());
    let plan = fetch(processor.poll(NOW, FULL_SYNC));
    let target_a = list("/futurea-s-200-100.patch#a", "new-a");
    let partial = patch(a.snapshot(), &target_a, Some("a"));

    let failure = failed(processor.accept_response(
        DiffUpdateFetchResponse::success(plan.request_id(), partial),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(failure.error().kind(), DiffUpdateErrorKind::PatchApply);
    assert_eq!(failure.resources(), originals);
    assert!(failure.error().message().contains("matched results"));
}

#[test]
fn same_name_on_different_fetch_urls_stays_distinct() {
    let a = resource(
        "https://example.com/one/list.txt",
        "same",
        "first-s-100-100.patch#same",
        "a",
    );
    let b = resource(
        "https://example.com/two/list.txt",
        "same",
        "second-s-100-100.patch#same",
        "b",
    );
    let target = list("future-s-200-100.patch#same", "a-new");
    let mut processor =
        DiffUpdateProcessor::start(vec![a.clone(), b], DiffUpdateOptions::default());
    let first = fetch(processor.poll(NOW, FULL_SYNC));
    let second = fetch(processor.accept_response(
        DiffUpdateFetchResponse::success(0, patch(a.snapshot(), &target, Some("same"))),
        NOW,
        FULL_SYNC,
    ));
    assert_eq!(first.url(), "https://example.com/one/first-s-100-100.patch");
    assert_eq!(
        second.url(),
        "https://example.com/two/second-s-100-100.patch"
    );
}

#[test]
fn detects_repeated_urls_cycles_and_chain_bounds_without_commit() {
    for max in [1, 10] {
        let (_, installed) = start_one();
        let options = DiffUpdateOptions {
            max_chain_depth: max,
            ..DiffUpdateOptions::default()
        };
        let mut processor = DiffUpdateProcessor::start(vec![installed.clone()], options);
        fetch(processor.poll(NOW, FULL_SYNC));
        let target = list(
            if max == 1 {
                "patch2-s-100-100.patch#main"
            } else {
                "patch1-s-100-100.patch#main"
            },
            "middle",
        );
        let step = processor.accept_response(
            DiffUpdateFetchResponse::success(0, patch(installed.snapshot(), &target, Some("main"))),
            NOW,
            FULL_SYNC,
        );
        let failure = failed(step);
        assert_eq!(
            failure.error().kind(),
            if max == 1 {
                DiffUpdateErrorKind::ChainLimit
            } else {
                DiffUpdateErrorKind::RepeatedUrl
            }
        );
        assert_eq!(failure.resources(), [installed]);
    }
}

#[test]
fn rejects_unsupported_url_and_bad_fragment_state() {
    for url in [
        "ftp://example.com/list.txt",
        "https://user@example.com/list.txt",
        "https://example.com/list.txt?query=1",
        "https://example.com/%61.txt",
    ] {
        let installed = resource(url, "main", "patch-s-100-100.patch#main", "old");
        let mut processor =
            DiffUpdateProcessor::start(vec![installed], DiffUpdateOptions::default());
        let failure = failed(processor.poll(NOW, FULL_SYNC));
        assert_eq!(failure.error().kind(), DiffUpdateErrorKind::InvalidUrl);
    }

    for reference in [
        "https://other.example/patch-s-100-100.patch#main",
        "patch-s-100-100.patch?ignored#main",
        "//other.example/patch-s-100-100.patch#main",
    ] {
        let installed = resource("https://example.com/list.txt", "main", reference, "old");
        let mut processor =
            DiffUpdateProcessor::start(vec![installed], DiffUpdateOptions::default());
        let failure = failed(processor.poll(NOW, FULL_SYNC));
        assert_eq!(failure.error().kind(), DiffUpdateErrorKind::DiffPath);
    }

    let installed = resource(
        "https://example.com/list.txt",
        "actual",
        "patch-s-100-100.patch#other",
        "old",
    );
    let mut processor = DiffUpdateProcessor::start(vec![installed], DiffUpdateOptions::default());
    let failure = failed(processor.poll(NOW, FULL_SYNC));
    assert_eq!(failure.error().kind(), DiffUpdateErrorKind::DiffPath);
}

#[test]
fn expired_time_and_retry_overflow_fall_back_at_caller_time() {
    let expired = resource(
        "https://example.com/list.txt",
        "main",
        "patch-s-1-1.patch#main",
        "old",
    );
    let mut processor = DiffUpdateProcessor::start(vec![expired], DiffUpdateOptions::default());
    let failure = failed(processor.poll(NOW, 777));
    assert_eq!(failure.error().kind(), DiffUpdateErrorKind::DiffPath);
    assert_eq!(failure.schedule().at_unix_seconds(), 777);

    let (mut processor, installed) = start_one();
    fetch(processor.poll(NOW, FULL_SYNC));
    let failure = failed(processor.accept_response(
        DiffUpdateFetchResponse::not_found(0),
        u64::MAX - 10,
        999,
    ));
    assert_eq!(failure.error().kind(), DiffUpdateErrorKind::TimeOverflow);
    assert_eq!(failure.resources(), [installed]);
    assert_eq!(failure.schedule().at_unix_seconds(), 999);
}

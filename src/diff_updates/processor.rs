use std::collections::{HashSet, VecDeque};

use crate::errors::{
    DiffUpdateError, DiffUpdateErrorKind, DiffUpdateErrorSource, DiffUpdateTransportError,
};
use crate::parser::{FilterListParseOptions, FilterListPipeline};

use super::analysis::analyze_filter_list_at;
use super::apply::{AppliedDiff, DiffApplyResource, DiffPatchApplier, DiffPatchApplyOptions};
use super::patch_parser::DiffPatchParser;
use super::url::CanonicalBaseUrl;
use super::{DiffPatch, DiffPath, DiffPathState};

/// Minimum retry delay for unavailable differential-update responses.
pub const MIN_DIFF_UPDATE_RETRY_SECONDS: u64 = 30 * 60;
/// Default maximum number of patch downloads for one resource chain.
pub const DEFAULT_DIFF_UPDATE_CHAIN_LIMIT: usize = 10;

/// One exact, installed filter-list snapshot owned by the caller.
///
/// `resource_name` is the exact `Diff-Path` fragment and patch block name.
/// Two resources may have the same name when their canonical source URLs
/// differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffUpdateResource {
    url: String,
    resource_name: Option<String>,
    snapshot: Vec<u8>,
}

impl DiffUpdateResource {
    /// Constructs a named installed resource.
    #[must_use]
    pub fn named(
        url: impl Into<String>,
        resource_name: impl Into<String>,
        snapshot: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            url: url.into(),
            resource_name: Some(resource_name.into()),
            snapshot: snapshot.into(),
        }
    }

    /// Constructs the sole unnamed resource for an unsigned patch.
    #[must_use]
    pub fn unnamed(url: impl Into<String>, snapshot: impl Into<Vec<u8>>) -> Self {
        Self {
            url: url.into(),
            resource_name: None,
            snapshot: snapshot.into(),
        }
    }

    /// Returns the source URL supplied by the caller.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the exact patch resource name, when named.
    #[must_use]
    pub fn resource_name(&self) -> Option<&str> {
        self.resource_name.as_deref()
    }

    /// Returns the exact filter-list snapshot bytes.
    #[must_use]
    pub fn snapshot(&self) -> &[u8] {
        &self.snapshot
    }

    /// Consumes the resource and returns its exact snapshot bytes.
    #[must_use]
    pub fn into_snapshot(self) -> Vec<u8> {
        self.snapshot
    }
}

/// Bounds and mandatory post-patch analysis options for one processor.
#[derive(Clone, Debug)]
pub struct DiffUpdateOptions {
    /// Maximum patch downloads in one resource chain, including the first.
    pub max_chain_depth: usize,
    /// Delay used for 404, 200-empty, and 204 responses.
    pub unavailable_retry_seconds: u64,
    /// Bounds applied to exact-byte patch transactions.
    pub patch_apply: DiffPatchApplyOptions,
    /// Existing filter-list parser options used after patch application.
    pub filter_list_parse: FilterListParseOptions,
}

impl Default for DiffUpdateOptions {
    fn default() -> Self {
        Self {
            max_chain_depth: DEFAULT_DIFF_UPDATE_CHAIN_LIMIT,
            unavailable_retry_seconds: MIN_DIFF_UPDATE_RETRY_SECONDS,
            patch_apply: DiffPatchApplyOptions::default(),
            filter_list_parse: FilterListParseOptions::default(),
        }
    }
}

/// The immutable request for one caller-owned fetch operation.
///
/// The URL is fragment-free and canonical. Resources sharing an identical URL
/// are represented by distinct exact fragment selectors in this one plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffUpdateFetchPlan {
    url: String,
    selectors: Vec<Option<String>>,
    request_id: u64,
    chain_depth: usize,
}

impl DiffUpdateFetchPlan {
    /// Returns the canonical fragment-free URL to fetch.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns exact fragment selectors selected from this patch response.
    #[must_use]
    pub fn selectors(&self) -> &[Option<String>] {
        &self.selectors
    }

    /// Returns the processor-local, monotonically increasing request identity.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        self.request_id
    }

    /// Returns the greatest resource-chain depth represented by this plan.
    #[must_use]
    pub const fn chain_depth(&self) -> usize {
        self.chain_depth
    }
}

/// A caller-provided response for the currently active fetch plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffUpdateFetchResponse {
    /// A 200 response body. Empty bytes have unavailable/30-minute semantics.
    Success {
        /// Identity copied from the emitted fetch plan.
        request_id: u64,
        /// Exact patch response bytes.
        bytes: Vec<u8>,
    },
    /// A 404 response.
    NotFound {
        /// Identity copied from the emitted fetch plan.
        request_id: u64,
    },
    /// A 204 response.
    NoContent {
        /// Identity copied from the emitted fetch plan.
        request_id: u64,
    },
    /// A caller-classified transport or HTTP failure.
    Error {
        /// Identity copied from the emitted fetch plan.
        request_id: u64,
        /// Caller-classified transport failure.
        error: DiffUpdateTransportError,
    },
}

impl DiffUpdateFetchResponse {
    /// Constructs a 200 response from exact patch bytes.
    #[must_use]
    pub fn success(request_id: u64, bytes: impl Into<Vec<u8>>) -> Self {
        Self::Success {
            request_id,
            bytes: bytes.into(),
        }
    }

    /// Constructs a 404 response for one emitted fetch plan.
    #[must_use]
    pub const fn not_found(request_id: u64) -> Self {
        Self::NotFound { request_id }
    }

    /// Constructs a 204 response for one emitted fetch plan.
    #[must_use]
    pub const fn no_content(request_id: u64) -> Self {
        Self::NoContent { request_id }
    }

    /// Constructs a caller-reported failure for one emitted fetch plan.
    #[must_use]
    pub const fn error(request_id: u64, error: DiffUpdateTransportError) -> Self {
        Self::Error { request_id, error }
    }

    /// Returns the fetch-plan identity supplied by the caller.
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        match self {
            Self::Success { request_id, .. }
            | Self::NotFound { request_id }
            | Self::NoContent { request_id }
            | Self::Error { request_id, .. } => *request_id,
        }
    }
}

/// Why the processor asks the caller to schedule its next action.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DiffUpdateScheduleKind {
    /// Re-evaluate a future, still-valid `Diff-Path` at its expiry.
    NextPathExpiration,
    /// Retry after an unavailable 404, empty-200, or 204 response.
    UnavailableRetry,
    /// Preserve state and perform a caller-owned full synchronization.
    FullSyncFallback,
}

/// A checked epoch-second scheduling decision.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiffUpdateSchedule {
    kind: DiffUpdateScheduleKind,
    at_unix_seconds: u64,
}

impl DiffUpdateSchedule {
    /// Returns the scheduling reason.
    #[must_use]
    pub const fn kind(&self) -> DiffUpdateScheduleKind {
        self.kind
    }

    /// Returns the earliest epoch second admitted for the next action.
    #[must_use]
    pub const fn at_unix_seconds(&self) -> u64 {
        self.at_unix_seconds
    }
}

/// Why a chain completed without exposing a partial transaction.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DiffUpdateCompletionKind {
    /// At least one exact patch transaction was committed.
    Updated,
    /// Existing state is valid but its future path is not yet due.
    Current,
    /// The requested patch was unavailable; snapshots were rolled back.
    Unavailable,
}

/// A completed update with one atomic set of exact committed snapshots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffUpdateResult {
    kind: DiffUpdateCompletionKind,
    resources: Vec<DiffUpdateResource>,
    schedule: DiffUpdateSchedule,
    patches_applied: usize,
}

impl DiffUpdateResult {
    /// Returns the terminal completion category.
    #[must_use]
    pub const fn kind(&self) -> DiffUpdateCompletionKind {
        self.kind
    }

    /// Returns every committed resource in caller order.
    #[must_use]
    pub fn resources(&self) -> &[DiffUpdateResource] {
        &self.resources
    }

    /// Returns the caller scheduling decision.
    #[must_use]
    pub const fn schedule(&self) -> DiffUpdateSchedule {
        self.schedule
    }

    /// Returns the number of patch responses transactionally committed.
    #[must_use]
    pub const fn patches_applied(&self) -> usize {
        self.patches_applied
    }
}

/// A terminal failure with rollback snapshots and the caller's full-sync time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffUpdateFailure {
    error: DiffUpdateError,
    resources: Vec<DiffUpdateResource>,
    schedule: DiffUpdateSchedule,
}

impl DiffUpdateFailure {
    /// Returns the typed root failure.
    #[must_use]
    pub const fn error(&self) -> &DiffUpdateError {
        &self.error
    }

    /// Returns the original complete resource batch, never partial candidates.
    #[must_use]
    pub fn resources(&self) -> &[DiffUpdateResource] {
        &self.resources
    }

    /// Returns the full-sync fallback decision.
    #[must_use]
    pub const fn schedule(&self) -> DiffUpdateSchedule {
        self.schedule
    }
}

/// One poll/response transition from the synchronous state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffUpdateStep {
    /// The caller should fetch one immutable plan.
    Fetch(DiffUpdateFetchPlan),
    /// The chain is complete or unavailable with a scheduling decision.
    Complete(DiffUpdateResult),
    /// An unexpected failure aborted the complete chain transaction.
    Failed(DiffUpdateFailure),
}

#[derive(Clone, Debug)]
struct ResourceState {
    original: DiffUpdateResource,
    base: Option<CanonicalBaseUrl>,
    working: Vec<u8>,
    selector: Option<String>,
    visited: HashSet<String>,
    scheduled_at: Option<u64>,
}

#[derive(Clone, Debug)]
struct PendingTarget {
    resource: usize,
    selector: Option<String>,
}

#[derive(Clone, Debug)]
struct PendingFetch {
    url: String,
    targets: Vec<PendingTarget>,
}

#[derive(Clone, Debug)]
enum TerminalState {
    Complete(DiffUpdateResult),
    Failed(DiffUpdateFailure),
}

/// Transport-agnostic synchronous differential-update processor.
///
/// Construction performs no I/O. Call [`poll`](Self::poll), execute the
/// returned fetch plan with any blocking or asynchronous caller, and pass the
/// exact response to [`accept_response`](Self::accept_response). The processor
/// never owns a clock, executor, URL client, retry loop, or process.
#[derive(Clone, Debug)]
pub struct DiffUpdateProcessor {
    options: DiffUpdateOptions,
    resources: Vec<ResourceState>,
    queue: VecDeque<PendingFetch>,
    active: Option<PendingFetch>,
    terminal: Option<TerminalState>,
    initialized: bool,
    request_id: u64,
    patches_applied: usize,
    last_next_full_sync: u64,
    active_request_id: u64,
}

impl DiffUpdateProcessor {
    /// Starts dormant processing from caller-owned exact resource state.
    #[must_use]
    pub fn start(
        resources: impl Into<Vec<DiffUpdateResource>>,
        options: DiffUpdateOptions,
    ) -> Self {
        let resources = resources
            .into()
            .into_iter()
            .map(|resource| ResourceState {
                original: resource.clone(),
                base: None,
                working: resource.snapshot,
                selector: None,
                visited: HashSet::new(),
                scheduled_at: None,
            })
            .collect();
        Self {
            options,
            resources,
            queue: VecDeque::new(),
            active: None,
            terminal: None,
            initialized: false,
            request_id: 0,
            patches_applied: 0,
            last_next_full_sync: 0,
            active_request_id: 0,
        }
    }

    /// Returns the current transition, initializing from the caller's clock.
    pub fn poll(&mut self, now_unix_seconds: u64, next_full_sync: u64) -> DiffUpdateStep {
        self.last_next_full_sync = next_full_sync;
        if !self.initialized {
            self.initialized = true;
            if let Err(error) = self.initialize(now_unix_seconds) {
                return self.fail(error, next_full_sync);
            }
        }
        self.current_step()
    }

    /// Consumes one caller-provided response and returns the next transition.
    ///
    /// The response must carry the active plan's request identity. A mismatch
    /// is returned as a `RequestMismatch` failure without consuming that plan.
    /// An unavailable response rolls every in-chain candidate back to the
    /// original installed snapshots. The same rollback rule applies to every
    /// unexpected error.
    pub fn accept_response(
        &mut self,
        response: DiffUpdateFetchResponse,
        now_unix_seconds: u64,
        next_full_sync: u64,
    ) -> DiffUpdateStep {
        self.last_next_full_sync = next_full_sync;
        if !self.initialized {
            return self.fail(
                DiffUpdateError::new(
                    DiffUpdateErrorKind::InvalidState,
                    "a fetch response cannot be accepted before polling",
                ),
                next_full_sync,
            );
        }
        let Some(active) = self.active.as_ref() else {
            return self.fail(
                DiffUpdateError::new(
                    DiffUpdateErrorKind::InvalidState,
                    "no fetch plan is active for this response",
                ),
                next_full_sync,
            );
        };
        if response.request_id() != self.active_request_id {
            return self.reject_response(
                DiffUpdateError::new(
                    DiffUpdateErrorKind::RequestMismatch,
                    format!(
                        "response request id {} does not match active fetch plan {}",
                        response.request_id(),
                        self.active_request_id
                    ),
                )
                .with_fetch_url(active.url.clone()),
                next_full_sync,
            );
        }
        let active = self
            .active
            .take()
            .expect("active fetch was checked immediately above");
        let outcome = match response {
            DiffUpdateFetchResponse::Success { bytes, .. } if bytes.is_empty() => {
                return self.unavailable(now_unix_seconds, next_full_sync);
            }
            DiffUpdateFetchResponse::NotFound { .. }
            | DiffUpdateFetchResponse::NoContent { .. } => {
                return self.unavailable(now_unix_seconds, next_full_sync);
            }
            DiffUpdateFetchResponse::Error { error, .. } => Err(DiffUpdateError::new(
                DiffUpdateErrorKind::Transport,
                "caller-reported differential update transport failure",
            )
            .with_fetch_url(active.url)
            .with_source(DiffUpdateErrorSource::Transport(error))),
            DiffUpdateFetchResponse::Success { bytes, .. } => {
                self.apply_response(&active, &bytes, now_unix_seconds)
            }
        };
        match outcome {
            Ok(()) => {
                self.patches_applied = self.patches_applied.saturating_add(1);
                self.current_step()
            }
            Err(error) => self.fail(error, next_full_sync),
        }
    }

    fn initialize(&mut self, now: u64) -> Result<(), DiffUpdateError> {
        validate_options(&self.options)?;
        if self.resources.is_empty() {
            return Err(DiffUpdateError::new(
                DiffUpdateErrorKind::InvalidConfiguration,
                "at least one installed resource is required",
            ));
        }
        let mut identities = HashSet::new();
        let parsed = self
            .resources
            .iter()
            .map(|resource| CanonicalBaseUrl::parse(&resource.original.url))
            .collect::<Result<Vec<_>, _>>()?;
        for (index, base) in parsed.into_iter().enumerate() {
            let resource_name = self.resources[index].original.resource_name.clone();
            self.resources[index].base = Some(base);
            let identity = (
                self.resources[index]
                    .base
                    .as_ref()
                    .expect("parsed base")
                    .canonical(),
                resource_name.clone(),
            );
            if !identities.insert(identity.clone()) {
                return Err(DiffUpdateError::new(
                    DiffUpdateErrorKind::InvalidConfiguration,
                    format!(
                        "installed resource `{}` is duplicated for canonical URL `{}`",
                        resource_name.as_deref().unwrap_or("<unnamed>"),
                        identity.0
                    ),
                ));
            }
        }
        let mut next = Vec::new();
        for index in 0..self.resources.len() {
            let path = analyze_snapshot(
                &self.resources[index].working,
                now,
                &self.options.filter_list_parse,
            )?;
            validate_selector(&path, &self.resources[index].original)?;
            let prepared = self.prepare_url(index, &path, now)?;
            next.push(prepared);
        }
        for prepared in next {
            self.commit_prepared(prepared);
        }
        Ok(())
    }

    fn apply_response(
        &mut self,
        active: &PendingFetch,
        bytes: &[u8],
        now: u64,
    ) -> Result<(), DiffUpdateError> {
        let patch_text = std::str::from_utf8(bytes).map_err(|error| {
            DiffUpdateError::new(
                DiffUpdateErrorKind::InvalidEncoding,
                format!("patch response is not UTF-8: {error}"),
            )
            .with_fetch_url(active.url.clone())
        })?;
        let patch = DiffPatchParser::parse(patch_text).map_err(|error| {
            DiffUpdateError::new(DiffUpdateErrorKind::PatchParse, "invalid patch response")
                .with_fetch_url(active.url.clone())
                .with_source(DiffUpdateErrorSource::PatchParse(error))
        })?;
        let applied = self.apply_patch(active, &patch)?;
        let mut candidates = Vec::with_capacity(applied.len());
        for (target, result) in active.targets.iter().zip(applied) {
            let path = analyze_snapshot(result.bytes(), now, &self.options.filter_list_parse)
                .map_err(|error| error.with_fetch_url(active.url.clone()))?;
            validate_selector(&path, &self.resources[target.resource].original)?;
            let prepared = self.prepare_url_after(active, target.resource, &path, now)?;
            candidates.push((target.resource, result.into_bytes(), prepared));
        }
        for (index, bytes, prepared) in candidates {
            let next = prepared.next_url.clone();
            let target = PendingTarget {
                resource: index,
                selector: prepared.selector.clone(),
            };
            {
                let state = &mut self.resources[index];
                state.working = bytes;
                state.selector = prepared.selector;
                state.scheduled_at = prepared.scheduled_at;
                if let Some(url) = next.as_ref() {
                    state.visited.insert(url.clone());
                }
            }
            if let Some(url) = next {
                self.enqueue(target, url);
            }
        }
        Ok(())
    }

    fn apply_patch(
        &self,
        active: &PendingFetch,
        patch: &DiffPatch,
    ) -> Result<Vec<AppliedDiff>, DiffUpdateError> {
        let resources = active
            .targets
            .iter()
            .map(|target| {
                let resource = &self.resources[target.resource];
                match &target.selector {
                    Some(name) => DiffApplyResource::named(name, &resource.working),
                    None => DiffApplyResource::unnamed(&resource.working),
                }
            })
            .collect::<Vec<_>>();
        let applied = DiffPatchApplier::apply_batch_with_options(
            patch,
            &resources,
            &self.options.patch_apply,
        )
        .map_err(|error| {
            DiffUpdateError::new(
                DiffUpdateErrorKind::PatchApply,
                "transactional patch application failed",
            )
            .with_fetch_url(active.url.clone())
            .with_source(DiffUpdateErrorSource::PatchApply(error))
        })?;
        match_applied_results(active, applied)
    }

    fn prepare_url(
        &self,
        index: usize,
        path: &DiffPath,
        now: u64,
    ) -> Result<PreparedNext, DiffUpdateError> {
        self.prepare_url_with_visited(index, path, now, &HashSet::new())
    }

    fn prepare_url_after(
        &self,
        active: &PendingFetch,
        index: usize,
        path: &DiffPath,
        now: u64,
    ) -> Result<PreparedNext, DiffUpdateError> {
        let _ = active;
        self.prepare_url_with_visited(index, path, now, &self.resources[index].visited)
    }

    fn prepare_url_with_visited(
        &self,
        index: usize,
        path: &DiffPath,
        now: u64,
        visited: &HashSet<String>,
    ) -> Result<PreparedNext, DiffUpdateError> {
        if path.is_expired_at(now) {
            return Err(DiffUpdateError::new(
                DiffUpdateErrorKind::DiffPath,
                format!(
                    "Diff-Path expired at {} before caller time {now}",
                    path.expires_at_seconds()
                ),
            ));
        }
        let url = self.resources[index]
            .base
            .as_ref()
            .expect("initialized resource URL")
            .resolve(path)?;
        if visited.contains(&url) {
            return Err(DiffUpdateError::new(
                DiffUpdateErrorKind::RepeatedUrl,
                format!("resource repeated canonical fetch URL `{url}`"),
            )
            .with_fetch_url(url));
        }
        if visited.len() >= self.options.max_chain_depth {
            return Err(DiffUpdateError::new(
                DiffUpdateErrorKind::ChainLimit,
                format!(
                    "resource update chain exceeds {} fetches",
                    self.options.max_chain_depth
                ),
            )
            .with_fetch_url(url));
        }
        if path.timestamp_seconds() > now {
            return Ok(PreparedNext {
                resource: index,
                next_url: None,
                selector: path.resource_name().map(str::to_owned),
                scheduled_at: Some(path.expires_at_seconds()),
            });
        }
        Ok(PreparedNext {
            resource: index,
            next_url: Some(url),
            selector: path.resource_name().map(str::to_owned),
            scheduled_at: None,
        })
    }

    fn commit_prepared(&mut self, prepared: PreparedNext) {
        let state = &mut self.resources[prepared.resource];
        state.selector = prepared.selector.clone();
        state.scheduled_at = prepared.scheduled_at;
        if let Some(url) = prepared.next_url {
            state.visited.insert(url.clone());
            self.enqueue(
                PendingTarget {
                    resource: prepared.resource,
                    selector: prepared.selector,
                },
                url,
            );
        }
    }

    fn enqueue(&mut self, target: PendingTarget, url: String) {
        if let Some(pending) = self.queue.iter_mut().find(|pending| pending.url == url) {
            pending.targets.push(target);
        } else {
            self.queue.push_back(PendingFetch {
                url,
                targets: vec![target],
            });
        }
    }

    fn current_step(&mut self) -> DiffUpdateStep {
        if let Some(terminal) = &self.terminal {
            return terminal_step(terminal);
        }
        if self.active.is_none() {
            self.active = self.queue.pop_front();
            if self.active.is_some() {
                self.active_request_id = self.request_id;
                self.request_id = self.request_id.saturating_add(1);
            }
        }
        let Some(active) = self.active.as_ref() else {
            return self.complete_success();
        };
        let plan = DiffUpdateFetchPlan {
            url: active.url.clone(),
            selectors: active
                .targets
                .iter()
                .map(|target| target.selector.clone())
                .collect(),
            request_id: self.active_request_id,
            chain_depth: active
                .targets
                .iter()
                .map(|target| self.resources[target.resource].visited.len())
                .max()
                .unwrap_or(0),
        };
        DiffUpdateStep::Fetch(plan)
    }

    fn complete_success(&mut self) -> DiffUpdateStep {
        let Some(at) = self
            .resources
            .iter()
            .filter_map(|resource| resource.scheduled_at)
            .min()
        else {
            return self.fail(
                DiffUpdateError::new(
                    DiffUpdateErrorKind::DiffPath,
                    "updated resources do not contain a valid next schedule",
                ),
                self.last_next_full_sync,
            );
        };
        let result = DiffUpdateResult {
            kind: if self.patches_applied == 0 {
                DiffUpdateCompletionKind::Current
            } else {
                DiffUpdateCompletionKind::Updated
            },
            resources: self
                .resources
                .iter()
                .map(|resource| DiffUpdateResource {
                    url: resource.original.url.clone(),
                    resource_name: resource.original.resource_name.clone(),
                    snapshot: resource.working.clone(),
                })
                .collect(),
            schedule: DiffUpdateSchedule {
                kind: DiffUpdateScheduleKind::NextPathExpiration,
                at_unix_seconds: at,
            },
            patches_applied: self.patches_applied,
        };
        self.terminal = Some(TerminalState::Complete(result.clone()));
        DiffUpdateStep::Complete(result)
    }

    fn unavailable(&mut self, now: u64, next_full_sync: u64) -> DiffUpdateStep {
        let Some(at) = now.checked_add(self.options.unavailable_retry_seconds) else {
            return self.fail(
                DiffUpdateError::new(
                    DiffUpdateErrorKind::TimeOverflow,
                    "unavailable-response retry timestamp overflowed",
                ),
                next_full_sync,
            );
        };
        let result = DiffUpdateResult {
            kind: DiffUpdateCompletionKind::Unavailable,
            resources: self.original_resources(),
            schedule: DiffUpdateSchedule {
                kind: DiffUpdateScheduleKind::UnavailableRetry,
                at_unix_seconds: at,
            },
            patches_applied: 0,
        };
        self.terminal = Some(TerminalState::Complete(result.clone()));
        DiffUpdateStep::Complete(result)
    }

    fn fail(&mut self, error: DiffUpdateError, next_full_sync: u64) -> DiffUpdateStep {
        let failure = self.failure(error, next_full_sync);
        self.terminal = Some(TerminalState::Failed(failure.clone()));
        DiffUpdateStep::Failed(failure)
    }

    fn reject_response(&self, error: DiffUpdateError, next_full_sync: u64) -> DiffUpdateStep {
        DiffUpdateStep::Failed(self.failure(error, next_full_sync))
    }

    fn failure(&self, error: DiffUpdateError, next_full_sync: u64) -> DiffUpdateFailure {
        DiffUpdateFailure {
            error,
            resources: self.original_resources(),
            schedule: DiffUpdateSchedule {
                kind: DiffUpdateScheduleKind::FullSyncFallback,
                at_unix_seconds: next_full_sync,
            },
        }
    }

    fn original_resources(&self) -> Vec<DiffUpdateResource> {
        self.resources
            .iter()
            .map(|resource| resource.original.clone())
            .collect()
    }
}

#[derive(Clone, Debug)]
struct PreparedNext {
    resource: usize,
    next_url: Option<String>,
    selector: Option<String>,
    scheduled_at: Option<u64>,
}

fn match_applied_results(
    active: &PendingFetch,
    applied: Vec<AppliedDiff>,
) -> Result<Vec<AppliedDiff>, DiffUpdateError> {
    if applied.len() != active.targets.len() {
        return Err(DiffUpdateError::new(
            DiffUpdateErrorKind::PatchApply,
            format!(
                "patch produced {} matched results for {} active selectors",
                applied.len(),
                active.targets.len()
            ),
        )
        .with_fetch_url(active.url.clone()));
    }
    let mut unused = applied.into_iter().map(Some).collect::<Vec<_>>();
    let mut ordered = Vec::with_capacity(active.targets.len());
    for target in &active.targets {
        let matches = unused
            .iter()
            .enumerate()
            .filter(|(_, result)| {
                result
                    .as_ref()
                    .is_some_and(|result| result.resource_name() == target.selector.as_deref())
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(DiffUpdateError::new(
                DiffUpdateErrorKind::PatchApply,
                format!(
                    "patch result selector {:?} matched {} times for the active fetch",
                    target.selector,
                    matches.len()
                ),
            )
            .with_fetch_url(active.url.clone()));
        }
        ordered.push(
            unused[matches[0]]
                .take()
                .expect("matched patch result is unused"),
        );
    }
    if unused.iter().any(Option::is_some) {
        return Err(DiffUpdateError::new(
            DiffUpdateErrorKind::PatchApply,
            "patch produced an extra result for the active selector set",
        )
        .with_fetch_url(active.url.clone()));
    }
    Ok(ordered)
}

fn validate_options(options: &DiffUpdateOptions) -> Result<(), DiffUpdateError> {
    if options.max_chain_depth == 0 {
        return Err(DiffUpdateError::new(
            DiffUpdateErrorKind::InvalidConfiguration,
            "max_chain_depth must be positive",
        ));
    }
    if options.unavailable_retry_seconds < MIN_DIFF_UPDATE_RETRY_SECONDS {
        return Err(DiffUpdateError::new(
            DiffUpdateErrorKind::InvalidConfiguration,
            format!("unavailable_retry_seconds must be at least {MIN_DIFF_UPDATE_RETRY_SECONDS}"),
        ));
    }
    Ok(())
}

fn analyze_snapshot(
    bytes: &[u8],
    now: u64,
    options: &FilterListParseOptions,
) -> Result<DiffPath, DiffUpdateError> {
    let text = std::str::from_utf8(bytes).map_err(|error| {
        DiffUpdateError::new(
            DiffUpdateErrorKind::InvalidEncoding,
            format!("filter-list snapshot is not UTF-8: {error}"),
        )
    })?;
    let list = FilterListPipeline::default()
        .parse_with_options(text, options)
        .map_err(|error| {
            DiffUpdateError::new(
                DiffUpdateErrorKind::FilterListParse,
                "updated filter-list parsing failed",
            )
            .with_source(DiffUpdateErrorSource::FilterListParse(error))
        })?;
    let analysis = analyze_filter_list_at(&list, now).map_err(|error| {
        DiffUpdateError::new(
            DiffUpdateErrorKind::DiffPath,
            "updated Diff-Path analysis failed",
        )
        .with_source(DiffUpdateErrorSource::DiffPath(error))
    })?;
    match analysis.state() {
        DiffPathState::Missing => Err(DiffUpdateError::new(
            DiffUpdateErrorKind::DiffPath,
            "updated filter list is missing mandatory Diff-Path metadata",
        )),
        DiffPathState::Parsed | DiffPathState::Unexpired | DiffPathState::Expired => {
            analysis.path().cloned().ok_or_else(|| {
                DiffUpdateError::new(
                    DiffUpdateErrorKind::DiffPath,
                    "Diff-Path analysis did not retain its path",
                )
            })
        }
    }
}

fn validate_selector(
    path: &DiffPath,
    resource: &DiffUpdateResource,
) -> Result<(), DiffUpdateError> {
    if path.resource_name() != resource.resource_name() {
        return Err(DiffUpdateError::new(
            DiffUpdateErrorKind::DiffPath,
            format!(
                "Diff-Path resource selector {:?} does not match installed resource {:?}",
                path.resource_name(),
                resource.resource_name()
            ),
        ));
    }
    Ok(())
}

fn terminal_step(terminal: &TerminalState) -> DiffUpdateStep {
    match terminal {
        TerminalState::Complete(result) => DiffUpdateStep::Complete(result.clone()),
        TerminalState::Failed(failure) => DiffUpdateStep::Failed(failure.clone()),
    }
}

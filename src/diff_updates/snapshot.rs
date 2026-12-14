use crate::errors::{DiffApplyErrorKind, DiffPatchGenerationError, DiffPatchGenerationErrorKind};

use super::apply::{DiffPatchApplier, DiffPatchApplyOptions};
use super::digest::calculate_diff_digest;
use super::patch_generator::DiffPatchGenerator;
use super::patch_model::{
    DiffBlock, DiffDigestAlgorithm, DiffDirective, DiffField, DiffFieldRecord, DiffLineEnding,
    DiffPatch, DiffPayloadLine, RcsEdit,
};

/// Digest fields emitted for a generated snapshot patch.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum DiffPatchDigestConfig {
    /// Emit an unsigned patch directive.
    None,
    /// Emit only the compatibility-standard SHA-1 `checksum` field.
    #[default]
    Sha1,
    /// Emit both `checksum` and the compatible `sha256` extension.
    Sha1AndSha256,
}

/// Behavior when both snapshots are exactly equal.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum DiffPatchEqualPolicy {
    /// Return a controlled, unsigned empty RCS patch.
    #[default]
    Empty,
    /// Emit a zero-line directive, including selected name and digests.
    Directive,
}

/// Bounded options shared by snapshot generation and AST serialization.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DiffPatchGenerateOptions {
    /// Reuse complete retained AST raw text during serialization.
    pub preserve_raw: bool,
    /// Maximum admitted bytes for the source snapshot.
    pub max_input_bytes: usize,
    /// Maximum admitted bytes for the target and self-applied output.
    pub max_target_bytes: usize,
    /// Maximum source and target logical lines.
    pub max_lines: usize,
    /// Maximum RCS edit commands in the generated patch.
    pub max_edits: usize,
    /// Maximum deterministic line-comparison and reconstruction steps.
    pub max_internal_work: usize,
    /// Maximum serialized patch bytes.
    pub max_output_bytes: usize,
    /// Digest fields to advertise over the exact target bytes.
    pub digest: DiffPatchDigestConfig,
    /// Policy for exactly equal source and target bytes.
    pub equal: DiffPatchEqualPolicy,
}

impl Default for DiffPatchGenerateOptions {
    fn default() -> Self {
        Self {
            preserve_raw: false,
            max_input_bytes: 16 * 1024 * 1024,
            max_target_bytes: 16 * 1024 * 1024,
            max_lines: 1_000_000,
            max_edits: 65_536,
            max_internal_work: 16 * 1024 * 1024,
            max_output_bytes: 16 * 1024 * 1024,
            digest: DiffPatchDigestConfig::Sha1,
            equal: DiffPatchEqualPolicy::Empty,
        }
    }
}

impl DiffPatchGenerateOptions {
    /// Sets the source and target snapshot byte limits.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_input_bytes = max_bytes;
        self.max_target_bytes = max_bytes;
        self
    }

    /// Sets the logical-line limit for each snapshot.
    #[must_use]
    pub const fn with_max_lines(mut self, max_lines: usize) -> Self {
        self.max_lines = max_lines;
        self
    }

    /// Sets the maximum generated RCS edit count.
    #[must_use]
    pub const fn with_max_edits(mut self, max_edits: usize) -> Self {
        self.max_edits = max_edits;
        self
    }

    /// Sets the bounded deterministic diff work budget.
    #[must_use]
    pub const fn with_max_internal_work(mut self, max_internal_work: usize) -> Self {
        self.max_internal_work = max_internal_work;
        self
    }

    /// Sets the maximum serialized patch byte length.
    #[must_use]
    pub const fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    /// Selects the generated digest fields.
    #[must_use]
    pub const fn with_digests(mut self, digest: DiffPatchDigestConfig) -> Self {
        self.digest = digest;
        self
    }

    /// Selects behavior for equal snapshots.
    #[must_use]
    pub const fn with_equal_policy(mut self, equal: DiffPatchEqualPolicy) -> Self {
        self.equal = equal;
        self
    }
}

impl DiffPatchGenerator {
    /// Generates a bounded RCS patch AST from exact source and target bytes.
    ///
    /// Line equality includes each LF, CRLF, CR, or unterminated final record
    /// byte. The returned patch is self-applied through [`DiffPatchApplier`],
    /// its emitted digests are checked, and its result must equal `target`
    /// before this method returns. Non-UTF-8 added bytes remain exact.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPatchGenerationError`] for capacity or work exhaustion,
    /// invalid names or framing, non-representable RCS payloads, serialization
    /// overflow, or a failed exact self-application.
    pub fn between(
        source: impl AsRef<[u8]>,
        target: impl AsRef<[u8]>,
        name: Option<&str>,
    ) -> Result<DiffPatch, DiffPatchGenerationError> {
        Self::between_with_options(source, target, name, &DiffPatchGenerateOptions::default())
    }

    /// Generates a bounded exact snapshot patch with explicit options.
    ///
    /// # Errors
    ///
    /// See [`between`](Self::between).
    pub fn between_with_options(
        source: impl AsRef<[u8]>,
        target: impl AsRef<[u8]>,
        name: Option<&str>,
        options: &DiffPatchGenerateOptions,
    ) -> Result<DiffPatch, DiffPatchGenerationError> {
        let source = source.as_ref();
        let target = target.as_ref();
        check_capacity("source bytes", source.len(), options.max_input_bytes)?;
        check_capacity("target bytes", target.len(), options.max_target_bytes)?;
        validate_name(name)?;
        let source_lines = split_lines(source, options.max_lines)?;
        let target_lines = split_lines(target, options.max_lines)?;
        if source == target && options.equal == DiffPatchEqualPolicy::Empty {
            return finish_and_verify(source, target, empty_unsigned_patch(), options);
        }
        let matches = bounded_lcs_matches(source, target, &source_lines, &target_lines, options)?;
        let edits = edits_from_matches(
            source,
            target,
            &source_lines,
            &target_lines,
            &matches,
            options,
        )?;
        let patch = construct_patch(edits, target, name, options)?;
        finish_and_verify(source, target, patch, options)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Match {
    source: usize,
    target: usize,
}

fn empty_unsigned_patch() -> DiffPatch {
    DiffPatch::new(vec![DiffBlock::unsigned(Vec::new())])
}

fn validate_name(name: Option<&str>) -> Result<(), DiffPatchGenerationError> {
    if name.is_some_and(|name| {
        !(1..=64).contains(&name.len())
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    }) {
        return Err(error(
            DiffPatchGenerationErrorKind::InvalidInput,
            "patch name must contain 1..=64 ASCII letters, digits, underscores, or hyphens",
        ));
    }
    Ok(())
}

fn split_lines(
    input: &[u8],
    max_lines: usize,
) -> Result<Vec<(usize, usize)>, DiffPatchGenerationError> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut cursor = 0;
    while cursor < input.len() {
        match input[cursor] {
            b'\r' => {
                cursor += if input.get(cursor + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
                push_line(&mut lines, start, cursor, max_lines)?;
                start = cursor;
            }
            b'\n' => {
                cursor += 1;
                push_line(&mut lines, start, cursor, max_lines)?;
                start = cursor;
            }
            _ => cursor += 1,
        }
    }
    if start < input.len() {
        push_line(&mut lines, start, input.len(), max_lines)?;
    }
    Ok(lines)
}

fn push_line(
    lines: &mut Vec<(usize, usize)>,
    start: usize,
    end: usize,
    max_lines: usize,
) -> Result<(), DiffPatchGenerationError> {
    let requested = lines.len().checked_add(1).ok_or_else(|| {
        error(
            DiffPatchGenerationErrorKind::CapacityOverflow,
            "logical line count overflow",
        )
    })?;
    check_capacity("snapshot lines", requested, max_lines)?;
    lines.push((start, end));
    Ok(())
}

fn bounded_lcs_matches(
    source: &[u8],
    target: &[u8],
    source_lines: &[(usize, usize)],
    target_lines: &[(usize, usize)],
    options: &DiffPatchGenerateOptions,
) -> Result<Vec<Match>, DiffPatchGenerationError> {
    let mut matches = Vec::new();
    let mut work = Work::new(options.max_internal_work);
    lcs_recursive(
        0,
        source_lines.len(),
        0,
        target_lines.len(),
        source,
        target,
        source_lines,
        target_lines,
        &mut work,
        &mut matches,
    )?;
    Ok(matches)
}

#[allow(clippy::too_many_arguments)]
fn lcs_recursive(
    source_start: usize,
    source_end: usize,
    target_start: usize,
    target_end: usize,
    source: &[u8],
    target: &[u8],
    source_lines: &[(usize, usize)],
    target_lines: &[(usize, usize)],
    work: &mut Work,
    output: &mut Vec<Match>,
) -> Result<(), DiffPatchGenerationError> {
    let mut source_start = source_start;
    let mut target_start = target_start;
    let mut source_end = source_end;
    let mut target_end = target_end;
    while source_start < source_end
        && target_start < target_end
        && equal_line(
            source_start,
            target_start,
            source,
            target,
            source_lines,
            target_lines,
            work,
        )?
    {
        output.push(Match {
            source: source_start,
            target: target_start,
        });
        source_start += 1;
        target_start += 1;
    }
    let mut suffix = 0;
    while source_start < source_end - suffix
        && target_start < target_end - suffix
        && equal_line(
            source_end - suffix - 1,
            target_end - suffix - 1,
            source,
            target,
            source_lines,
            target_lines,
            work,
        )?
    {
        suffix += 1;
    }
    if source_start == source_end || target_start == target_end {
        append_suffix(output, source_end, target_end, suffix);
        return Ok(());
    }
    if suffix != 0 {
        source_end -= suffix;
        target_end -= suffix;
    }
    if source_end - source_start == 1 {
        for target_index in target_start..target_end {
            if equal_line(
                source_start,
                target_index,
                source,
                target,
                source_lines,
                target_lines,
                work,
            )? {
                output.push(Match {
                    source: source_start,
                    target: target_index,
                });
                break;
            }
        }
        append_suffix(output, source_end + suffix, target_end + suffix, suffix);
        return Ok(());
    }
    if target_end - target_start == 1 {
        for source_index in source_start..source_end {
            if equal_line(
                source_index,
                target_start,
                source,
                target,
                source_lines,
                target_lines,
                work,
            )? {
                output.push(Match {
                    source: source_index,
                    target: target_start,
                });
                break;
            }
        }
        append_suffix(output, source_end + suffix, target_end + suffix, suffix);
        return Ok(());
    }
    let middle = source_start + (source_end - source_start) / 2;
    let forward = lcs_lengths(
        &source_lines[source_start..middle],
        &target_lines[target_start..target_end],
        source,
        target,
        work,
    )?;
    let mut reverse_source = source_lines[middle..source_end].to_vec();
    reverse_source.reverse();
    let mut reverse_target = target_lines[target_start..target_end].to_vec();
    reverse_target.reverse();
    let reverse = lcs_lengths_slices(&reverse_source, &reverse_target, source, target, work)?;
    let mut split = 0;
    let mut best = 0;
    for index in 0..=target_end - target_start {
        let score = forward[index] + reverse[target_end - target_start - index];
        if score > best {
            best = score;
            split = index;
        }
    }
    let target_middle = target_start + split;
    lcs_recursive(
        source_start,
        middle,
        target_start,
        target_middle,
        source,
        target,
        source_lines,
        target_lines,
        work,
        output,
    )?;
    lcs_recursive(
        middle,
        source_end,
        target_middle,
        target_end,
        source,
        target,
        source_lines,
        target_lines,
        work,
        output,
    )?;
    append_suffix(output, source_end + suffix, target_end + suffix, suffix);
    Ok(())
}

fn append_suffix(output: &mut Vec<Match>, source_end: usize, target_end: usize, count: usize) {
    for offset in (0..count).rev() {
        output.push(Match {
            source: source_end - offset - 1,
            target: target_end - offset - 1,
        });
    }
}

fn lcs_lengths(
    source: &[(usize, usize)],
    target: &[(usize, usize)],
    source_bytes: &[u8],
    target_bytes: &[u8],
    work: &mut Work,
) -> Result<Vec<usize>, DiffPatchGenerationError> {
    lcs_lengths_slices(source, target, source_bytes, target_bytes, work)
}

fn lcs_lengths_slices(
    source: &[(usize, usize)],
    target: &[(usize, usize)],
    source_bytes: &[u8],
    target_bytes: &[u8],
    work: &mut Work,
) -> Result<Vec<usize>, DiffPatchGenerationError> {
    let mut lengths = vec![0; target.len() + 1];
    for &(source_start, source_end) in source {
        let mut diagonal = 0;
        for (index, &(target_start, target_end)) in target.iter().enumerate() {
            work.step()?;
            let prior = lengths[index + 1];
            lengths[index + 1] = if source_bytes[source_start..source_end]
                == target_bytes[target_start..target_end]
            {
                diagonal + 1
            } else {
                prior.max(lengths[index])
            };
            diagonal = prior;
        }
    }
    Ok(lengths)
}

fn equal_line(
    source_index: usize,
    target_index: usize,
    source: &[u8],
    target: &[u8],
    source_lines: &[(usize, usize)],
    target_lines: &[(usize, usize)],
    work: &mut Work,
) -> Result<bool, DiffPatchGenerationError> {
    work.step()?;
    let (source_start, source_end) = source_lines[source_index];
    let (target_start, target_end) = target_lines[target_index];
    Ok(source[source_start..source_end] == target[target_start..target_end])
}

fn edits_from_matches(
    source: &[u8],
    target: &[u8],
    source_lines: &[(usize, usize)],
    target_lines: &[(usize, usize)],
    matches: &[Match],
    options: &DiffPatchGenerateOptions,
) -> Result<Vec<RcsEdit>, DiffPatchGenerationError> {
    let mut edits = Vec::new();
    let mut source_cursor = 0;
    let mut target_cursor = 0;
    for matched in matches.iter().copied().chain(std::iter::once(Match {
        source: source_lines.len(),
        target: target_lines.len(),
    })) {
        if matched.target < target_lines.len()
            && target_cursor < matched.target
            && target[target_lines[matched.target - 1].1 - 1] == b'\r'
        {
            continue;
        }
        append_hunk(
            &mut edits,
            source_cursor,
            matched.source,
            target_cursor,
            matched.target,
            target,
            target_lines,
            options,
        )?;
        if matched.source < source_lines.len() {
            debug_assert_eq!(
                &source[source_lines[matched.source].0..source_lines[matched.source].1],
                &target[target_lines[matched.target].0..target_lines[matched.target].1]
            );
            source_cursor = matched.source + 1;
            target_cursor = matched.target + 1;
        }
    }
    if edits.len() > options.max_edits {
        return Err(capacity(
            "RCS edit operations",
            edits.len(),
            options.max_edits,
        ));
    }
    Ok(edits)
}

#[allow(clippy::too_many_arguments)]
fn append_hunk(
    edits: &mut Vec<RcsEdit>,
    source_start: usize,
    source_end: usize,
    target_start: usize,
    target_end: usize,
    target: &[u8],
    target_lines: &[(usize, usize)],
    options: &DiffPatchGenerateOptions,
) -> Result<(), DiffPatchGenerationError> {
    if source_start == source_end && target_start == target_end {
        return Ok(());
    }
    if source_start != source_end {
        push_edit(
            edits,
            RcsEdit::delete(source_start + 1, source_end - source_start),
            options,
        )?;
    }
    if target_start != target_end {
        let range_start = target_lines[target_start].0;
        let range_end = target_lines[target_end - 1].1;
        let mut payload = Vec::new();
        let mut record_start = range_start;
        for index in range_start..range_end {
            if target[index] != b'\n' {
                continue;
            }
            let record = if index > record_start && target[index - 1] == b'\r' {
                DiffPayloadLine::from_bytes(
                    target[record_start..index - 1].to_vec(),
                    DiffLineEnding::CrLf,
                )
            } else {
                DiffPayloadLine::from_bytes(
                    target[record_start..index].to_vec(),
                    DiffLineEnding::Lf,
                )
            };
            payload.push(record);
            record_start = index + 1;
        }
        if record_start < range_end {
            if target_end != target_lines.len() {
                return Err(error(
                    DiffPatchGenerationErrorKind::InvalidInput,
                    "added target records before retained data must end in patch LF framing",
                ));
            }
            payload.push(DiffPayloadLine::from_bytes(
                target[record_start..range_end].to_vec(),
                DiffLineEnding::Unterminated,
            ));
        }
        debug_assert!(!payload.is_empty());
        push_edit(edits, RcsEdit::add(source_end, payload), options)?;
    }
    Ok(())
}

fn push_edit(
    edits: &mut Vec<RcsEdit>,
    edit: RcsEdit,
    options: &DiffPatchGenerateOptions,
) -> Result<(), DiffPatchGenerationError> {
    let requested = edits.len().checked_add(1).ok_or_else(|| {
        error(
            DiffPatchGenerationErrorKind::CapacityOverflow,
            "RCS edit count overflow",
        )
    })?;
    check_capacity("RCS edit operations", requested, options.max_edits)?;
    edits.push(edit);
    Ok(())
}

fn construct_patch(
    edits: Vec<RcsEdit>,
    target: &[u8],
    name: Option<&str>,
    options: &DiffPatchGenerateOptions,
) -> Result<DiffPatch, DiffPatchGenerationError> {
    if name.is_none()
        && options.digest == DiffPatchDigestConfig::None
        && options.equal != DiffPatchEqualPolicy::Directive
    {
        return Ok(DiffPatch::new(vec![DiffBlock::unsigned(edits)]));
    }
    let body =
        super::patch_generator::RcsDiffGenerator::generate_bytes_with_options(&edits, options)?;
    let body_lines = body.iter().filter(|byte| **byte == b'\n').count();
    let mut fields = Vec::new();
    if let Some(name) = name {
        fields.push(DiffFieldRecord::new(DiffField::Name(name.to_owned())));
    }
    match options.digest {
        DiffPatchDigestConfig::None => {}
        DiffPatchDigestConfig::Sha1 => fields.push(
            calculate_diff_digest(DiffDigestAlgorithm::Sha1, target)
                .to_field_record(Default::default()),
        ),
        DiffPatchDigestConfig::Sha1AndSha256 => {
            fields.push(
                calculate_diff_digest(DiffDigestAlgorithm::Sha1, target)
                    .to_field_record(Default::default()),
            );
            fields.push(DiffFieldRecord::new(DiffField::Lines(body_lines)));
            fields.push(
                calculate_diff_digest(DiffDigestAlgorithm::Sha256, target)
                    .to_field_record(Default::default()),
            );
            return Ok(DiffPatch::new(vec![DiffBlock::directed(
                DiffDirective::new(fields),
                edits,
            )]));
        }
    }
    fields.push(DiffFieldRecord::new(DiffField::Lines(body_lines)));
    Ok(DiffPatch::new(vec![DiffBlock::directed(
        DiffDirective::new(fields),
        edits,
    )]))
}

fn finish_and_verify(
    source: &[u8],
    target: &[u8],
    patch: DiffPatch,
    options: &DiffPatchGenerateOptions,
) -> Result<DiffPatch, DiffPatchGenerationError> {
    DiffPatchGenerator::generate_bytes_with_options(&patch, options)?;
    let apply_options = DiffPatchApplyOptions {
        max_input_bytes: options.max_input_bytes,
        max_output_bytes: options.max_target_bytes,
        max_edits: options.max_edits,
        max_lines: options.max_lines,
        max_resources: 1,
    };
    let generated_name = patch
        .blocks()
        .first()
        .and_then(DiffBlock::directive)
        .and_then(DiffDirective::name);
    let applied = match generated_name {
        Some(name) => {
            DiffPatchApplier::apply_named_with_options(source, &patch, name, &apply_options)
        }
        None => DiffPatchApplier::apply_with_options(source, &patch, &apply_options),
    }
    .map_err(|apply_error| match apply_error.kind() {
        DiffApplyErrorKind::CapacityOverflow => error(
            DiffPatchGenerationErrorKind::CapacityOverflow,
            format!("generated patch exceeded an application capacity: {apply_error}"),
        ),
        _ => error(
            DiffPatchGenerationErrorKind::SelfApplyMismatch,
            format!("generated patch failed self-application: {apply_error}"),
        ),
    })?;
    if applied.bytes() != target {
        return Err(error(
            DiffPatchGenerationErrorKind::SelfApplyMismatch,
            "generated patch self-application did not reproduce the exact target",
        ));
    }
    Ok(patch)
}

fn check_capacity(
    region: &str,
    requested: usize,
    limit: usize,
) -> Result<(), DiffPatchGenerationError> {
    if requested > limit {
        return Err(capacity(region, requested, limit));
    }
    Ok(())
}

fn capacity(region: &str, requested: usize, limit: usize) -> DiffPatchGenerationError {
    error(
        DiffPatchGenerationErrorKind::CapacityOverflow,
        format!("{region} capacity exceeded: requested {requested}, limit {limit}"),
    )
}

fn error(
    kind: DiffPatchGenerationErrorKind,
    message: impl Into<String>,
) -> DiffPatchGenerationError {
    DiffPatchGenerationError::new(kind, message)
}

struct Work {
    used: usize,
    limit: usize,
}

impl Work {
    const fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    fn step(&mut self) -> Result<(), DiffPatchGenerationError> {
        self.used = self.used.checked_add(1).ok_or_else(|| {
            error(
                DiffPatchGenerationErrorKind::WorkLimitExceeded,
                "internal diff work counter overflow",
            )
        })?;
        if self.used > self.limit {
            return Err(error(
                DiffPatchGenerationErrorKind::WorkLimitExceeded,
                format!(
                    "bounded diff work exhausted: requested {}, limit {}",
                    self.used, self.limit
                ),
            ));
        }
        Ok(())
    }
}

use std::collections::HashSet;

use crate::errors::{DiffApplyDigestMismatch, DiffApplyError, DiffApplyErrorKind, DiffDigestError};
use crate::nodes::SourceSpan;

use super::digest::{DiffDigestVerification, verify_diff_digests};
use super::patch_model::{DiffBlock, DiffPatch, DiffPayloadLine, RcsEditKind};

/// Bounded options for exact-byte differential-patch application.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DiffPatchApplyOptions {
    /// Maximum bytes admitted for one base resource.
    pub max_input_bytes: usize,
    /// Maximum bytes returned for one candidate output.
    pub max_output_bytes: usize,
    /// Maximum RCS edits applied across one transaction.
    pub max_edits: usize,
    /// Maximum base and candidate lines for one resource.
    pub max_lines: usize,
    /// Maximum resource inputs admitted by one batch transaction.
    pub max_resources: usize,
}

impl Default for DiffPatchApplyOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_output_bytes: 16 * 1024 * 1024,
            max_edits: 65_536,
            max_lines: 1_000_000,
            max_resources: 1_024,
        }
    }
}

/// One caller-owned base input for an atomic named patch batch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DiffApplyResource<'a> {
    resource_name: Option<&'a str>,
    bytes: &'a [u8],
}

impl<'a> DiffApplyResource<'a> {
    /// Constructs a named batch resource.
    #[must_use]
    pub const fn named(resource_name: &'a str, bytes: &'a [u8]) -> Self {
        Self {
            resource_name: Some(resource_name),
            bytes,
        }
    }

    /// Constructs an unnamed resource for a sole unnamed patch block.
    #[must_use]
    pub const fn unnamed(bytes: &'a [u8]) -> Self {
        Self {
            resource_name: None,
            bytes,
        }
    }

    /// Returns the exact resource selector, when named.
    #[must_use]
    pub const fn resource_name(&self) -> Option<&'a str> {
        self.resource_name
    }

    /// Returns the exact original base bytes.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// One owned, digest-verified differential-patch output.
///
/// The output and retained digest verification are returned only after the
/// complete single or batch transaction succeeds. Bytes are never converted
/// through UTF-8 or normalized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedDiff {
    resource_name: Option<String>,
    bytes: Vec<u8>,
    verification: DiffDigestVerification,
    edits_applied: usize,
}

impl AppliedDiff {
    /// Returns the exact selected resource name, when named.
    #[must_use]
    pub fn resource_name(&self) -> Option<&str> {
        self.resource_name.as_deref()
    }

    /// Returns the owned candidate output bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the owned candidate output bytes as an immutable slice.
    #[must_use]
    pub fn output(&self) -> &[u8] {
        self.bytes()
    }

    /// Returns the exact-byte digest verification result.
    ///
    /// This has no comparisons for an unsigned block. For signed blocks,
    /// every comparison necessarily matched before this result became public.
    #[must_use]
    pub const fn verification(&self) -> &DiffDigestVerification {
        &self.verification
    }

    /// Returns the number of RCS edits applied to this resource.
    #[must_use]
    pub const fn edits_applied(&self) -> usize {
        self.edits_applied
    }

    /// Consumes the result and returns its owned output buffer.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Consumes the result and returns its owned output buffer.
    #[must_use]
    pub fn into_output(self) -> Vec<u8> {
        self.into_bytes()
    }
}

/// Transactional exact-byte RCS patch applier.
#[derive(Copy, Clone, Debug, Default)]
pub struct DiffPatchApplier;

impl DiffPatchApplier {
    /// Applies a sole unsigned or unnamed block with default bounds.
    ///
    /// # Errors
    ///
    /// Returns [`DiffApplyError`] if the patch, edit coordinates, capacities,
    /// or any advertised digest are invalid. A named-only block is not a match.
    pub fn apply(base: impl AsRef<[u8]>, patch: &DiffPatch) -> Result<AppliedDiff, DiffApplyError> {
        Self::apply_with_options(base, patch, &DiffPatchApplyOptions::default())
    }

    /// Applies a sole unsigned or unnamed block with caller-selected bounds.
    ///
    /// # Errors
    ///
    /// See [`apply`](Self::apply).
    pub fn apply_with_options(
        base: impl AsRef<[u8]>,
        patch: &DiffPatch,
        options: &DiffPatchApplyOptions,
    ) -> Result<AppliedDiff, DiffApplyError> {
        validate_patch(patch, Selection::Unnamed)?;
        let block = patch
            .blocks()
            .first()
            .filter(|block| {
                block
                    .directive()
                    .and_then(|directive| directive.name())
                    .is_none()
            })
            .ok_or_else(|| no_match(None))?;
        let resource_name = None;
        let mut edits = 0;
        apply_one(base.as_ref(), block, resource_name, options, &mut edits)
    }

    /// Applies the one block whose exact directive `name` matches.
    ///
    /// # Errors
    ///
    /// Returns [`DiffApplyError`] for no match, duplicate patch names, invalid
    /// patch structure, bounds, coordinates, or digest verification failure.
    pub fn apply_named(
        base: impl AsRef<[u8]>,
        patch: &DiffPatch,
        resource_name: &str,
    ) -> Result<AppliedDiff, DiffApplyError> {
        Self::apply_named_with_options(
            base,
            patch,
            resource_name,
            &DiffPatchApplyOptions::default(),
        )
    }

    /// Applies one exact named block with caller-selected bounds.
    ///
    /// # Errors
    ///
    /// See [`apply_named`](Self::apply_named).
    pub fn apply_named_with_options(
        base: impl AsRef<[u8]>,
        patch: &DiffPatch,
        resource_name: &str,
        options: &DiffPatchApplyOptions,
    ) -> Result<AppliedDiff, DiffApplyError> {
        validate_patch(patch, Selection::Named)?;
        let block = patch.blocks().iter().find(|block| {
            block.directive().and_then(|directive| directive.name()) == Some(resource_name)
        });
        let block = block.ok_or_else(|| no_match(Some(resource_name)))?;
        let mut edits = 0;
        apply_one(
            base.as_ref(),
            block,
            Some(resource_name),
            options,
            &mut edits,
        )
    }

    /// Atomically applies every installed resource that exactly matches a
    /// uniquely named patch block.
    ///
    /// Unmatched resources and blocks are ignored. Result order follows
    /// `resources`; no result is returned unless every matched candidate,
    /// including all advertised digests, succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`DiffApplyError`] for no matched resource, duplicate patch or
    /// installed names, invalid structure, bounds, coordinates, or digests.
    pub fn apply_batch(
        patch: &DiffPatch,
        resources: &[DiffApplyResource<'_>],
    ) -> Result<Vec<AppliedDiff>, DiffApplyError> {
        Self::apply_batch_with_options(patch, resources, &DiffPatchApplyOptions::default())
    }

    /// Atomically applies an exact named batch with caller-selected bounds.
    ///
    /// # Errors
    ///
    /// See [`apply_batch`](Self::apply_batch).
    pub fn apply_batch_with_options(
        patch: &DiffPatch,
        resources: &[DiffApplyResource<'_>],
        options: &DiffPatchApplyOptions,
    ) -> Result<Vec<AppliedDiff>, DiffApplyError> {
        validate_patch(patch, Selection::Named)?;
        if resources.len() > options.max_resources {
            return Err(capacity(
                "batch resources",
                resources.len(),
                options.max_resources,
            ));
        }
        reject_duplicate_resources(resources)?;
        let mut outputs = Vec::with_capacity(resources.len());
        let mut edits = 0;
        for resource in resources {
            let block = match resource.resource_name() {
                Some(name) => patch.blocks().iter().find(|block| {
                    block.directive().and_then(|directive| directive.name()) == Some(name)
                }),
                None if patch.blocks().len() == 1 => patch.blocks().first().filter(|block| {
                    block
                        .directive()
                        .and_then(|directive| directive.name())
                        .is_none()
                }),
                None => None,
            };
            if let Some(block) = block {
                outputs.push(apply_one(
                    resource.bytes(),
                    block,
                    resource.resource_name(),
                    options,
                    &mut edits,
                )?);
            }
        }
        if outputs.is_empty() {
            return Err(no_match(None));
        }
        Ok(outputs)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Selection {
    Unnamed,
    Named,
}

fn validate_patch(patch: &DiffPatch, selection: Selection) -> Result<(), DiffApplyError> {
    if patch.blocks().is_empty() || !patch.is_applicable() {
        let error = DiffApplyError::new(
            DiffApplyErrorKind::InvalidPatch,
            "patch contains no applicable complete block",
        );
        let span = patch
            .diagnostics()
            .iter()
            .find_map(|diagnostic| diagnostic.span())
            .or_else(|| patch.blocks().first().and_then(|block| block.source().span));
        return Err(error.with_optional_span(span));
    }
    let mut names = HashSet::new();
    for block in patch.blocks() {
        if let Some(name) = block.directive().and_then(|directive| directive.name())
            && !names.insert(name)
        {
            return Err(DiffApplyError::new(
                DiffApplyErrorKind::DuplicateName,
                format!("patch block name `{name}` is duplicated"),
            )
            .with_optional_span(
                block
                    .directive()
                    .and_then(|directive| directive.source().span),
            )
            .duplicate(name));
        }
    }
    if selection == Selection::Unnamed && patch.blocks().len() != 1 {
        return Err(DiffApplyError::new(
            DiffApplyErrorKind::NoMatch,
            "an unnamed application requires exactly one patch block",
        ));
    }
    if selection == Selection::Named
        && patch.blocks().len() > 1
        && patch.blocks().iter().any(|block| {
            block
                .directive()
                .and_then(|directive| directive.name())
                .is_none()
        })
    {
        let span = patch
            .blocks()
            .iter()
            .find(|block| {
                block
                    .directive()
                    .and_then(|directive| directive.name())
                    .is_none()
            })
            .and_then(|block| block.source().span);
        return Err(DiffApplyError::new(
            DiffApplyErrorKind::InvalidDirective,
            "every block in a named batch must have one unique name",
        )
        .with_optional_span(span));
    }
    Ok(())
}

fn reject_duplicate_resources(resources: &[DiffApplyResource<'_>]) -> Result<(), DiffApplyError> {
    let mut names = HashSet::new();
    for resource in resources {
        if !names.insert(resource.resource_name()) {
            let displayed = resource.resource_name().unwrap_or("<unnamed>");
            return Err(DiffApplyError::new(
                DiffApplyErrorKind::DuplicateName,
                format!("installed resource `{displayed}` is duplicated"),
            )
            .duplicate(displayed));
        }
    }
    Ok(())
}

fn apply_one(
    base: &[u8],
    block: &DiffBlock,
    resource_name: Option<&str>,
    options: &DiffPatchApplyOptions,
    applied_edits: &mut usize,
) -> Result<AppliedDiff, DiffApplyError> {
    if base.len() > options.max_input_bytes {
        return Err(
            capacity("base input bytes", base.len(), options.max_input_bytes)
                .for_resource(resource_name),
        );
    }
    let candidate = apply_structure(base, block, options, applied_edits)
        .map_err(|error| error.for_resource(resource_name))?;
    let verification = match block.directive() {
        Some(directive) => match verify_diff_digests(directive, &candidate) {
            Ok(verification) => {
                let mismatches = verification
                    .mismatches()
                    .map(|comparison| {
                        DiffApplyDigestMismatch::new(
                            comparison.algorithm(),
                            comparison.expected().to_lower_hex(),
                            comparison.actual().to_lower_hex(),
                        )
                    })
                    .collect::<Vec<_>>();
                if mismatches.is_empty() {
                    verification
                } else {
                    return Err(DiffApplyError::new(
                        DiffApplyErrorKind::DigestMismatch,
                        "candidate output does not match every advertised digest",
                    )
                    .with_optional_span(directive.source().span)
                    .with_digest_mismatches(mismatches)
                    .for_resource(resource_name));
                }
            }
            Err(error) => {
                return Err(digest_error(error, directive.source().span, resource_name));
            }
        },
        None => DiffDigestVerification::default(),
    };
    Ok(AppliedDiff {
        resource_name: resource_name.map(str::to_owned),
        bytes: candidate,
        verification,
        edits_applied: block.edits().len(),
    })
}

fn apply_structure(
    base: &[u8],
    block: &DiffBlock,
    options: &DiffPatchApplyOptions,
    applied_edits: &mut usize,
) -> Result<Vec<u8>, DiffApplyError> {
    if block.edits().len() > options.max_edits.saturating_sub(*applied_edits) {
        let requested = applied_edits.saturating_add(block.edits().len());
        return Err(capacity("RCS edits", requested, options.max_edits));
    }
    *applied_edits += block.edits().len();
    let lines = split_lines(base, options.max_lines)?;
    let mut output = Vec::with_capacity(base.len().min(options.max_output_bytes));
    let mut original_cursor = 0;
    let mut output_lines = 0;
    let mut last_original_end = 0;
    let mut offset = 0i128;

    for edit in block.edits() {
        match edit.kind() {
            RcsEditKind::Add => {
                let position = edit.position();
                if position > lines.len() {
                    return Err(edit_error(
                        DiffApplyErrorKind::OutOfRange,
                        format!("add position {position} exceeds {} base lines", lines.len()),
                        edit.source().span,
                    ));
                }
                if position < last_original_end || position < original_cursor {
                    return Err(edit_error(
                        DiffApplyErrorKind::NonMonotonic,
                        "add position moves before a previous RCS edit",
                        edit.source().span,
                    ));
                }
                append_lines(
                    &mut output,
                    &mut output_lines,
                    &lines,
                    base,
                    original_cursor,
                    position,
                    options,
                )?;
                if output_lines != offset_position(position, offset, edit.source().span)? {
                    return Err(edit_error(
                        DiffApplyErrorKind::NonMonotonic,
                        "moving offset does not match the add insertion boundary",
                        edit.source().span,
                    ));
                }
                for payload in edit.payload() {
                    append_payload(&mut output, &mut output_lines, payload, options)?;
                }
                original_cursor = position;
                last_original_end = position;
                offset += edit.count() as i128;
            }
            RcsEditKind::Delete => {
                let count = edit.count();
                if count == 0 || edit.position() == 0 {
                    return Err(edit_error(
                        DiffApplyErrorKind::InvalidEdit,
                        "delete commands require a positive 1-based position and count",
                        edit.source().span,
                    ));
                }
                let start = edit.position() - 1;
                let end = start.checked_add(count).ok_or_else(|| {
                    edit_error(
                        DiffApplyErrorKind::CapacityOverflow,
                        "delete range overflow",
                        edit.source().span,
                    )
                })?;
                if end > lines.len() {
                    return Err(edit_error(
                        DiffApplyErrorKind::OutOfRange,
                        format!(
                            "delete range {}..{} exceeds {} base lines",
                            edit.position(),
                            end,
                            lines.len()
                        ),
                        edit.source().span,
                    ));
                }
                if start < last_original_end || start < original_cursor {
                    return Err(edit_error(
                        DiffApplyErrorKind::NonMonotonic,
                        "delete range overlaps or moves before a previous RCS edit",
                        edit.source().span,
                    ));
                }
                append_lines(
                    &mut output,
                    &mut output_lines,
                    &lines,
                    base,
                    original_cursor,
                    start,
                    options,
                )?;
                if output_lines != offset_position(start, offset, edit.source().span)? {
                    return Err(edit_error(
                        DiffApplyErrorKind::NonMonotonic,
                        "moving offset does not match the delete range boundary",
                        edit.source().span,
                    ));
                }
                original_cursor = end;
                last_original_end = end;
                offset -= count as i128;
            }
        }
    }
    append_lines(
        &mut output,
        &mut output_lines,
        &lines,
        base,
        original_cursor,
        lines.len(),
        options,
    )?;
    Ok(output)
}

fn offset_position(
    original: usize,
    offset: i128,
    span: Option<SourceSpan>,
) -> Result<usize, DiffApplyError> {
    let position = (original as i128).checked_add(offset).ok_or_else(|| {
        edit_error(
            DiffApplyErrorKind::CapacityOverflow,
            "moving line offset overflow",
            span,
        )
    })?;
    usize::try_from(position).map_err(|_| {
        edit_error(
            DiffApplyErrorKind::CapacityOverflow,
            "moving line offset is not representable",
            span,
        )
    })
}

fn split_lines(base: &[u8], max_lines: usize) -> Result<Vec<(usize, usize)>, DiffApplyError> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut cursor = 0;
    while cursor < base.len() {
        match base[cursor] {
            b'\r' => {
                cursor += if cursor + 1 < base.len() && base[cursor + 1] == b'\n' {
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
    if start < base.len() {
        push_line(&mut lines, start, base.len(), max_lines)?;
    }
    Ok(lines)
}

fn push_line(
    lines: &mut Vec<(usize, usize)>,
    start: usize,
    end: usize,
    max_lines: usize,
) -> Result<(), DiffApplyError> {
    if lines.len() >= max_lines {
        return Err(capacity("base lines", lines.len() + 1, max_lines));
    }
    lines.push((start, end));
    Ok(())
}

fn append_lines(
    output: &mut Vec<u8>,
    output_lines: &mut usize,
    lines: &[(usize, usize)],
    base: &[u8],
    start: usize,
    end: usize,
    options: &DiffPatchApplyOptions,
) -> Result<(), DiffApplyError> {
    for &(line_start, line_end) in &lines[start..end] {
        append_bytes(output, &base[line_start..line_end], options)?;
        increment_lines(output_lines, options)?;
    }
    Ok(())
}

fn append_payload(
    output: &mut Vec<u8>,
    output_lines: &mut usize,
    payload: &DiffPayloadLine,
    options: &DiffPatchApplyOptions,
) -> Result<(), DiffApplyError> {
    append_bytes(output, payload.text().as_bytes(), options)?;
    append_bytes(output, payload.line_ending().as_str().as_bytes(), options)?;
    increment_lines(output_lines, options)
}

fn append_bytes(
    output: &mut Vec<u8>,
    bytes: &[u8],
    options: &DiffPatchApplyOptions,
) -> Result<(), DiffApplyError> {
    let requested = output.len().checked_add(bytes.len()).ok_or_else(|| {
        DiffApplyError::new(
            DiffApplyErrorKind::CapacityOverflow,
            "candidate output length overflow",
        )
    })?;
    if requested > options.max_output_bytes {
        return Err(capacity(
            "candidate output bytes",
            requested,
            options.max_output_bytes,
        ));
    }
    output.extend_from_slice(bytes);
    Ok(())
}

fn increment_lines(
    line_count: &mut usize,
    options: &DiffPatchApplyOptions,
) -> Result<(), DiffApplyError> {
    let requested = line_count.checked_add(1).ok_or_else(|| {
        DiffApplyError::new(
            DiffApplyErrorKind::CapacityOverflow,
            "candidate output line count overflow",
        )
    })?;
    if requested > options.max_lines {
        return Err(capacity("candidate lines", requested, options.max_lines));
    }
    *line_count = requested;
    Ok(())
}

fn capacity(region: &str, requested: usize, limit: usize) -> DiffApplyError {
    DiffApplyError::new(
        DiffApplyErrorKind::CapacityOverflow,
        format!("{region} capacity exceeded: requested {requested}, limit {limit}"),
    )
}

fn edit_error(
    kind: DiffApplyErrorKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) -> DiffApplyError {
    let error = DiffApplyError::new(kind, message);
    match span {
        Some(span) => error.with_span(span),
        None => error,
    }
}

fn no_match(resource_name: Option<&str>) -> DiffApplyError {
    DiffApplyError::new(
        DiffApplyErrorKind::NoMatch,
        resource_name.map_or_else(
            || "no patch block matches an installed resource".to_owned(),
            |name| format!("no patch block matches resource `{name}`"),
        ),
    )
    .for_resource(resource_name)
}

fn digest_error(
    error: DiffDigestError,
    span: Option<SourceSpan>,
    resource_name: Option<&str>,
) -> DiffApplyError {
    let apply_error = DiffApplyError::new(
        DiffApplyErrorKind::InvalidDigest,
        format!("invalid patch digest expectation: {error}"),
    )
    .with_digest_error(error)
    .for_resource(resource_name);
    match span {
        Some(span) => apply_error.with_span(span),
        None => apply_error,
    }
}

trait OptionalSpan {
    fn with_optional_span(self, span: Option<SourceSpan>) -> Self;
}

impl OptionalSpan for DiffApplyError {
    fn with_optional_span(self, span: Option<SourceSpan>) -> Self {
        match span {
            Some(span) => self.with_span(span),
            None => self,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::split_lines;

    #[test]
    fn split_base_lines_preserves_all_admitted_terminators() {
        let bytes = b"a\r\nb\nc\rd";
        let lines = split_lines(bytes, 4).unwrap();
        assert_eq!(
            lines
                .iter()
                .map(|&(start, end)| &bytes[start..end])
                .collect::<Vec<_>>(),
            [b"a\r\n".as_slice(), b"b\n", b"c\r", b"d"]
        );
    }
}

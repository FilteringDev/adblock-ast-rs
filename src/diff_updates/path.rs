use crate::errors::{DiffPathError, DiffPathErrorKind};
use crate::nodes::{MetadataCommentRule, SourceSpan};

use super::model::{DiffPath, DiffPathSource, DiffReferencePolicy, DiffResolution};
use super::url::CanonicalBaseUrl;

/// Strict parser for `Diff-Path` metadata values.
#[derive(Copy, Clone, Debug, Default)]
pub struct DiffPathParser;

impl DiffPathParser {
    /// Parses a standalone metadata value.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPathError`] for a contract violation.
    pub fn parse(value: impl AsRef<str>) -> Result<DiffPath, DiffPathError> {
        parse(value.as_ref(), 0, DiffReferencePolicy::Protocol)
    }

    /// Parses a value and applies `base_offset` to retained spans.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPathError`] for invalid syntax or offset overflow.
    pub fn parse_at(value: impl AsRef<str>, base_offset: usize) -> Result<DiffPath, DiffPathError> {
        parse(value.as_ref(), base_offset, DiffReferencePolicy::Protocol)
    }

    /// Parses a value under the selected product reference policy.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPathError`] for syntax outside the selected policy.
    pub fn parse_with_policy(
        value: impl AsRef<str>,
        policy: DiffReferencePolicy,
    ) -> Result<DiffPath, DiffPathError> {
        parse(value.as_ref(), 0, policy)
    }

    /// Strictly validates a parsed metadata comment as `Diff-Path`.
    ///
    /// Retained spans and raw values are copied into the result, including the
    /// exact header spelling and metadata line ending.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPathError`] if the header is not `Diff-Path` or its value
    /// violates the admitted relative-reference contract.
    pub fn parse_metadata(rule: &MetadataCommentRule) -> Result<DiffPath, DiffPathError> {
        Self::parse_metadata_with_policy(rule, DiffReferencePolicy::Protocol)
    }

    /// Strictly validates a metadata comment under the selected reference policy.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPathError`] for a non-`Diff-Path` header or invalid value.
    pub fn parse_metadata_with_policy(
        rule: &MetadataCommentRule,
        policy: DiffReferencePolicy,
    ) -> Result<DiffPath, DiffPathError> {
        if !rule.header.value.eq_ignore_ascii_case("Diff-Path") {
            return Err(DiffPathError::new(
                DiffPathErrorKind::InvalidHeader,
                "metadata comment is not Diff-Path",
            ));
        }
        let mut parsed = match rule.value.span {
            Some(span) => parse(&rule.value.value, span.start(), policy),
            None => parse(&rule.value.value, 0, policy)
                .map_err(|error| DiffPathError::new(error.kind(), error.message())),
        }?;
        let mut source = parsed.source().clone();
        source.raw = rule.value.raw.clone();
        source.span = rule.value.span;
        source.header_raw = rule.header.raw.clone();
        source.header_span = rule.header.span;
        source.rule_raw = rule.metadata.raw.as_ref().map(|raw| raw.text.clone());
        source.rule_span = rule.metadata.span;
        source.newline = rule.metadata.newline;
        if rule.value.span.is_none() {
            source.reference_span = None;
            source.patch_name_span = None;
            source.resolution_span = None;
            source.timestamp_span = None;
            source.expiration_span = None;
            source.resource_name_span = None;
        }
        parsed = parsed.with_source(source);
        Ok(parsed)
    }
}

pub(super) fn parse(
    value: &str,
    base_offset: usize,
    policy: DiffReferencePolicy,
) -> Result<DiffPath, DiffPathError> {
    let end = base_offset.checked_add(value.len()).ok_or_else(|| {
        DiffPathError::new(
            DiffPathErrorKind::InvalidReference,
            "source offset overflow",
        )
    })?;
    validate_reference_bytes(value, base_offset, policy)?;

    let fragment_count = value.bytes().filter(|byte| *byte == b'#').count();
    if fragment_count > 1 {
        return Err(error_at(
            DiffPathErrorKind::InvalidReference,
            "Diff-Path contains more than one fragment",
            base_offset,
            value.find('#').unwrap_or(0),
            value.len(),
        ));
    }
    let fragment = value.find('#');
    let reference_end = fragment.unwrap_or(value.len());
    let reference = &value[..reference_end];
    let resource_name = fragment.map(|start| &value[start + 1..]);
    let resource_name_span = if let Some(start) = fragment {
        validate_resource_name(&value[start + 1..], base_offset, start + 1, value.len())?
    } else {
        None
    };
    validate_directory_and_filename(reference, base_offset, policy)?;

    let file_start = reference.rfind('/').map_or(0, |slash| slash + 1);
    let file = &reference[file_start..];
    let stem = file.strip_suffix(".patch").ok_or_else(|| {
        error_at(
            DiffPathErrorKind::InvalidFilename,
            "patch filename must end in .patch",
            base_offset,
            file_start,
            reference_end,
        )
    })?;
    let parts = split_ranges(stem);
    if parts.len() < 3 {
        return Err(error_at(
            DiffPathErrorKind::InvalidFilename,
            "patch filename must be name[-h|m|s]-timestamp-expiration.patch",
            base_offset,
            file_start,
            file_start + stem.len(),
        ));
    }

    let expiration_index = parts.len() - 1;
    let timestamp_index = expiration_index - 1;
    let possible_resolution_index = (timestamp_index > 1).then_some(timestamp_index - 1);
    let (resolution, patch_name_end, resolution_span) =
        if let Some(index) = possible_resolution_index {
            match parts[index].2 {
                "h" => (
                    Some(DiffResolution::Hours),
                    parts[index].0.saturating_sub(1),
                    Some(span(
                        base_offset,
                        file_start + parts[index].0,
                        file_start + parts[index].1,
                    )),
                ),
                "m" => (
                    Some(DiffResolution::Minutes),
                    parts[index].0.saturating_sub(1),
                    Some(span(
                        base_offset,
                        file_start + parts[index].0,
                        file_start + parts[index].1,
                    )),
                ),
                "s" => (
                    Some(DiffResolution::Seconds),
                    parts[index].0.saturating_sub(1),
                    Some(span(
                        base_offset,
                        file_start + parts[index].0,
                        file_start + parts[index].1,
                    )),
                ),
                _ => (None, parts[timestamp_index].0.saturating_sub(1), None),
            }
        } else {
            (None, parts[timestamp_index].0.saturating_sub(1), None)
        };
    let patch_name = &stem[..patch_name_end];
    validate_patch_name(
        patch_name,
        base_offset,
        file_start,
        file_start + patch_name_end,
    )?;
    let timestamp_range = parts[timestamp_index];
    let timestamp = parse_timestamp(
        timestamp_range.2,
        resolution.unwrap_or(DiffResolution::Hours),
        base_offset,
        file_start + timestamp_range.0,
        file_start + timestamp_range.1,
    )?;
    let expiration_range = parts[expiration_index];
    let expiration = parse_expiration(
        expiration_range.2,
        resolution.unwrap_or(DiffResolution::Hours),
        base_offset,
        file_start + expiration_range.0,
        file_start + expiration_range.1,
    )?;
    let seconds = resolution.unwrap_or(DiffResolution::Hours).seconds();
    timestamp
        .checked_add(expiration)
        .and_then(|value| {
            if seconds == 1 {
                Some(value)
            } else {
                value.checked_mul(seconds)
            }
        })
        .ok_or_else(|| {
            error_at(
                DiffPathErrorKind::ExpirationOverflow,
                "Diff-Path expiry timestamp overflows epoch seconds",
                base_offset,
                file_start + expiration_range.0,
                file_start + expiration_range.1,
            )
        })?;

    let source = DiffPathSource {
        raw: Some(value.to_owned()),
        span: Some(SourceSpan::new(base_offset, end).expect("checked source span")),
        reference_span: Some(span(base_offset, 0, reference_end)),
        patch_name_span: Some(span(base_offset, file_start, file_start + patch_name_end)),
        resolution_span,
        timestamp_span: Some(span(
            base_offset,
            file_start + timestamp_range.0,
            file_start + timestamp_range.1,
        )),
        expiration_span: Some(span(
            base_offset,
            file_start + expiration_range.0,
            file_start + expiration_range.1,
        )),
        resource_name_span,
        ..DiffPathSource::default()
    };
    Ok(DiffPath::new_parsed(
        reference.to_owned(),
        patch_name.to_owned(),
        resolution,
        timestamp,
        expiration,
        resource_name.map(str::to_owned),
        source,
    ))
}

fn validate_reference_bytes(
    value: &str,
    base_offset: usize,
    policy: DiffReferencePolicy,
) -> Result<(), DiffPathError> {
    if value.is_empty() {
        return Err(DiffPathError::new(
            DiffPathErrorKind::InvalidReference,
            "Diff-Path reference cannot be empty",
        ));
    }
    if let Some(index) = value.find(|character: char| !character.is_ascii()) {
        return Err(error_at(
            DiffPathErrorKind::InvalidReference,
            "Diff-Path relative references are ASCII-only",
            base_offset,
            index,
            index + value[index..].chars().next().expect("character").len_utf8(),
        ));
    }
    if let Some(index) = value.find('\\') {
        return Err(error_at(
            DiffPathErrorKind::InvalidReference,
            "backslashes are not admitted in Diff-Path references",
            base_offset,
            index,
            index + 1,
        ));
    }
    if let Some(index) = value.find('%') {
        return Err(error_at(
            DiffPathErrorKind::InvalidReference,
            "percent-encoded path components are not admitted in Diff-Path",
            base_offset,
            index,
            index + 1,
        ));
    }
    if let Some(index) = value.find('?') {
        return Err(error_at(
            DiffPathErrorKind::InvalidReference,
            "queries are not admitted in Diff-Path",
            base_offset,
            index,
            index + 1,
        ));
    }
    if let Some(index) = value.find(':')
        && !(policy == DiffReferencePolicy::AdGuard && has_http_scheme(value))
    {
        return Err(error_at(
            DiffPathErrorKind::InvalidReference,
            "schemes and colon-bearing path components are not admitted in Diff-Path",
            base_offset,
            index,
            index + 1,
        ));
    }
    if let Some(index) = value
        .bytes()
        .position(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(error_at(
            DiffPathErrorKind::InvalidReference,
            "spaces and control bytes are not admitted in Diff-Path",
            base_offset,
            index,
            index + 1,
        ));
    }
    Ok(())
}

fn validate_directory_and_filename(
    reference: &str,
    base_offset: usize,
    policy: DiffReferencePolicy,
) -> Result<(), DiffPathError> {
    if reference.starts_with("//") {
        return Err(error_at(
            DiffPathErrorKind::InvalidReference,
            "protocol-relative Diff-Path references are not admitted",
            base_offset,
            0,
            1,
        ));
    }
    if policy == DiffReferencePolicy::AdGuard && has_http_scheme(reference) {
        let base = CanonicalBaseUrl::parse(reference).map_err(|error| {
            error_at(
                DiffPathErrorKind::InvalidReference,
                error.message(),
                base_offset,
                0,
                reference.len(),
            )
        })?;
        let file_start = reference
            .find("://")
            .and_then(|scheme| {
                reference[scheme + 3..]
                    .find('/')
                    .map(|start| scheme + 3 + start + 1)
            })
            .unwrap_or(reference.len());
        if file_start >= reference.len()
            || reference[file_start..].ends_with('/')
            || base.canonical().ends_with('/')
        {
            return Err(error_at(
                DiffPathErrorKind::InvalidReference,
                "absolute Diff-Path must end in an explicit patch filename",
                base_offset,
                reference.len().saturating_sub(1),
                reference.len(),
            ));
        }
        if reference.contains("//")
            && reference
                .find("://")
                .is_some_and(|scheme| reference[scheme + 3..].contains("//"))
        {
            return Err(error_at(
                DiffPathErrorKind::InvalidReference,
                "absolute Diff-Path cannot contain repeated path slashes",
                base_offset,
                0,
                reference.len(),
            ));
        }
        return Ok(());
    }
    let file_start = reference.rfind('/').map_or(0, |slash| slash + 1);
    if file_start == reference.len() {
        return Err(error_at(
            DiffPathErrorKind::InvalidReference,
            "Diff-Path must end in a patch filename",
            base_offset,
            reference.len().saturating_sub(1),
            reference.len(),
        ));
    }
    let directory_start = usize::from(reference.starts_with('/'));
    let mut offset = directory_start;
    for component in reference[directory_start..file_start].split_terminator('/') {
        let end = offset + component.len();
        if component.is_empty()
            || !component.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'~')
            })
        {
            return Err(error_at(
                DiffPathErrorKind::InvalidReference,
                "Diff-Path directory components must use admitted ASCII path bytes",
                base_offset,
                offset,
                end.max(offset + 1),
            ));
        }
        offset = end + 1;
    }
    Ok(())
}

fn has_http_scheme(value: &str) -> bool {
    value
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        || value
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
}

fn validate_patch_name(
    name: &str,
    base_offset: usize,
    start: usize,
    end: usize,
) -> Result<(), DiffPathError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
    {
        return Err(error_at(
            DiffPathErrorKind::InvalidPatchName,
            "patch name must match [a-zA-Z0-9_.]{1,64}",
            base_offset,
            start,
            end,
        ));
    }
    Ok(())
}

fn validate_resource_name(
    name: &str,
    base_offset: usize,
    start: usize,
    end: usize,
) -> Result<Option<SourceSpan>, DiffPathError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(error_at(
            DiffPathErrorKind::InvalidResourceName,
            "resource name must match [a-zA-Z0-9-_]{1,64}",
            base_offset,
            start,
            end,
        ));
    }
    Ok(Some(span(base_offset, start, end)))
}

fn parse_timestamp(
    text: &str,
    resolution: DiffResolution,
    base_offset: usize,
    start: usize,
    end: usize,
) -> Result<u64, DiffPathError> {
    let timestamp = parse_decimal(
        text,
        DiffPathErrorKind::InvalidTimestamp,
        DiffPathErrorKind::TimestampOverflow,
        "epoch timestamp must be an unsigned decimal integer",
        base_offset,
        start,
        end,
    )?;
    timestamp.checked_mul(resolution.seconds()).ok_or_else(|| {
        error_at(
            DiffPathErrorKind::TimestampOverflow,
            "epoch timestamp overflows when converted to seconds",
            base_offset,
            start,
            end,
        )
    })?;
    Ok(timestamp)
}

fn parse_expiration(
    text: &str,
    resolution: DiffResolution,
    base_offset: usize,
    start: usize,
    end: usize,
) -> Result<u64, DiffPathError> {
    let expiration = parse_decimal(
        text,
        DiffPathErrorKind::InvalidExpiration,
        DiffPathErrorKind::ExpirationOverflow,
        "expiration must be a positive unsigned decimal integer",
        base_offset,
        start,
        end,
    )?;
    if expiration == 0 {
        return Err(error_at(
            DiffPathErrorKind::InvalidExpiration,
            "expiration must be greater than zero",
            base_offset,
            start,
            end,
        ));
    }
    expiration
        .checked_mul(resolution.seconds())
        .ok_or_else(|| {
            error_at(
                DiffPathErrorKind::ExpirationOverflow,
                "expiration overflows when converted to seconds",
                base_offset,
                start,
                end,
            )
        })?;
    Ok(expiration)
}

fn parse_decimal(
    text: &str,
    kind: DiffPathErrorKind,
    overflow_kind: DiffPathErrorKind,
    message: &str,
    base_offset: usize,
    start: usize,
    end: usize,
) -> Result<u64, DiffPathError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error_at(kind, message, base_offset, start, end));
    }
    text.parse().map_err(|_| {
        error_at(
            overflow_kind,
            "decimal integer overflows its supported range",
            base_offset,
            start,
            end,
        )
    })
}

fn split_ranges(value: &str) -> Vec<(usize, usize, &str)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    for part in value.split('-') {
        let end = start + part.len();
        ranges.push((start, end, part));
        start = end + 1;
    }
    ranges
}

fn error_at(
    kind: DiffPathErrorKind,
    message: impl Into<String>,
    base_offset: usize,
    start: usize,
    end: usize,
) -> DiffPathError {
    DiffPathError::at(kind, message, span(base_offset, start, end))
}

fn span(base_offset: usize, start: usize, end: usize) -> SourceSpan {
    SourceSpan::new(
        base_offset
            .checked_add(start)
            .expect("validated source offset"),
        base_offset
            .checked_add(end)
            .expect("validated source offset"),
    )
    .expect("validated source span")
}

use std::fmt;

use crate::errors::DiffPathError;
use crate::nodes::{
    AdblockSyntax, CommentMarker, MetadataCommentRule, NewLine, RuleMetadata, SourceSpan, Value,
};

/// The explicit unit used by a `Diff-Path` timestamp and expiration.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum DiffResolution {
    /// Hours, also the implicit unit when no suffix is present.
    #[default]
    Hours,
    /// Minutes.
    Minutes,
    /// Seconds.
    Seconds,
}

/// Admitted `Diff-Path` reference profile.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum DiffReferencePolicy {
    /// The public protocol profile: relative or root-relative references only.
    #[default]
    Protocol,
    /// AdGuard consumer compatibility: exact canonical HTTP(S) URLs are also admitted.
    AdGuard,
}

impl DiffResolution {
    /// Returns the filename suffix.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hours => "h",
            Self::Minutes => "m",
            Self::Seconds => "s",
        }
    }

    /// Returns the number of epoch seconds represented by one unit.
    #[must_use]
    pub const fn seconds(self) -> u64 {
        match self {
            Self::Hours => 3_600,
            Self::Minutes => 60,
            Self::Seconds => 1,
        }
    }
}

/// Exact source facts retained while deriving a [`DiffPath`].
///
/// Every span is a half-open UTF-8 byte range in the original filter-list
/// input. Facts are absent when the parsed metadata did not request them or
/// when the value was constructed rather than parsed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffPathSource {
    /// Exact metadata value lexeme.
    pub raw: Option<String>,
    /// Complete metadata value range.
    pub span: Option<SourceSpan>,
    /// Exact `Diff-Path` header spelling.
    pub header_raw: Option<String>,
    /// Metadata header range.
    pub header_span: Option<SourceSpan>,
    /// Exact metadata rule text, excluding its line ending.
    pub rule_raw: Option<String>,
    /// Complete metadata rule range, excluding its line ending.
    pub rule_span: Option<SourceSpan>,
    /// The metadata rule's retained line ending.
    pub newline: Option<NewLine>,
    /// Relative path and filename range, excluding the fragment.
    pub reference_span: Option<SourceSpan>,
    /// Patch-name range.
    pub patch_name_span: Option<SourceSpan>,
    /// Explicit resolution suffix range.
    pub resolution_span: Option<SourceSpan>,
    /// Timestamp range.
    pub timestamp_span: Option<SourceSpan>,
    /// Expiration range.
    pub expiration_span: Option<SourceSpan>,
    /// Fragment resource-name range.
    pub resource_name_span: Option<SourceSpan>,
}

/// A validated differential-update metadata value.
///
/// Values retain the fragment-free reference separately from the optional
/// batch resource selector. Default parsing admits only relative references;
/// policy-aware parsing can admit canonical absolute HTTP(S) references.
/// Values never perform URL resolution or network I/O.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPath {
    relative_reference: String,
    directory: String,
    patch_name: String,
    resolution: Option<DiffResolution>,
    timestamp: u64,
    expiration: u64,
    resource_name: Option<String>,
    source: DiffPathSource,
}

impl DiffPath {
    /// Parses and strictly validates a metadata value.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPathError`] for a disallowed relative reference, invalid
    /// filename component, malformed integer, or arithmetic overflow.
    pub fn parse(value: impl AsRef<str>) -> Result<Self, DiffPathError> {
        super::path::parse(value.as_ref(), 0, DiffReferencePolicy::Protocol)
    }

    /// Parses a metadata value while applying `base_offset` to all ranges.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPathError`] for invalid syntax or source-offset overflow.
    pub fn parse_at(value: impl AsRef<str>, base_offset: usize) -> Result<Self, DiffPathError> {
        super::path::parse(value.as_ref(), base_offset, DiffReferencePolicy::Protocol)
    }

    /// Parses a metadata value under the selected product reference policy.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPathError`] for syntax outside the selected policy.
    pub fn parse_with_policy(
        value: impl AsRef<str>,
        policy: DiffReferencePolicy,
    ) -> Result<Self, DiffPathError> {
        super::path::parse(value.as_ref(), 0, policy)
    }

    /// Constructs a validated value from semantic filename parts.
    ///
    /// `directory` may be empty, `./`, `../`, or an admitted sequence of
    /// ordinary ASCII path segments ending in `/`. `None` resolution emits the
    /// implicit default-hour filename form.
    ///
    /// # Errors
    ///
    /// Returns [`DiffPathError`] when any supplied part violates the filename
    /// or relative-reference contract.
    pub fn from_parts(
        directory: impl Into<String>,
        patch_name: impl Into<String>,
        resolution: Option<DiffResolution>,
        timestamp: u64,
        expiration: u64,
        resource_name: Option<String>,
    ) -> Result<Self, DiffPathError> {
        let directory = directory.into();
        let patch_name = patch_name.into();
        let mut text = String::new();
        text.push_str(&directory);
        text.push_str(&patch_name);
        if let Some(resolution) = resolution {
            text.push('-');
            text.push_str(resolution.as_str());
        }
        text.push('-');
        text.push_str(&timestamp.to_string());
        text.push('-');
        text.push_str(&expiration.to_string());
        text.push_str(".patch");
        if let Some(resource_name) = &resource_name {
            text.push('#');
            text.push_str(resource_name);
        }
        let mut path = super::path::parse(&text, 0, DiffReferencePolicy::Protocol)?;
        path.source = DiffPathSource::default();
        Ok(path)
    }

    /// Returns the exact fragment-free reference admitted by the parser policy.
    #[must_use]
    pub fn relative_reference(&self) -> &str {
        &self.relative_reference
    }

    /// Returns the complete fragment-free reference.
    #[must_use]
    pub fn reference(&self) -> &str {
        &self.relative_reference
    }

    /// Returns whether the admitted reference is an absolute HTTP(S) URL.
    #[must_use]
    pub fn is_absolute(&self) -> bool {
        let reference = self.relative_reference.get(..8).unwrap_or("");
        reference.eq_ignore_ascii_case("https://")
            || self.relative_reference[..self.relative_reference.len().min(7)]
                .eq_ignore_ascii_case("http://")
    }

    /// Returns the admitted directory prefix, including its trailing slash.
    #[must_use]
    pub fn directory(&self) -> &str {
        &self.directory
    }

    /// Returns the patch filename's logical name.
    #[must_use]
    pub fn patch_name(&self) -> &str {
        &self.patch_name
    }

    /// Returns the explicit resolution suffix, or `None` for default hours.
    #[must_use]
    pub const fn resolution(&self) -> Option<DiffResolution> {
        self.resolution
    }

    /// Returns the explicit resolution or the default-hour resolution.
    #[must_use]
    pub const fn effective_resolution(&self) -> DiffResolution {
        match self.resolution {
            Some(resolution) => resolution,
            None => DiffResolution::Hours,
        }
    }

    /// Returns the timestamp in the selected filename unit.
    #[must_use]
    pub const fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Returns the positive expiration period in the selected filename unit.
    #[must_use]
    pub const fn expiration(&self) -> u64 {
        self.expiration
    }

    /// Returns the optional fragment resource selector.
    #[must_use]
    pub fn resource_name(&self) -> Option<&str> {
        self.resource_name.as_deref()
    }

    /// Returns the patch timestamp converted to epoch seconds.
    #[must_use]
    pub const fn timestamp_seconds(&self) -> u64 {
        self.timestamp * self.effective_resolution().seconds()
    }

    /// Returns the expiration converted to seconds.
    #[must_use]
    pub const fn expiration_seconds(&self) -> u64 {
        self.expiration * self.effective_resolution().seconds()
    }

    /// Returns the timestamp at which the patch expires, in epoch seconds.
    #[must_use]
    pub const fn expires_at_seconds(&self) -> u64 {
        self.timestamp_seconds() + self.expiration_seconds()
    }

    /// Reports whether this patch is expired at `now_unix_seconds`.
    #[must_use]
    pub const fn is_expired_at(&self, now_unix_seconds: u64) -> bool {
        now_unix_seconds >= self.expires_at_seconds()
    }

    /// Returns retained source and raw-value facts.
    #[must_use]
    pub const fn source(&self) -> &DiffPathSource {
        &self.source
    }

    /// Returns the complete metadata value, including the optional fragment.
    #[must_use]
    pub fn metadata_value(&self) -> String {
        self.to_string()
    }

    /// Constructs canonical `! Diff-Path: ...` comment metadata.
    ///
    /// Constructed output intentionally has no source spans, raw facts, or
    /// line ending; the ordinary comment/filter-list generators control that
    /// lexical serialization.
    #[must_use]
    pub fn to_metadata_comment(&self) -> MetadataCommentRule {
        MetadataCommentRule {
            metadata: RuleMetadata::new(AdblockSyntax::Common),
            marker: Value::new(CommentMarker::Regular),
            header: Value::new("Diff-Path"),
            value: Value::new(self.metadata_value()),
        }
    }

    pub(crate) fn with_source(mut self, source: DiffPathSource) -> Self {
        self.source = source;
        self
    }

    pub(crate) fn new_parsed(
        relative_reference: String,
        patch_name: String,
        resolution: Option<DiffResolution>,
        timestamp: u64,
        expiration: u64,
        resource_name: Option<String>,
        source: DiffPathSource,
    ) -> Self {
        let directory = relative_reference
            .rfind('/')
            .map_or(String::new(), |slash| {
                relative_reference[..=slash].to_owned()
            });
        Self {
            relative_reference,
            directory,
            patch_name,
            resolution,
            timestamp,
            expiration,
            resource_name,
            source,
        }
    }
}

impl fmt::Display for DiffPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.relative_reference)?;
        if let Some(resource_name) = &self.resource_name {
            formatter.write_str("#")?;
            formatter.write_str(resource_name)?;
        }
        Ok(())
    }
}

/// The semantic state of a filter list's `Diff-Path` metadata.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DiffPathState {
    /// No recognized `Diff-Path` header is present.
    Missing,
    /// Exactly one value was parsed without a caller-provided clock.
    Parsed,
    /// Exactly one value was parsed and its expiry is in the future.
    Unexpired,
    /// Exactly one value was parsed and its expiry is reached.
    Expired,
}

/// Result of strict `Diff-Path` selection and validation over a filter list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPathAnalysis {
    state: DiffPathState,
    path: Option<DiffPath>,
    evaluated_at: Option<u64>,
    expires_at: Option<u64>,
}

impl DiffPathAnalysis {
    pub(crate) const fn missing() -> Self {
        Self {
            state: DiffPathState::Missing,
            path: None,
            evaluated_at: None,
            expires_at: None,
        }
    }

    pub(crate) fn parsed(path: DiffPath, evaluated_at: Option<u64>) -> Self {
        let expires_at = path.expires_at_seconds();
        let state = match evaluated_at {
            None => DiffPathState::Parsed,
            Some(now) if path.is_expired_at(now) => DiffPathState::Expired,
            Some(_) => DiffPathState::Unexpired,
        };
        Self {
            state,
            path: Some(path),
            evaluated_at,
            expires_at: Some(expires_at),
        }
    }

    /// Returns the selected metadata state.
    #[must_use]
    pub const fn state(&self) -> DiffPathState {
        self.state
    }

    /// Returns the single validated path, when present.
    #[must_use]
    pub const fn path(&self) -> Option<&DiffPath> {
        self.path.as_ref()
    }

    /// Returns the caller-provided evaluation time, when supplied.
    #[must_use]
    pub const fn evaluated_at(&self) -> Option<u64> {
        self.evaluated_at
    }

    /// Returns the checked expiry timestamp in epoch seconds, when present.
    #[must_use]
    pub const fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    /// Returns whether no metadata header was present.
    #[must_use]
    pub const fn is_missing(&self) -> bool {
        matches!(self.state, DiffPathState::Missing)
    }

    /// Returns whether clock evaluation established an expired value.
    #[must_use]
    pub const fn is_expired(&self) -> bool {
        matches!(self.state, DiffPathState::Expired)
    }
}

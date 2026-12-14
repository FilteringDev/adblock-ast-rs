use crate::errors::DiffPatchParseError;
use crate::nodes::SourceSpan;

/// Exact framing retained for one patch record.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DiffLineEnding {
    /// LF record framing.
    Lf,
    /// CRLF record framing.
    CrLf,
    /// A final record with no line ending.
    Unterminated,
}

impl DiffLineEnding {
    /// Returns the exact encoded line ending.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::CrLf => "\r\n",
            Self::Unterminated => "",
        }
    }
}

/// Exact source facts for one retained patch value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffPatchSource {
    /// Exact encoded source text.
    pub raw: Option<String>,
    /// Complete half-open byte span.
    pub span: Option<SourceSpan>,
}

/// A semantic directive field, retained in original directive order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffField {
    /// Named batch resource.
    Name(String),
    /// Legacy SHA-1 digest value. No digest is calculated here.
    Checksum(String),
    /// Number of LF bytes framing the following RCS block.
    Lines(usize),
    /// SHA-256 extension value. No digest is calculated here.
    Sha256(String),
    /// Forward-compatible unrecognized field.
    Unknown {
        /// Exact field name.
        name: String,
        /// Exact field value.
        value: String,
    },
    /// A recognized field retained because its value is invalid.
    Invalid {
        /// Recognized field name.
        name: String,
        /// Exact invalid value.
        value: String,
    },
}

impl DiffField {
    /// Returns the canonical field name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Name(_) => "name",
            Self::Checksum(_) => "checksum",
            Self::Lines(_) => "lines",
            Self::Sha256(_) => "sha256",
            Self::Unknown { name, .. } | Self::Invalid { name, .. } => name,
        }
    }

    /// Returns the semantic field value in textual form.
    #[must_use]
    pub fn value(&self) -> String {
        match self {
            Self::Name(value) | Self::Checksum(value) | Self::Sha256(value) => value.clone(),
            Self::Lines(value) => value.to_string(),
            Self::Unknown { value, .. } | Self::Invalid { value, .. } => value.clone(),
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Name(value) => {
                (1..=64).contains(&value.len())
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            }
            Self::Checksum(value) => is_hex(value, 40),
            Self::Lines(_) => true,
            Self::Sha256(value) => is_hex(value, 64),
            Self::Unknown { name, value } => {
                !name.is_empty()
                    && !name.contains(':')
                    && !name.bytes().any(|byte| byte.is_ascii_whitespace())
                    && !value.bytes().any(|byte| byte.is_ascii_whitespace())
                    && !matches!(name.as_str(), "name" | "checksum" | "lines" | "sha256")
            }
            Self::Invalid { .. } => false,
        }
    }
}

/// One ordered field and its retained source spelling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffFieldRecord {
    field: DiffField,
    source: DiffPatchSource,
}

impl DiffFieldRecord {
    /// Constructs a canonical field record.
    #[must_use]
    pub fn new(field: DiffField) -> Self {
        Self {
            field,
            source: DiffPatchSource::default(),
        }
    }

    /// Returns the semantic field.
    #[must_use]
    pub const fn field(&self) -> &DiffField {
        &self.field
    }

    /// Returns retained source facts.
    #[must_use]
    pub const fn source(&self) -> &DiffPatchSource {
        &self.source
    }

    pub(crate) const fn from_parts(field: DiffField, source: DiffPatchSource) -> Self {
        Self { field, source }
    }
}

/// The optional `diff` block directive and its ordered fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffDirective {
    fields: Vec<DiffFieldRecord>,
    line_ending: DiffLineEnding,
    source: DiffPatchSource,
}

impl DiffDirective {
    /// Constructs a canonical LF-terminated directive.
    #[must_use]
    pub fn new(fields: Vec<DiffFieldRecord>) -> Self {
        Self {
            fields,
            line_ending: DiffLineEnding::Lf,
            source: DiffPatchSource::default(),
        }
    }

    /// Returns ordered fields exactly as parsed.
    #[must_use]
    pub fn fields(&self) -> &[DiffFieldRecord] {
        &self.fields
    }

    /// Returns the first batch resource name, if unique.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.unique_text_field(|field| matches!(field, DiffField::Name(_)))
    }

    /// Returns the first SHA-1 checksum value, if unique.
    #[must_use]
    pub fn checksum(&self) -> Option<&str> {
        self.unique_text_field(|field| matches!(field, DiffField::Checksum(_)))
    }

    /// Returns the unique framing count.
    #[must_use]
    pub fn lines(&self) -> Option<usize> {
        let mut values = self
            .fields
            .iter()
            .filter_map(|record| match record.field() {
                DiffField::Lines(value) => Some(*value),
                _ => None,
            });
        let value = values.next();
        if values.next().is_none() { value } else { None }
    }

    /// Returns the first SHA-256 value, if unique.
    #[must_use]
    pub fn sha256(&self) -> Option<&str> {
        self.unique_text_field(|field| matches!(field, DiffField::Sha256(_)))
    }

    /// Returns the directive record framing.
    #[must_use]
    pub const fn line_ending(&self) -> DiffLineEnding {
        self.line_ending
    }

    /// Returns retained source facts.
    #[must_use]
    pub const fn source(&self) -> &DiffPatchSource {
        &self.source
    }

    fn unique_text_field(&self, selected: impl Fn(&DiffField) -> bool) -> Option<&str> {
        let mut values = self
            .fields
            .iter()
            .filter(|record| selected(record.field()))
            .filter_map(|record| match record.field() {
                DiffField::Name(value) | DiffField::Checksum(value) | DiffField::Sha256(value) => {
                    Some(value.as_str())
                }
                _ => None,
            });
        let value = values.next();
        if values.next().is_none() { value } else { None }
    }

    pub(crate) fn has_valid_fields(&self) -> bool {
        let mut recognized = [0; 4];
        for (index, record) in self.fields.iter().enumerate() {
            if !record.field().is_valid() {
                return false;
            }
            let recognized_index = match record.field() {
                DiffField::Name(_) => 0,
                DiffField::Checksum(_) => 1,
                DiffField::Lines(_) => 2,
                DiffField::Sha256(_) => {
                    if index + 1 != self.fields.len() {
                        return false;
                    }
                    3
                }
                DiffField::Unknown { .. } => continue,
                DiffField::Invalid { .. } => return false,
            };
            recognized[recognized_index] += 1;
            if recognized[recognized_index] > 1 {
                return false;
            }
        }
        recognized[2] == 1
    }

    pub(crate) fn is_structurally_valid(&self, body_lines: usize) -> bool {
        self.has_valid_fields() && self.lines() == Some(body_lines)
    }

    pub(crate) fn from_parts(
        fields: Vec<DiffFieldRecord>,
        line_ending: DiffLineEnding,
        source: DiffPatchSource,
    ) -> Self {
        Self {
            fields,
            line_ending,
            source,
        }
    }
}

/// One exact payload record after an RCS add command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPayloadLine {
    text: String,
    exact_bytes: Vec<u8>,
    line_ending: DiffLineEnding,
    source: DiffPatchSource,
}

impl DiffPayloadLine {
    /// Constructs a payload record with exact target line-ending semantics.
    #[must_use]
    pub fn new(text: impl Into<String>, line_ending: DiffLineEnding) -> Self {
        let text = text.into();
        Self {
            exact_bytes: text.as_bytes().to_vec(),
            text,
            line_ending,
            source: DiffPatchSource::default(),
        }
    }

    /// Constructs a payload record from exact bytes and patch framing.
    ///
    /// [`text`](Self::text) is lossy for non-UTF-8 input; application and
    /// byte generation use [`bytes`](Self::bytes) instead.
    #[must_use]
    pub fn from_bytes(bytes: impl Into<Vec<u8>>, line_ending: DiffLineEnding) -> Self {
        let bytes = bytes.into();
        Self {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            exact_bytes: bytes,
            line_ending,
            source: DiffPatchSource::default(),
        }
    }

    /// Returns payload bytes excluding the represented line ending.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Returns the exact payload bytes excluding the represented line ending.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.exact_bytes
    }

    /// Returns the exact payload line ending.
    #[must_use]
    pub const fn line_ending(&self) -> DiffLineEnding {
        self.line_ending
    }

    /// Returns retained source facts.
    #[must_use]
    pub const fn source(&self) -> &DiffPatchSource {
        &self.source
    }

    pub(crate) fn from_parts(
        text: String,
        line_ending: DiffLineEnding,
        source: DiffPatchSource,
    ) -> Self {
        Self {
            exact_bytes: text.as_bytes().to_vec(),
            text,
            line_ending,
            source,
        }
    }
}

/// RCS operation kind.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RcsEditKind {
    /// Add records at the command position.
    Add,
    /// Delete records from the command position.
    Delete,
}

/// One RCS `aN C` or `dN C` edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcsEdit {
    kind: RcsEditKind,
    position: usize,
    count: usize,
    payload: Vec<DiffPayloadLine>,
    line_ending: DiffLineEnding,
    source: DiffPatchSource,
}

impl RcsEdit {
    /// Constructs an add command from exact payload records.
    #[must_use]
    pub fn add(position: usize, payload: Vec<DiffPayloadLine>) -> Self {
        Self {
            kind: RcsEditKind::Add,
            position,
            count: payload.len(),
            payload,
            line_ending: DiffLineEnding::Lf,
            source: DiffPatchSource::default(),
        }
    }

    /// Constructs a delete command.
    #[must_use]
    pub fn delete(position: usize, count: usize) -> Self {
        Self {
            kind: RcsEditKind::Delete,
            position,
            count,
            payload: Vec::new(),
            line_ending: DiffLineEnding::Lf,
            source: DiffPatchSource::default(),
        }
    }

    /// Returns the operation kind.
    #[must_use]
    pub const fn kind(&self) -> RcsEditKind {
        self.kind
    }

    /// Returns the RCS command position.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Returns the declared operation count.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns add payload records in operation order.
    #[must_use]
    pub fn payload(&self) -> &[DiffPayloadLine] {
        &self.payload
    }

    /// Returns the command-record framing.
    #[must_use]
    pub const fn line_ending(&self) -> DiffLineEnding {
        self.line_ending
    }

    /// Returns retained source facts.
    #[must_use]
    pub const fn source(&self) -> &DiffPatchSource {
        &self.source
    }

    pub(crate) fn is_structurally_valid(&self, final_edit: bool) -> bool {
        if self.count == 0 {
            return false;
        }
        match self.kind {
            RcsEditKind::Add if self.payload.len() != self.count => return false,
            RcsEditKind::Delete if !self.payload.is_empty() => return false,
            _ => {}
        }
        if self.line_ending == DiffLineEnding::Unterminated
            && (!final_edit || !self.payload.is_empty())
        {
            return false;
        }
        self.payload.iter().enumerate().all(|(index, payload)| {
            !payload.bytes().contains(&b'\n')
                && (payload.line_ending() != DiffLineEnding::Unterminated
                    || (final_edit && index + 1 == self.payload.len()))
        })
    }

    pub(crate) fn lf_count(&self) -> Option<usize> {
        let mut count = usize::from(self.line_ending != DiffLineEnding::Unterminated);
        for payload in &self.payload {
            if payload.line_ending() != DiffLineEnding::Unterminated {
                count = count.checked_add(1)?;
            }
        }
        Some(count)
    }

    pub(crate) fn from_parts(
        kind: RcsEditKind,
        position: usize,
        count: usize,
        payload: Vec<DiffPayloadLine>,
        line_ending: DiffLineEnding,
        source: DiffPatchSource,
    ) -> Self {
        Self {
            kind,
            position,
            count,
            payload,
            line_ending,
            source,
        }
    }
}

/// A syntax record retained while tolerant patch parsing recovered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffInvalidRecord {
    source: DiffPatchSource,
    line_ending: DiffLineEnding,
    error: DiffPatchParseError,
}

impl DiffInvalidRecord {
    /// Returns the exact retained record.
    #[must_use]
    pub fn raw(&self) -> Option<&str> {
        self.source.raw.as_deref()
    }

    /// Returns this record's line framing.
    #[must_use]
    pub const fn line_ending(&self) -> DiffLineEnding {
        self.line_ending
    }

    /// Returns the recovery diagnostic.
    #[must_use]
    pub const fn error(&self) -> &DiffPatchParseError {
        &self.error
    }

    /// Returns retained source facts.
    #[must_use]
    pub const fn source(&self) -> &DiffPatchSource {
        &self.source
    }

    pub(crate) const fn new(
        source: DiffPatchSource,
        line_ending: DiffLineEnding,
        error: DiffPatchParseError,
    ) -> Self {
        Self {
            source,
            line_ending,
            error,
        }
    }
}

/// One unsigned or directive-framed RCS block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffBlock {
    directive: Option<DiffDirective>,
    edits: Vec<RcsEdit>,
    invalid_records: Vec<DiffInvalidRecord>,
    diagnostics: Vec<DiffPatchParseError>,
    source: DiffPatchSource,
}

impl DiffBlock {
    /// Constructs a canonical unsigned block.
    #[must_use]
    pub fn unsigned(edits: Vec<RcsEdit>) -> Self {
        Self {
            directive: None,
            edits,
            invalid_records: Vec::new(),
            diagnostics: Vec::new(),
            source: DiffPatchSource::default(),
        }
    }

    /// Constructs a canonical directive-framed block.
    #[must_use]
    pub fn directed(directive: DiffDirective, edits: Vec<RcsEdit>) -> Self {
        Self {
            directive: Some(directive),
            edits,
            invalid_records: Vec::new(),
            diagnostics: Vec::new(),
            source: DiffPatchSource::default(),
        }
    }

    /// Returns the optional directive.
    #[must_use]
    pub const fn directive(&self) -> Option<&DiffDirective> {
        self.directive.as_ref()
    }

    /// Returns parsed RCS edits in wire order.
    #[must_use]
    pub fn edits(&self) -> &[RcsEdit] {
        &self.edits
    }

    /// Returns recovered invalid control records.
    #[must_use]
    pub fn invalid_records(&self) -> &[DiffInvalidRecord] {
        &self.invalid_records
    }

    /// Returns block-local parse diagnostics.
    #[must_use]
    pub fn diagnostics(&self) -> &[DiffPatchParseError] {
        &self.diagnostics
    }

    /// Returns whether this block is safe for an application layer.
    #[must_use]
    pub fn is_applicable(&self) -> bool {
        self.is_structurally_valid(true)
    }

    pub(crate) fn is_structurally_valid(&self, final_block: bool) -> bool {
        if !self.diagnostics.is_empty() || !self.invalid_records.is_empty() {
            return false;
        }
        let edits_valid = self.edits.iter().enumerate().all(|(index, edit)| {
            edit.is_structurally_valid(final_block && index + 1 == self.edits.len())
        });
        if !edits_valid {
            return false;
        }
        let Some(directive) = &self.directive else {
            return true;
        };
        let Some(body_lines) = self
            .edits
            .iter()
            .try_fold(0usize, |total, edit| total.checked_add(edit.lf_count()?))
        else {
            return false;
        };
        directive.is_structurally_valid(body_lines)
    }

    /// Returns retained source facts.
    #[must_use]
    pub const fn source(&self) -> &DiffPatchSource {
        &self.source
    }

    pub(crate) fn from_parts(
        directive: Option<DiffDirective>,
        edits: Vec<RcsEdit>,
        invalid_records: Vec<DiffInvalidRecord>,
        diagnostics: Vec<DiffPatchParseError>,
        source: DiffPatchSource,
    ) -> Self {
        Self {
            directive,
            edits,
            invalid_records,
            diagnostics,
            source,
        }
    }
}

/// An owned RCS differential patch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPatch {
    blocks: Vec<DiffBlock>,
    diagnostics: Vec<DiffPatchParseError>,
    source: DiffPatchSource,
}

impl DiffPatch {
    /// Constructs an empty canonical patch.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            blocks: Vec::new(),
            diagnostics: Vec::new(),
            source: DiffPatchSource {
                raw: None,
                span: None,
            },
        }
    }

    /// Constructs a canonical patch from ordered blocks.
    #[must_use]
    pub fn new(blocks: Vec<DiffBlock>) -> Self {
        Self {
            blocks,
            diagnostics: Vec::new(),
            source: DiffPatchSource::default(),
        }
    }

    /// Returns ordered patch blocks.
    #[must_use]
    pub fn blocks(&self) -> &[DiffBlock] {
        &self.blocks
    }

    /// Returns all tolerant parse diagnostics in encounter order.
    #[must_use]
    pub fn diagnostics(&self) -> &[DiffPatchParseError] {
        &self.diagnostics
    }

    /// Reports whether the patch has no blocks and no retained errors.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.diagnostics.is_empty()
    }

    /// Reports whether every retained block is safe for an application layer.
    #[must_use]
    pub fn is_applicable(&self) -> bool {
        if !self.diagnostics.is_empty() {
            return false;
        }
        let block_count = self.blocks.len();
        self.blocks.iter().enumerate().all(|(index, block)| {
            (block.directive().is_some() || block_count == 1)
                && block.is_structurally_valid(index + 1 == block_count)
        })
    }

    /// Returns exact source size when the source text was retained.
    #[must_use]
    pub fn raw_size(&self) -> Option<usize> {
        self.source
            .raw
            .as_ref()
            .map(String::len)
            .or_else(|| self.source.span.map(|span| span.len()))
    }

    /// Returns retained source facts.
    #[must_use]
    pub const fn source(&self) -> &DiffPatchSource {
        &self.source
    }

    /// Returns bounded structural analysis without applying or hashing edits.
    #[must_use]
    pub fn analysis(&self) -> DiffPatchAnalysis {
        DiffPatchAnalysis::from_patch(self)
    }

    pub(crate) fn from_parts(
        blocks: Vec<DiffBlock>,
        diagnostics: Vec<DiffPatchParseError>,
        source: DiffPatchSource,
    ) -> Self {
        Self {
            blocks,
            diagnostics,
            source,
        }
    }
}

/// Digest algorithms advertised by directive fields.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DiffDigestAlgorithm {
    /// The legacy `checksum` field's SHA-1 meaning.
    Sha1,
    /// The `sha256` compatibility extension.
    Sha256,
}

/// Bounded structural summary of an owned patch.
///
/// Aggregate operation and line counts use saturating addition, so
/// caller-constructed counts cannot wrap the public result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffPatchAnalysis {
    block_count: usize,
    operation_count: usize,
    added_line_count: usize,
    deleted_line_count: usize,
    batch_names: Vec<String>,
    digest_algorithms: Vec<DiffDigestAlgorithm>,
    raw_size: Option<usize>,
    validation_ready: bool,
    has_directives: bool,
}

impl DiffPatchAnalysis {
    pub(crate) fn from_patch(patch: &DiffPatch) -> Self {
        let mut batch_names = Vec::new();
        let mut digest_algorithms = Vec::new();
        let mut operation_count: usize = 0;
        let mut added_line_count: usize = 0;
        let mut deleted_line_count: usize = 0;
        let mut has_directives = false;
        for block in patch.blocks() {
            if let Some(directive) = block.directive() {
                has_directives = true;
                if let Some(name) = directive.name() {
                    batch_names.push(name.to_owned());
                }
                if directive.checksum().is_some()
                    && !digest_algorithms.contains(&DiffDigestAlgorithm::Sha1)
                {
                    digest_algorithms.push(DiffDigestAlgorithm::Sha1);
                }
                if directive.sha256().is_some()
                    && !digest_algorithms.contains(&DiffDigestAlgorithm::Sha256)
                {
                    digest_algorithms.push(DiffDigestAlgorithm::Sha256);
                }
            }
            for edit in block.edits() {
                operation_count = operation_count.saturating_add(1);
                match edit.kind() {
                    RcsEditKind::Add => {
                        added_line_count = added_line_count.saturating_add(edit.count());
                    }
                    RcsEditKind::Delete => {
                        deleted_line_count = deleted_line_count.saturating_add(edit.count());
                    }
                }
            }
        }
        Self {
            block_count: patch.blocks().len(),
            operation_count,
            added_line_count,
            deleted_line_count,
            batch_names,
            digest_algorithms,
            raw_size: patch.raw_size(),
            validation_ready: patch.is_applicable()
                && !patch.blocks().is_empty()
                && patch.blocks().iter().all(|block| {
                    block.directive().is_some_and(|directive| {
                        directive.checksum().is_some() || directive.sha256().is_some()
                    })
                }),
            has_directives,
        }
    }

    /// Returns the block count.
    #[must_use]
    pub const fn block_count(&self) -> usize {
        self.block_count
    }

    /// Returns the edit-command count, saturating at [`usize::MAX`].
    #[must_use]
    pub const fn operation_count(&self) -> usize {
        self.operation_count
    }

    /// Returns the total added payload-record count, saturating at [`usize::MAX`].
    #[must_use]
    pub const fn added_line_count(&self) -> usize {
        self.added_line_count
    }

    /// Returns the total deleted-record count, saturating at [`usize::MAX`].
    #[must_use]
    pub const fn deleted_line_count(&self) -> usize {
        self.deleted_line_count
    }

    /// Returns batch names in block order.
    #[must_use]
    pub fn batch_names(&self) -> &[String] {
        &self.batch_names
    }

    /// Reports whether a batch resource name occurs more than once.
    #[must_use]
    pub fn has_duplicate_batch_names(&self) -> bool {
        for (index, name) in self.batch_names.iter().enumerate() {
            if self.batch_names[..index].contains(name) {
                return true;
            }
        }
        false
    }

    /// Returns distinct advertised digest algorithms in encounter order.
    #[must_use]
    pub fn digest_algorithms(&self) -> &[DiffDigestAlgorithm] {
        &self.digest_algorithms
    }

    /// Returns retained patch source size.
    #[must_use]
    pub const fn raw_size(&self) -> Option<usize> {
        self.raw_size
    }

    /// Reports whether syntax is applicable and every block advertises a digest.
    #[must_use]
    pub const fn is_validation_ready(&self) -> bool {
        self.validation_ready
    }

    /// Reports whether at least one directive was present.
    #[must_use]
    pub const fn has_directives(&self) -> bool {
        self.has_directives
    }
}

fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

use crate::errors::{DiffPatchGenerationError, DiffPatchGenerationErrorKind};

use super::patch_model::{
    DiffBlock, DiffDirective, DiffField, DiffLineEnding, DiffPatch, RcsEdit, RcsEditKind,
};
use super::snapshot::DiffPatchGenerateOptions;

/// Serializer for one sequence of RCS edit commands.
#[derive(Copy, Clone, Debug, Default)]
pub struct RcsDiffGenerator;

impl RcsDiffGenerator {
    /// Generates an RCS body with canonical LF-framed commands and exact
    /// retained payload line endings.
    ///
    /// # Errors
    ///
    /// Returns a typed error for invalid operation counts, payload framing,
    /// or output bounds.
    pub fn generate(edits: &[RcsEdit]) -> Result<String, DiffPatchGenerationError> {
        Self::generate_with_options(edits, &DiffPatchGenerateOptions::default())
    }

    /// Generates an exact RCS byte body.
    ///
    /// # Errors
    ///
    /// See [`generate`](Self::generate).
    pub fn generate_bytes(edits: &[RcsEdit]) -> Result<Vec<u8>, DiffPatchGenerationError> {
        Self::generate_bytes_with_options(edits, &DiffPatchGenerateOptions::default())
    }

    /// Generates an RCS body with an explicit output bound.
    ///
    /// # Errors
    ///
    /// See [`generate`](Self::generate).
    pub fn generate_with_options(
        edits: &[RcsEdit],
        options: &DiffPatchGenerateOptions,
    ) -> Result<String, DiffPatchGenerationError> {
        bytes_to_string(Self::generate_bytes_with_options(edits, options)?)
    }

    /// Generates an exact RCS byte body with an explicit output bound.
    ///
    /// # Errors
    ///
    /// See [`generate`](Self::generate).
    pub fn generate_bytes_with_options(
        edits: &[RcsEdit],
        options: &DiffPatchGenerateOptions,
    ) -> Result<Vec<u8>, DiffPatchGenerationError> {
        let mut output = Vec::new();
        for (index, edit) in edits.iter().enumerate() {
            generate_edit(&mut output, edit, index + 1 == edits.len(), options)?;
        }
        Ok(output)
    }
}

/// Serializer for complete bare or directive-framed differential patches.
#[derive(Copy, Clone, Debug, Default)]
pub struct DiffPatchGenerator;

impl DiffPatchGenerator {
    /// Generates a canonical patch.
    ///
    /// # Errors
    ///
    /// Returns a typed error for an inapplicable parsed AST or invalid
    /// constructed directive/edit values.
    pub fn generate(patch: &DiffPatch) -> Result<String, DiffPatchGenerationError> {
        Self::generate_with_options(patch, &DiffPatchGenerateOptions::default())
    }

    /// Generates while preferring complete retained patch raw text.
    ///
    /// # Errors
    ///
    /// Returns a typed error when the patch contains tolerant invalid records
    /// or cannot be represented within the default output limit.
    pub fn generate_preserving_raw(patch: &DiffPatch) -> Result<String, DiffPatchGenerationError> {
        Self::generate_with_options(
            patch,
            &DiffPatchGenerateOptions {
                preserve_raw: true,
                ..DiffPatchGenerateOptions::default()
            },
        )
    }

    /// Generates a patch with caller-selected raw preservation and bounds.
    ///
    /// # Errors
    ///
    /// See [`generate`](Self::generate).
    pub fn generate_with_options(
        patch: &DiffPatch,
        options: &DiffPatchGenerateOptions,
    ) -> Result<String, DiffPatchGenerationError> {
        bytes_to_string(Self::generate_bytes_with_options(patch, options)?)
    }

    /// Generates a complete patch as exact bytes.
    ///
    /// # Errors
    ///
    /// See [`generate`](Self::generate).
    pub fn generate_bytes(patch: &DiffPatch) -> Result<Vec<u8>, DiffPatchGenerationError> {
        Self::generate_bytes_with_options(patch, &DiffPatchGenerateOptions::default())
    }

    /// Generates complete exact patch bytes with caller-selected bounds.
    ///
    /// # Errors
    ///
    /// See [`generate`](Self::generate).
    pub fn generate_bytes_with_options(
        patch: &DiffPatch,
        options: &DiffPatchGenerateOptions,
    ) -> Result<Vec<u8>, DiffPatchGenerationError> {
        if !patch.is_applicable() {
            return Err(error(
                DiffPatchGenerationErrorKind::InvalidBlock,
                "patch contains tolerant retained-invalid records",
            ));
        }
        if options.preserve_raw
            && let Some(raw) = &patch.source().raw
        {
            ensure_output_limit(raw.len(), options)?;
            return Ok(raw.as_bytes().to_vec());
        }
        let mut output = Vec::new();
        for block in patch.blocks() {
            if block.directive().is_none() && patch.blocks().len() != 1 {
                return Err(error(
                    DiffPatchGenerationErrorKind::InvalidBlock,
                    "an unsigned patch block is valid only when it is the sole block",
                ));
            }
            generate_block(&mut output, block, options)?;
        }
        Ok(output)
    }
}

fn generate_block(
    output: &mut Vec<u8>,
    block: &DiffBlock,
    options: &DiffPatchGenerateOptions,
) -> Result<(), DiffPatchGenerationError> {
    if block.directive().is_none() {
        let body = RcsDiffGenerator::generate_bytes_with_options(block.edits(), options)?;
        return append(output, &body, options);
    }
    let directive = block.directive().expect("checked directive presence");
    let body = RcsDiffGenerator::generate_bytes_with_options(block.edits(), options)?;
    validate_directive(
        directive,
        body.iter().filter(|byte| **byte == b'\n').count(),
    )?;
    generate_directive(output, directive, options)?;
    append(output, &body, options)
}

fn generate_directive(
    output: &mut Vec<u8>,
    directive: &DiffDirective,
    options: &DiffPatchGenerateOptions,
) -> Result<(), DiffPatchGenerationError> {
    append(output, b"diff", options)?;
    for field in directive
        .fields()
        .iter()
        .filter(|field| !matches!(field.field(), DiffField::Sha256(_)))
    {
        generate_field(output, field.field(), options)?;
    }
    for field in directive
        .fields()
        .iter()
        .filter(|field| matches!(field.field(), DiffField::Sha256(_)))
    {
        generate_field(output, field.field(), options)?;
    }
    append(output, b"\n", options)
}

fn generate_field(
    output: &mut Vec<u8>,
    field: &DiffField,
    options: &DiffPatchGenerateOptions,
) -> Result<(), DiffPatchGenerationError> {
    append(output, b" ", options)?;
    append(output, field.name().as_bytes(), options)?;
    append(output, b":", options)?;
    append(output, field.value().as_bytes(), options)
}

fn generate_edit(
    output: &mut Vec<u8>,
    edit: &RcsEdit,
    final_edit: bool,
    options: &DiffPatchGenerateOptions,
) -> Result<(), DiffPatchGenerationError> {
    if !edit.is_structurally_valid(final_edit) {
        return Err(error(
            DiffPatchGenerationErrorKind::InvalidEdit,
            "RCS edit has invalid operation, payload, or framing",
        ));
    }
    let marker = match edit.kind() {
        RcsEditKind::Add => "a",
        RcsEditKind::Delete => "d",
    };
    append(
        output,
        format!(
            "{marker}{} {}{}",
            edit.position(),
            edit.count(),
            edit.line_ending().as_str()
        )
        .as_bytes(),
        options,
    )?;
    for (index, payload) in edit.payload().iter().enumerate() {
        if payload.bytes().contains(&b'\n') {
            return Err(error(
                DiffPatchGenerationErrorKind::InvalidEdit,
                "RCS payload records cannot contain embedded LF bytes",
            ));
        }
        if payload.line_ending() == DiffLineEnding::Unterminated
            && (index + 1 != edit.payload().len() || !final_edit)
        {
            return Err(error(
                DiffPatchGenerationErrorKind::InvalidEdit,
                "unterminated add payload must be the final RCS payload record",
            ));
        }
        append(output, payload.bytes(), options)?;
        append(output, payload.line_ending().as_str().as_bytes(), options)?;
    }
    Ok(())
}

fn validate_directive(
    directive: &DiffDirective,
    body_lines: usize,
) -> Result<(), DiffPatchGenerationError> {
    if !directive.is_structurally_valid(body_lines) {
        return Err(error(
            DiffPatchGenerationErrorKind::InvalidDirective,
            "directive fields, values, or lines framing are invalid",
        ));
    }
    Ok(())
}

fn append(
    output: &mut Vec<u8>,
    text: &[u8],
    options: &DiffPatchGenerateOptions,
) -> Result<(), DiffPatchGenerationError> {
    let requested = output.len().checked_add(text.len()).ok_or_else(|| {
        error(
            DiffPatchGenerationErrorKind::CapacityOverflow,
            "generated patch length overflow",
        )
    })?;
    ensure_output_limit(requested, options)?;
    output.extend_from_slice(text);
    Ok(())
}

fn bytes_to_string(bytes: Vec<u8>) -> Result<String, DiffPatchGenerationError> {
    String::from_utf8(bytes).map_err(|_| {
        error(
            DiffPatchGenerationErrorKind::InvalidInput,
            "generated patch contains non-UTF-8 payload bytes; use generate_bytes",
        )
    })
}

fn ensure_output_limit(
    requested: usize,
    options: &DiffPatchGenerateOptions,
) -> Result<(), DiffPatchGenerationError> {
    if requested > options.max_output_bytes {
        Err(error(
            DiffPatchGenerationErrorKind::CapacityOverflow,
            format!(
                "patch output capacity exceeded: requested {requested}, limit {}",
                options.max_output_bytes
            ),
        ))
    } else {
        Ok(())
    }
}

fn error(
    kind: DiffPatchGenerationErrorKind,
    message: impl Into<String>,
) -> DiffPatchGenerationError {
    DiffPatchGenerationError::new(kind, message)
}

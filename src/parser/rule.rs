use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRule, EmptyRule, InvalidRule, RawRule, Rule, RuleMetadata,
};

use super::scriptlet::{parse_scriptlet_rule_at, syntax_hint};
use super::{ParseMode, ParserOptions};

/// Parses one filter rule from text that excludes its line ending.
///
/// Whitespace-only input becomes an [`EmptyRule`]. Supported scriptlet
/// syntaxes become cosmetic rules. Other nonempty input is unsupported in
/// strict mode and retained as [`InvalidRule`] in tolerant mode.
///
/// # Errors
///
/// Returns a [`ParseError`] for unsupported or malformed input in strict mode.
pub fn parse_rule(input: &str, options: &ParserOptions) -> Result<Rule, ParseError> {
    parse_rule_at(input, options, 0)
}

/// Parses one rule using `base_offset` for all source spans and errors.
///
/// `base_offset` is added to UTF-8 byte ranges with checked arithmetic.
///
/// # Errors
///
/// Returns a parse error for strict-mode input failures or source-offset
/// overflow.
pub fn parse_rule_at(
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
) -> Result<Rule, ParseError> {
    parse_rule_line(input, options, base_offset, None, None)
}

pub(crate) fn parse_rule_line(
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
    text_with_newline: Option<&str>,
    newline: Option<crate::nodes::NewLine>,
) -> Result<Rule, ParseError> {
    base_offset.checked_add(input.len()).ok_or_else(|| {
        ParseError::new(
            ParseErrorKind::InvalidConfiguration,
            "source offset overflow",
        )
    })?;

    if input.bytes().all(|byte| matches!(byte, b' ' | b'\t')) {
        let mut metadata = metadata(
            AdblockSyntax::Common,
            input,
            options,
            base_offset,
            newline,
            text_with_newline,
        )?;
        if options.include_raw {
            metadata = metadata.with_raw(RawRule {
                text: input.to_owned(),
                newline,
            });
        }
        return Ok(Rule::Empty(EmptyRule::new(metadata)));
    }

    match parse_scriptlet_rule_at(input, options, base_offset) {
        Ok(mut scriptlet) => {
            if options.include_raw {
                scriptlet.metadata.raw = Some(RawRule {
                    text: input.to_owned(),
                    newline,
                });
            }
            scriptlet.metadata.newline = newline;
            Ok(Rule::Cosmetic(CosmeticRule::Scriptlet(scriptlet)))
        }
        Err(error) => recover_parse_error(
            error,
            input,
            options,
            base_offset,
            newline,
            text_with_newline,
        ),
    }
}

fn recover_parse_error(
    error: ParseError,
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
    newline: Option<crate::nodes::NewLine>,
    _text_with_newline: Option<&str>,
) -> Result<Rule, ParseError> {
    if options.mode == ParseMode::Strict {
        return Err(error);
    }
    if let Some(handler) = options.on_parse_error.as_deref() {
        handler(&error);
    }
    let mut metadata = metadata(
        syntax_hint(input),
        input,
        options,
        base_offset,
        newline,
        None,
    )?;
    if options.include_raw {
        metadata = metadata.with_raw(RawRule {
            text: input.to_owned(),
            newline,
        });
    }
    Ok(Rule::Invalid(InvalidRule::new(metadata, input, error)))
}

fn metadata(
    syntax: AdblockSyntax,
    input: &str,
    options: &ParserOptions,
    base_offset: usize,
    newline: Option<crate::nodes::NewLine>,
    _text_with_newline: Option<&str>,
) -> Result<RuleMetadata, ParseError> {
    let mut metadata = RuleMetadata::new(syntax);
    if options.include_locations {
        let end = base_offset.checked_add(input.len()).ok_or_else(|| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "source offset overflow",
            )
        })?;
        let span = crate::nodes::SourceSpan::new(base_offset, end).map_err(|_| {
            ParseError::new(
                ParseErrorKind::InvalidConfiguration,
                "parser produced an invalid source range",
            )
        })?;
        metadata = metadata.with_span(span);
    }
    metadata.newline = newline;
    Ok(metadata)
}

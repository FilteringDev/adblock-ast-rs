use crate::errors::{ParseError, ParseErrorKind};
use crate::nodes::{
    AdblockSyntax, CosmeticRule, EmptyRule, InvalidRule, NetworkRule, RawRule, RawSource, Rule,
    RuleCategory, RuleMetadata,
};

use super::comment::{is_comment_rule, parse_comment_rule_at};
use super::cosmetic::{parse_cosmetic_rule_at, syntax_hint};
use super::network::{parse_host_rule_at, parse_network_rule_at};
use super::scriptlet::is_cosmetic_rule;
use super::{ParseMode, ParserOptions};

/// Parses one filter rule from text that excludes its line ending.
///
/// Whitespace-only input becomes an [`EmptyRule`]. Supported comments and
/// supported cosmetic syntaxes become their semantic variants. Other nonempty
/// input is parsed as a network or optional hosts-style rule.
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
            metadata = metadata.with_raw(RawSource {
                text: input.to_owned(),
                newline,
            });
        }
        return Ok(Rule::Empty(EmptyRule::new(metadata)));
    }

    if is_comment_rule(input) {
        if options.ignore_comments {
            let mut metadata = metadata(
                AdblockSyntax::Common,
                input,
                options,
                base_offset,
                newline,
                text_with_newline,
            )?;
            if options.include_raw {
                metadata = metadata.with_raw(RawSource {
                    text: input.to_owned(),
                    newline,
                });
            }
            return Ok(Rule::Empty(EmptyRule::new(metadata)));
        }
        return match parse_comment_rule_at(input, options, base_offset) {
            Ok(mut comment) => {
                match &mut comment {
                    crate::nodes::CommentRule::Simple(rule) => {
                        prepare_metadata(&mut rule.metadata, input, newline, options);
                    }
                    crate::nodes::CommentRule::Metadata(rule) => {
                        prepare_metadata(&mut rule.metadata, input, newline, options);
                    }
                    crate::nodes::CommentRule::PreProcessor(rule) => {
                        prepare_metadata(&mut rule.metadata, input, newline, options);
                    }
                    crate::nodes::CommentRule::Config(rule) => {
                        prepare_metadata(&mut rule.metadata, input, newline, options);
                    }
                    crate::nodes::CommentRule::Hint(rule) => {
                        prepare_metadata(&mut rule.metadata, input, newline, options);
                    }
                    crate::nodes::CommentRule::Agent(rule) => {
                        prepare_metadata(&mut rule.metadata, input, newline, options);
                    }
                    #[allow(unreachable_patterns)]
                    _ => {}
                }
                Ok(Rule::Comment(comment))
            }
            Err(error) => recover_parse_error(
                error,
                input,
                options,
                base_offset,
                newline,
                text_with_newline,
            ),
        };
    }

    if options.ignore_cosmetic && is_cosmetic_rule(input) {
        return ignored_rule(input, RuleCategory::Cosmetic, options, base_offset, newline);
    }

    let cosmetic_error = match parse_cosmetic_rule_at(input, options, base_offset) {
        Ok(mut cosmetic) => {
            prepare_metadata(
                cosmetic_metadata_mut(&mut cosmetic),
                input,
                newline,
                options,
            );
            return Ok(Rule::Cosmetic(cosmetic));
        }
        Err(error) => error,
    };
    if is_cosmetic_rule(input) {
        return recover_parse_error(
            cosmetic_error,
            input,
            options,
            base_offset,
            newline,
            text_with_newline,
        );
    }

    if options.ignore_network {
        return ignored_rule(input, RuleCategory::Network, options, base_offset, newline);
    }

    if options.parse_host_rules
        && let Ok(mut host) = parse_host_rule_at(input, options, base_offset)
    {
        prepare_metadata(&mut host.metadata, input, newline, options);
        return Ok(Rule::Network(NetworkRule::Host(host)));
    }

    match parse_network_rule_at(input, options, base_offset) {
        Ok(mut network) => {
            prepare_metadata(&mut network.metadata, input, newline, options);
            Ok(Rule::Network(NetworkRule::Basic(network)))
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
        if is_comment_rule(input) {
            super::comment::syntax_hint(input)
        } else {
            syntax_hint(input)
        },
        input,
        options,
        base_offset,
        newline,
        None,
    )?;
    if options.include_raw {
        metadata = metadata.with_raw(RawSource {
            text: input.to_owned(),
            newline,
        });
    }
    Ok(Rule::Invalid(InvalidRule::new(metadata, input, error)))
}

fn cosmetic_metadata_mut(cosmetic: &mut CosmeticRule) -> &mut RuleMetadata {
    match cosmetic {
        CosmeticRule::ElementHiding(rule) => &mut rule.metadata,
        CosmeticRule::CssInjection(rule) => &mut rule.metadata,
        CosmeticRule::HtmlFiltering(rule) => &mut rule.metadata,
        CosmeticRule::JsInjection(rule) => &mut rule.metadata,
        CosmeticRule::Scriptlet(rule) => &mut rule.metadata,
        #[allow(unreachable_patterns)]
        _ => unreachable!("supported cosmetic variants are exhaustive"),
    }
}

fn prepare_metadata(
    metadata: &mut RuleMetadata,
    input: &str,
    newline: Option<crate::nodes::NewLine>,
    options: &ParserOptions,
) {
    metadata.newline = newline;
    if options.include_raw {
        metadata.raw = Some(RawSource {
            text: input.to_owned(),
            newline,
        });
    }
}

fn ignored_rule(
    input: &str,
    kind: RuleCategory,
    options: &ParserOptions,
    base_offset: usize,
    newline: Option<crate::nodes::NewLine>,
) -> Result<Rule, ParseError> {
    let syntax = match kind {
        RuleCategory::Cosmetic => syntax_hint(input),
        RuleCategory::Network => AdblockSyntax::Common,
        _ => AdblockSyntax::Common,
    };
    let mut metadata = metadata(syntax, input, options, base_offset, newline, None)?;
    if options.include_raw {
        metadata = metadata.with_raw(RawSource {
            text: input.to_owned(),
            newline,
        });
    }
    Ok(Rule::Raw(RawRule::new(metadata, input, kind)))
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

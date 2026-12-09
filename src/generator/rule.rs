use crate::errors::{GenerationError, GenerationErrorKind};
use crate::nodes::Rule;

use super::{generate_comment_rule, generate_network_rule, generate_scriptlet_rule};

/// Generates one rule without its source line ending.
///
/// Empty rules generate as empty text, invalid rules preserve their owned
/// original text, and supported cosmetic and network rules are serialized
/// semantically.
///
/// # Errors
///
/// Returns [`GenerationError`] for an unsupported future variant or a
/// malformed supported AST value.
pub fn generate_rule(rule: &Rule) -> Result<String, GenerationError> {
    match rule {
        Rule::Empty(_) => Ok(String::new()),
        Rule::Invalid(rule) => Ok(rule.text.clone()),
        Rule::Comment(rule) => generate_comment_rule(rule),
        Rule::Network(rule) => generate_network_rule(rule),
        Rule::Cosmetic(rule) => match rule {
            crate::nodes::CosmeticRule::Scriptlet(rule) => generate_scriptlet_rule(rule),
            #[allow(unreachable_patterns)]
            _ => Err(generation_error(
                GenerationErrorKind::UnsupportedRule,
                "unsupported cosmetic rule variant",
                rule.metadata().span,
            )),
        },
        #[allow(unreachable_patterns)]
        _ => Err(generation_error(
            GenerationErrorKind::UnsupportedRule,
            "unsupported rule variant",
            rule.metadata().span,
        )),
    }
}

fn generation_error(
    kind: GenerationErrorKind,
    message: impl Into<String>,
    span: Option<crate::nodes::SourceSpan>,
) -> GenerationError {
    match span {
        Some(span) => GenerationError::at(kind, message, span),
        None => GenerationError::new(kind, message),
    }
}

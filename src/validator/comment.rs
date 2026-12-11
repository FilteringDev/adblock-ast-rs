//! Comment-rule semantic validation.

use crate::errors::ValidationErrorKind;
use crate::nodes::CommentRule;

use super::diagnostics::{ValidationResult, push_error};

pub(super) fn validate(comment: &CommentRule, result: &mut ValidationResult) {
    let (message, span) = match comment {
        CommentRule::Simple(_) => return,
        CommentRule::Metadata(rule) => (
            rule.header.value.is_empty(),
            rule.header.span.or(rule.metadata.span),
        ),
        CommentRule::PreProcessor(rule) => (
            rule.name.value.is_empty(),
            rule.name.span.or(rule.metadata.span),
        ),
        CommentRule::Config(rule) => (
            rule.command.value.is_empty(),
            rule.command.span.or(rule.metadata.span),
        ),
        CommentRule::Hint(rule) if rule.hints.is_empty() => (true, rule.metadata.span),
        CommentRule::Hint(rule) => {
            if let Some(hint) = rule.hints.iter().find(|hint| hint.name.value.is_empty()) {
                (true, hint.name.span.or(rule.metadata.span))
            } else {
                return;
            }
        }
        CommentRule::Agent(rule) if rule.agents.is_empty() => (true, rule.metadata.span),
        CommentRule::Agent(rule) => {
            if let Some(agent) = rule
                .agents
                .iter()
                .find(|agent| agent.adblock.value.is_empty())
            {
                (true, agent.adblock.span.or(rule.metadata.span))
            } else {
                return;
            }
        }
    };
    if message {
        push_error(
            result,
            ValidationErrorKind::InvalidValue,
            "comment requires a non-empty semantic discriminator",
            span,
        );
    }
}

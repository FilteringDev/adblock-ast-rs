use crate::errors::GenerationError;
use crate::nodes::FilterList;

use super::generate_rule;

/// Generates filter-list text from an ordered AST rule list.
///
/// A rule's retained newline is emitted verbatim. When it has no retained
/// newline, non-final rules are separated with LF. Generation stops at the
/// first unsupported or invalid rule.
///
/// # Errors
///
/// Returns [`GenerationError`] when any contained rule cannot be serialized.
pub fn generate_filter_list(list: &FilterList) -> Result<String, GenerationError> {
    let mut output = String::new();

    for (index, rule) in list.children.iter().enumerate() {
        output.push_str(&generate_rule(rule)?);
        if let Some(newline) = rule.metadata().newline {
            output.push_str(newline.as_str());
        } else if index + 1 < list.children.len() {
            output.push('\n');
        }
    }

    Ok(output)
}

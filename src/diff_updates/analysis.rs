use crate::errors::DiffPathAnalysisError;
use crate::nodes::{CommentRule, FilterList, Rule};

use super::model::{DiffPathAnalysis, DiffReferencePolicy};
use super::path::DiffPathParser;

/// Selects and strictly validates zero or one `Diff-Path` header.
///
/// Missing metadata is represented by
/// [`DiffPathState::Missing`](crate::diff_updates::DiffPathState::Missing).
/// Invalid values and duplicate headers are errors; a duplicate never selects
/// an arbitrary header.
///
/// # Errors
///
/// Returns [`DiffPathAnalysisError`] for an invalid path or multiple metadata
/// comments.
pub fn analyze_filter_list(
    filter_list: &FilterList,
) -> Result<DiffPathAnalysis, DiffPathAnalysisError> {
    analyze(filter_list, None, DiffReferencePolicy::Protocol)
}

/// Selects metadata and evaluates its checked expiry at `now_unix_seconds`.
///
/// # Errors
///
/// Returns [`DiffPathAnalysisError`] for an invalid path or multiple metadata
/// comments.
pub fn analyze_filter_list_at(
    filter_list: &FilterList,
    now_unix_seconds: u64,
) -> Result<DiffPathAnalysis, DiffPathAnalysisError> {
    analyze(
        filter_list,
        Some(now_unix_seconds),
        DiffReferencePolicy::Protocol,
    )
}

/// Selects and evaluates metadata under a caller-selected reference policy.
///
/// # Errors
///
/// Returns [`DiffPathAnalysisError`] for invalid metadata or multiple headers.
pub fn analyze_filter_list_at_with_policy(
    filter_list: &FilterList,
    now_unix_seconds: u64,
    policy: DiffReferencePolicy,
) -> Result<DiffPathAnalysis, DiffPathAnalysisError> {
    analyze(filter_list, Some(now_unix_seconds), policy)
}

fn analyze(
    filter_list: &FilterList,
    now_unix_seconds: Option<u64>,
    policy: DiffReferencePolicy,
) -> Result<DiffPathAnalysis, DiffPathAnalysisError> {
    let metadata: Vec<_> = filter_list
        .children
        .iter()
        .filter_map(diff_path_metadata)
        .collect();
    if metadata.len() > 1 {
        return Err(DiffPathAnalysisError::duplicate_metadata(
            metadata.iter().map(|rule| rule.metadata.span).collect(),
        ));
    }
    let Some(rule) = metadata.first() else {
        return Ok(DiffPathAnalysis::missing());
    };
    let path = DiffPathParser::parse_metadata_with_policy(rule, policy)
        .map_err(DiffPathAnalysisError::invalid_path)?;
    Ok(DiffPathAnalysis::parsed(path, now_unix_seconds))
}

fn diff_path_metadata(rule: &Rule) -> Option<&crate::nodes::MetadataCommentRule> {
    let Rule::Comment(CommentRule::Metadata(metadata)) = rule else {
        return None;
    };
    metadata
        .header
        .value
        .eq_ignore_ascii_case("Diff-Path")
        .then_some(metadata)
}

use crate::errors::{DiffUpdateError, DiffUpdateErrorKind, DiffUpdateErrorSource};
use crate::parser::{FilterListParseOptions, FilterListPipeline};

use super::analysis::analyze_filter_list_at_with_policy;
use super::{DiffPath, DiffPathState, DiffReferencePolicy};

pub(super) fn analyze_snapshot(
    bytes: &[u8],
    now: u64,
    options: &FilterListParseOptions,
    policy: DiffReferencePolicy,
) -> Result<DiffPath, DiffUpdateError> {
    let text = std::str::from_utf8(bytes).map_err(|error| {
        DiffUpdateError::new(
            DiffUpdateErrorKind::InvalidEncoding,
            format!("filter-list snapshot is not UTF-8: {error}"),
        )
    })?;
    let list = FilterListPipeline::default()
        .parse_with_options(text, options)
        .map_err(|error| {
            DiffUpdateError::new(
                DiffUpdateErrorKind::FilterListParse,
                "updated filter-list parsing failed",
            )
            .with_source(DiffUpdateErrorSource::FilterListParse(error))
        })?;
    let analysis = analyze_filter_list_at_with_policy(&list, now, policy).map_err(|error| {
        DiffUpdateError::new(
            DiffUpdateErrorKind::DiffPath,
            "updated Diff-Path analysis failed",
        )
        .with_source(DiffUpdateErrorSource::DiffPath(error))
    })?;
    match analysis.state() {
        DiffPathState::Missing => Err(DiffUpdateError::new(
            DiffUpdateErrorKind::DiffPath,
            "updated filter list is missing mandatory Diff-Path metadata",
        )),
        DiffPathState::Parsed | DiffPathState::Unexpired | DiffPathState::Expired => {
            analysis.path().cloned().ok_or_else(|| {
                DiffUpdateError::new(
                    DiffUpdateErrorKind::DiffPath,
                    "Diff-Path analysis did not retain its path",
                )
            })
        }
    }
}

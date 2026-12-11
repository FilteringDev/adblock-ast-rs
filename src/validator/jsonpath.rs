//! Conservative, non-evaluating JSONPath syntax diagnostics.
//!
//! The analyzer classifies proven selector subsets and never executes a path
//! or parses JSON payloads for application. It keeps the owned expression and
//! original AST span in every result. Unsupported-but-recognized constructs
//! are intentionally warnings at the validator boundary, not validation
//! successes disguised as ordinary values.

mod analysis;
mod parser;
mod path;

pub use analysis::{
    JsonPathAnalysis, JsonPathAnalysisState, JsonPathMode, JsonPathOperation, JsonPathSyntax,
    analyze_jsonpath, analyze_jsonpath_with_mode,
};

#[cfg(test)]
mod tests {
    use crate::compatibility_tables::{ArgumentRole, JsonPathDialect};

    use super::*;

    #[test]
    fn distinguishes_dialects_modes_and_mutations() {
        let ubo = analyze_jsonpath(
            "v2:$.items[*].name",
            None,
            JsonPathDialect::UBlockOrigin,
            ArgumentRole::JsonPath,
        );
        assert_eq!(ubo.syntax(), Some(JsonPathSyntax::UBlockOriginV2));
        assert_eq!(ubo.state(), JsonPathAnalysisState::Supported);
        assert_eq!(ubo.operation(), JsonPathOperation::Prune);
        assert!(ubo.requires_assignment_permission());

        let adg = analyze_jsonpath_with_mode(
            "$.items[0:2]",
            None,
            JsonPathDialect::AdGuard,
            ArgumentRole::JsonPath,
            JsonPathMode::JsonPath,
        );
        assert_eq!(adg.syntax(), Some(JsonPathSyntax::AdGuardJsonPath));
        assert_eq!(adg.state(), JsonPathAnalysisState::RecognizedUnsupported);

        let mutation = analyze_jsonpath(
            "$.flag+=true",
            None,
            JsonPathDialect::AdGuard,
            ArgumentRole::JsonPath,
        );
        assert_eq!(mutation.operation(), JsonPathOperation::Append);
        assert!(mutation.requires_assignment_permission());
    }

    #[test]
    fn reports_malformed_and_non_jsonpath_inputs() {
        let malformed = analyze_jsonpath(
            "$.items[",
            None,
            JsonPathDialect::UBlockOrigin,
            ArgumentRole::JsonPath,
        );
        assert_eq!(malformed.state(), JsonPathAnalysisState::Malformed);
        assert_eq!(
            analyze_jsonpath(
                "url:",
                None,
                JsonPathDialect::AdGuard,
                ArgumentRole::JsonPathNeedle,
            )
            .state(),
            JsonPathAnalysisState::Malformed
        );
        let ordinary = analyze_jsonpath(
            "ordinary",
            None,
            JsonPathDialect::AdGuard,
            ArgumentRole::Value,
        );
        assert_eq!(ordinary.state(), JsonPathAnalysisState::NotJsonPath);
    }
}

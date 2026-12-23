use adblock_ast::regex::{
    CapabilitySupport, RegexCapability, RegexContext, RegexDialect, RegexDuplicateGroupPolicy,
    RegexProfile,
};
use adblock_ast::validator::regex::{
    RegexExtraction, RegexIssueKind, RegexIssueSeverity, RegexSpan, analyze_regex,
};
fn analyze(input: &str, profile: RegexProfile) -> adblock_ast::validator::regex::RegexAnalysis {
    analyze_regex(input, RegexContext::ScriptletArgument, profile)
}

fn issue_kinds(analysis: &adblock_ast::validator::regex::RegexAnalysis) -> Vec<RegexIssueKind> {
    analysis.issues().iter().map(|issue| issue.kind()).collect()
}
#[path = "regex_analysis/capabilities_and_profiles.rs"]
mod capabilities_and_profiles;
#[path = "regex_analysis/extraction_and_contexts.rs"]
mod extraction_and_contexts;
#[path = "regex_analysis/public_types.rs"]
mod public_types;
#[path = "regex_analysis/structure.rs"]
mod structure;

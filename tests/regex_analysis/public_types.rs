use super::*;

#[test]
fn public_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RegexProfile>();
    assert_send_sync::<RegexExtraction>();
    assert_send_sync::<adblock_ast::validator::regex::RegexIssue>();
    assert_send_sync::<adblock_ast::validator::regex::RegexLiteral>();
    assert_send_sync::<adblock_ast::validator::regex::RegexAnalysis>();
    assert_send_sync::<adblock_ast::RegexStageAvailability>();
    assert_send_sync::<adblock_ast::RegexWordBoundaryPolicy>();
}

#[test]
fn enumerates_every_modeled_context_once() {
    assert_eq!(RegexContext::ALL.len(), 13);
    let unique: std::collections::HashSet<_> = RegexContext::ALL.iter().copied().collect();
    assert_eq!(unique.len(), RegexContext::ALL.len());
}

#[test]
fn descriptor_paths_preserve_public_compatibility() {
    fn assert_type<T>(_: T) {}

    assert_type::<adblock_ast::validator::regex::RegexContext>(
        adblock_ast::regex::RegexContext::NetworkPattern,
    );
    assert_type::<adblock_ast::validator::regex::RegexCapability>(
        adblock_ast::regex::RegexCapability::Alternation,
    );
    assert_type::<adblock_ast::validator::regex::RegexDuplicateGroupPolicy>(
        adblock_ast::regex::RegexDuplicateGroupPolicy::Allowed,
    );
    assert_type::<adblock_ast::validator::regex::RegexEscapePolicy>(
        adblock_ast::regex::RegexEscapePolicy::IdentityAllowed,
    );
    assert_type::<adblock_ast::validator::regex::RegexWordBoundaryPolicy>(
        adblock_ast::regex::RegexWordBoundaryPolicy::PatternEdges,
    );

    let profile: adblock_ast::validator::regex::RegexProfile =
        adblock_ast::regex::RegexProfile::default();
    let root_profile: adblock_ast::RegexProfile = profile;
    assert_eq!(
        root_profile.dialect(),
        adblock_ast::validator::regex::RegexDialect::EcmaScript
    );
    assert_eq!(
        adblock_ast::validator::regex::RegexBraceQuantifierPolicy::LegacyLiteral,
        adblock_ast::regex::RegexBraceQuantifierPolicy::LegacyLiteral
    );
    assert_eq!(
        adblock_ast::validator::regex::CapabilitySupport::Supported,
        adblock_ast::regex::CapabilitySupport::Supported
    );
}

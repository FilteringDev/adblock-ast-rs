use super::{
    CapabilitySupport, RegexBraceQuantifierPolicy, RegexCapability, RegexDialect,
    RegexDuplicateGroupPolicy, RegexEscapePolicy, RegexProfile, RegexWordBoundaryPolicy,
};

impl RegexProfile {
    /// Creates the JavaScript syntax profile admitted before ABP2DNR validation.
    #[must_use]
    pub fn abp2dnr() -> Self {
        Self::re2()
            .with_brace_quantifier_policy(RegexBraceQuantifierPolicy::LegacyLiteral)
            .with_ascii_only(true)
            .with_capability_support(
                RegexCapability::EcmaScriptNamedCapture,
                CapabilitySupport::Unsupported,
            )
            .with_capability_support(
                RegexCapability::Re2NamedCapture,
                CapabilitySupport::Supported,
            )
    }

    /// Creates the pinned Brave Rust-regex consumer profile.
    #[must_use]
    pub fn brave_runtime() -> Self {
        Self::rust()
    }

    /// Creates the pinned Firefox ETP Rust-regex consumer profile.
    #[must_use]
    pub fn firefox_etp_runtime() -> Self {
        Self::rust()
    }

    /// Creates the wBlock source-recognition profile.
    #[must_use]
    pub fn wblock_source() -> Self {
        Self::ecmascript_legacy()
    }

    /// Creates the pinned wBlock native `regex_automata` profile.
    #[must_use]
    pub fn wblock_runtime() -> Self {
        Self::rust()
    }

    /// Creates the admitted wBlock-to-WebKit translation profile.
    ///
    /// The profile models the source constructs that wBlock can lower into
    /// WebKit's restricted `url-filter` syntax. It is not a claim that a
    /// translated rule was compiled or accepted by a browser.
    #[must_use]
    pub fn wblock_webkit() -> Self {
        let mut profile = Self::new(RegexDialect::WebKit)
            .with_brace_quantifier_policy(RegexBraceQuantifierPolicy::Strict)
            .with_duplicate_group_policy(RegexDuplicateGroupPolicy::Unsupported)
            .with_escape_policy(RegexEscapePolicy::IdentityUnsupported)
            .with_ascii_only(true)
            .with_allowed_identity_escapes("-/:=&%_#,@!~'\"<>; ")
            .with_maximum_counted_repetition(Some(32))
            .with_maximum_any_counted_repetition(Some(12))
            .with_maximum_alternations(Some(16))
            .with_maximum_group_depth(Some(32))
            .with_maximum_wide_steps(Some(12))
            .with_maximum_pattern_length(Some(4096))
            .with_word_boundary_policy(RegexWordBoundaryPolicy::PatternEdges);
        profile.set_all_re2_primitives(CapabilitySupport::Supported);
        for capability in [
            RegexCapability::PositiveLookahead,
            RegexCapability::PositiveLookbehind,
            RegexCapability::NegativeLookbehind,
            RegexCapability::EcmaScriptNamedCapture,
            RegexCapability::Re2NamedCapture,
            RegexCapability::NamedBackreference,
            RegexCapability::NumericBackreference,
            RegexCapability::UnicodeEscape,
            RegexCapability::UnicodePropertyEscape,
            RegexCapability::InlineFlags,
            RegexCapability::UnsupportedGroupConstruct,
            RegexCapability::DuplicateGroupName,
        ] {
            profile.set_capability_support(capability, CapabilitySupport::Unsupported);
        }
        profile.set_capability_support(
            RegexCapability::NegativeLookahead,
            CapabilitySupport::Unknown,
        );
        profile.set_capability_support(
            RegexCapability::AnchorEscape,
            CapabilitySupport::Unsupported,
        );
        profile
    }
}

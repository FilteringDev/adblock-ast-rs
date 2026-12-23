//! Dependency-free regular-expression context and profile descriptors.
//!
//! These values describe where an expression may be extracted and which static
//! syntax facts an analyzer or compatibility table may rely on. They do not
//! compile or execute a pattern and have no dependency on parser or validator
//! state.

use std::collections::BTreeMap;

mod profiles;

/// Returns whether an entire value is committed as a slash-delimited
/// network or domain regular expression.
#[must_use]
pub(crate) fn is_committed_network_regex(input: &str) -> bool {
    input.len() >= 2
        && input.starts_with('/')
        && input.ends_with('/')
        && !crate::utils::is_escaped_at(input, input.len() - 1)
}

/// The adblock value role from which a regular expression may be extracted.
///
/// Extraction is context-specific: consumers must not treat every
/// slash-delimited substring in arbitrary text as a regular expression.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexContext {
    /// A complete slash-delimited network matching pattern.
    NetworkPattern,
    /// One complete network domain-list item.
    DomainItem,
    /// One complete cosmetic-rule domain-list item.
    CosmeticDomainItem,
    /// A complete header value, optionally in `name:/pattern/flags` form.
    HeaderValue,
    /// A complete HLS modifier value; a regex form starts with `/`.
    HlsValue,
    /// A complete remove-parameter value; a regex form starts with `/`.
    RemoveParamValue,
    /// A complete replace-modifier value in `/pattern/replacement/flags` form.
    ReplaceValue,
    /// A complete URL-transform value in `/pattern/replacement/flags` form.
    UrlTransformValue,
    /// The argument body of a `:matches-path(...)` pseudo-class.
    ///
    /// An unterminated leading-slash body remains plain path text. Only a
    /// complete slash literal is committed to regular-expression analysis.
    MatchesPath,
    /// A regular expression inline in a recognized JSONPath step.
    JsonPathInline,
    /// A JSONPath response needle, including slash-prefixed regex needles.
    JsonPathNeedle,
    /// One decoded scriptlet argument, with no metadata-based gating.
    ScriptletArgument,
    /// One procedural-selector body, with no metadata-based gating.
    ProceduralSelector,
}

impl RegexContext {
    /// Every currently modeled regex-bearing context in deterministic order.
    pub const ALL: &'static [Self] = &[
        Self::NetworkPattern,
        Self::DomainItem,
        Self::CosmeticDomainItem,
        Self::HeaderValue,
        Self::HlsValue,
        Self::RemoveParamValue,
        Self::ReplaceValue,
        Self::UrlTransformValue,
        Self::MatchesPath,
        Self::JsonPathInline,
        Self::JsonPathNeedle,
        Self::ScriptletArgument,
        Self::ProceduralSelector,
    ];
}

/// The syntax family used only for static classification.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexDialect {
    /// ECMAScript regular-expression syntax.
    EcmaScript,
    /// RE2 regular-expression syntax.
    Re2,
    /// The Go `regexp` syntax family.
    Go,
    /// The Rust `regex` crate syntax family.
    Rust,
    /// A conservative WebKit/Safari-compatible static profile.
    WebKit,
    /// No verifiable syntax profile.
    Opaque,
}

impl RegexDialect {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::EcmaScript => "ECMAScript",
            Self::Re2 => "RE2",
            Self::Go => "Go",
            Self::Rust => "Rust",
            Self::WebKit => "WebKit",
            Self::Opaque => "opaque",
        }
    }

    pub(crate) const fn uses_ecmascript_literal_semantics(self) -> bool {
        matches!(self, Self::EcmaScript | Self::WebKit)
    }
}

/// One observable regular-expression feature.
///
/// Capability records describe recognized syntax; they do not imply that the
/// syntax was compiled or that it can match the input successfully.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum RegexCapability {
    /// Alternation with `|` outside a character class.
    Alternation,
    /// Positive lookahead `(?=...)`.
    PositiveLookahead,
    /// Negative lookahead `(?!...)`.
    NegativeLookahead,
    /// Positive lookbehind `(?<=...)`.
    PositiveLookbehind,
    /// Negative lookbehind `(?<!...)`.
    NegativeLookbehind,
    /// ECMAScript-style named capture `(?<name>...)`.
    EcmaScriptNamedCapture,
    /// RE2/Python-style named capture `(?P<name>...)`.
    Re2NamedCapture,
    /// A named backreference such as `\k<name>` or `(?P=name)`.
    NamedBackreference,
    /// A numeric backreference such as `\1`.
    NumericBackreference,
    /// A control, hexadecimal, or Unicode code-point escape.
    UnicodeEscape,
    /// A Unicode property escape such as `\p{Letter}`.
    UnicodePropertyEscape,
    /// An inline flag group such as `(?i:...)`.
    InlineFlags,
    /// A counted repeat such as `{2,4}`.
    CountedRepetition,
    /// A character-class escape such as `\d` or `\w`.
    CharacterClassEscape,
    /// A word-boundary escape such as `\b`.
    WordBoundaryEscape,
    /// An absolute anchor escape such as `\A` or `\z`.
    AnchorEscape,
    /// A `-`-separated character-class range.
    CharacterClassRange,
    /// An identity escape for a non-special source character.
    IdentityEscape,
    /// An otherwise unrecognized extension group.
    UnsupportedGroupConstruct,
    /// A named group repeated with the same name.
    DuplicateGroupName,
    /// Capture-oriented replacement syntax, analyzed outside the pattern.
    ReplacementCapture,
    /// A decimal replacement capture with more than one digit.
    ReplacementMultiDigitCapture,
    /// A named replacement capture such as `$<name>`.
    ReplacementNamedCapture,
    /// A semantic replacement token such as `$&`, ``$` ``, or `$'`.
    ReplacementSpecialCapture,
    /// An ambiguous brace form such as `{,}`.
    AmbiguousBraceQuantifier,
}

impl RegexCapability {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Alternation => "alternation",
            Self::PositiveLookahead => "positive lookahead",
            Self::NegativeLookahead => "negative lookahead",
            Self::PositiveLookbehind => "positive lookbehind",
            Self::NegativeLookbehind => "negative lookbehind",
            Self::EcmaScriptNamedCapture => "ECMAScript-style named capture",
            Self::Re2NamedCapture => "RE2-style named capture",
            Self::NamedBackreference => "named backreference",
            Self::NumericBackreference => "numeric backreference",
            Self::UnicodeEscape => "Unicode escape",
            Self::UnicodePropertyEscape => "Unicode property escape",
            Self::InlineFlags => "inline flags",
            Self::CountedRepetition => "counted repetition",
            Self::CharacterClassEscape => "character-class escape",
            Self::WordBoundaryEscape => "word-boundary escape",
            Self::AnchorEscape => "anchor escape",
            Self::CharacterClassRange => "character-class range",
            Self::IdentityEscape => "identity escape",
            Self::UnsupportedGroupConstruct => "extension group construct",
            Self::DuplicateGroupName => "duplicate named group",
            Self::ReplacementCapture => "replacement capture syntax",
            Self::ReplacementMultiDigitCapture => "multi-digit replacement capture",
            Self::ReplacementNamedCapture => "named replacement capture",
            Self::ReplacementSpecialCapture => "special replacement capture",
            Self::AmbiguousBraceQuantifier => "ambiguous brace quantifier",
        }
    }

    pub(crate) const fn is_escape(self) -> bool {
        matches!(
            self,
            Self::NamedBackreference
                | Self::NumericBackreference
                | Self::UnicodeEscape
                | Self::UnicodePropertyEscape
                | Self::CharacterClassEscape
                | Self::WordBoundaryEscape
                | Self::AnchorEscape
                | Self::IdentityEscape
        )
    }
}

/// Static profile support for one observed capability.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CapabilitySupport {
    /// The profile explicitly accepts the observed syntax.
    Supported,
    /// The profile explicitly rejects the observed syntax.
    Unsupported,
    /// The profile cannot prove support from static knowledge.
    Unknown,
    /// The syntax does not apply as an active capability in this position.
    NotApplicable,
}

/// How an ambiguous or incomplete brace quantifier is treated.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexBraceQuantifierPolicy {
    /// Brace text that attempts a count must be well formed.
    Strict,
    /// Unrecognized brace text, including `{,}`, is literal.
    LegacyLiteral,
    /// Static syntax knowledge cannot determine the disposition.
    Unknown,
}

/// How a repeated named group is classified.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexDuplicateGroupPolicy {
    /// Duplicate names are accepted by the profile.
    Allowed,
    /// Duplicate names are rejected by the profile.
    Unsupported,
    /// Acceptance depends on facts unavailable to the static profile.
    Unknown,
}

/// Treatment of an escape not recognized as a dialect-specific construct.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexEscapePolicy {
    /// A non-special escaped character is an identity escape.
    IdentityAllowed,
    /// A non-special escaped character is rejected.
    IdentityUnsupported,
    /// The escape cannot be classified statically.
    Unknown,
}

/// Position-specific handling for a word-boundary escape.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegexWordBoundaryPolicy {
    /// Word-boundary escapes are admitted without a static position limit.
    Anywhere,
    /// `\b` is admitted only at the pattern edges with adjacent word syntax.
    PatternEdges,
    /// Word-boundary escapes are rejected.
    Unsupported,
    /// Position-specific admission cannot be verified statically.
    Unknown,
}

const ALL_CAPABILITIES: [RegexCapability; 25] = [
    RegexCapability::Alternation,
    RegexCapability::PositiveLookahead,
    RegexCapability::NegativeLookahead,
    RegexCapability::PositiveLookbehind,
    RegexCapability::NegativeLookbehind,
    RegexCapability::EcmaScriptNamedCapture,
    RegexCapability::Re2NamedCapture,
    RegexCapability::NamedBackreference,
    RegexCapability::NumericBackreference,
    RegexCapability::UnicodeEscape,
    RegexCapability::UnicodePropertyEscape,
    RegexCapability::InlineFlags,
    RegexCapability::CountedRepetition,
    RegexCapability::CharacterClassEscape,
    RegexCapability::WordBoundaryEscape,
    RegexCapability::AnchorEscape,
    RegexCapability::CharacterClassRange,
    RegexCapability::IdentityEscape,
    RegexCapability::UnsupportedGroupConstruct,
    RegexCapability::DuplicateGroupName,
    RegexCapability::ReplacementCapture,
    RegexCapability::ReplacementMultiDigitCapture,
    RegexCapability::ReplacementNamedCapture,
    RegexCapability::ReplacementSpecialCapture,
    RegexCapability::AmbiguousBraceQuantifier,
];

/// An independently configured, static regular-expression profile.
///
/// Core profiles intentionally describe syntax families without global target
/// state. Consumer-named constructors preserve independently owned snapshots
/// when a pinned product boundary differs from the generic family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexProfile {
    dialect: RegexDialect,
    allowed_flags: String,
    allowed_inline_flags: Option<String>,
    brace_quantifier_policy: RegexBraceQuantifierPolicy,
    duplicate_group_policy: RegexDuplicateGroupPolicy,
    escape_policy: RegexEscapePolicy,
    capabilities: BTreeMap<RegexCapability, CapabilitySupport>,
    unicode_flags_conflict: bool,
    unicode_semantics: bool,
    ascii_only: bool,
    allowed_identity_escapes: Option<String>,
    maximum_counted_repetition: Option<usize>,
    maximum_any_counted_repetition: Option<usize>,
    maximum_alternations: Option<usize>,
    maximum_group_depth: Option<usize>,
    maximum_wide_steps: Option<usize>,
    maximum_pattern_length: Option<usize>,
    word_boundary_policy: RegexWordBoundaryPolicy,
}

impl RegexProfile {
    /// Creates a closed, unknown profile for `dialect`.
    ///
    /// Every capability, escape, brace form, and duplicate group name starts as
    /// unknown. Call the `with_*` methods to admit only verified facts.
    #[must_use]
    pub fn new(dialect: RegexDialect) -> Self {
        let mut capabilities = BTreeMap::new();
        for capability in ALL_CAPABILITIES {
            capabilities.insert(capability, CapabilitySupport::Unknown);
        }
        Self {
            dialect,
            allowed_flags: String::new(),
            allowed_inline_flags: None,
            brace_quantifier_policy: RegexBraceQuantifierPolicy::Unknown,
            duplicate_group_policy: RegexDuplicateGroupPolicy::Unknown,
            escape_policy: RegexEscapePolicy::Unknown,
            capabilities,
            unicode_flags_conflict: false,
            unicode_semantics: false,
            ascii_only: false,
            allowed_identity_escapes: None,
            maximum_counted_repetition: None,
            maximum_any_counted_repetition: None,
            maximum_alternations: None,
            maximum_group_depth: None,
            maximum_wide_steps: None,
            maximum_pattern_length: None,
            word_boundary_policy: RegexWordBoundaryPolicy::Unknown,
        }
    }

    /// Returns the syntax family named by this profile.
    #[must_use]
    pub const fn dialect(&self) -> RegexDialect {
        self.dialect
    }

    /// Returns the independently configured external literal flag set.
    #[must_use]
    pub fn allowed_flags(&self) -> &str {
        &self.allowed_flags
    }

    /// Returns the flag set admitted inside a pattern.
    ///
    /// Unless explicitly configured, inline flags inherit
    /// [`RegexProfile::allowed_flags`].
    #[must_use]
    pub fn allowed_inline_flags(&self) -> &str {
        self.allowed_inline_flags
            .as_deref()
            .unwrap_or(&self.allowed_flags)
    }

    /// Returns the profile's brace-quantifier disposition.
    #[must_use]
    pub const fn brace_quantifier_policy(&self) -> RegexBraceQuantifierPolicy {
        self.brace_quantifier_policy
    }

    /// Returns the profile's duplicate named-group disposition.
    #[must_use]
    pub const fn duplicate_group_policy(&self) -> RegexDuplicateGroupPolicy {
        self.duplicate_group_policy
    }

    /// Returns the profile's duplicate named-group disposition.
    #[must_use]
    pub const fn duplicate_group_name_policy(&self) -> RegexDuplicateGroupPolicy {
        self.duplicate_group_policy
    }

    /// Returns the profile's identity-escape disposition.
    #[must_use]
    pub const fn escape_policy(&self) -> RegexEscapePolicy {
        self.escape_policy
    }

    /// Returns support for `capability`, defaulting to unknown.
    ///
    /// Ambiguous brace support follows the profile's
    /// [`RegexBraceQuantifierPolicy`] so this query stays consistent with the
    /// analyzer's effective disposition.
    #[must_use]
    pub fn capability_support(&self, capability: RegexCapability) -> CapabilitySupport {
        if self.dialect == RegexDialect::Opaque {
            return CapabilitySupport::Unknown;
        }
        if capability == RegexCapability::AmbiguousBraceQuantifier {
            return match self.brace_quantifier_policy {
                RegexBraceQuantifierPolicy::Strict => CapabilitySupport::Unsupported,
                RegexBraceQuantifierPolicy::LegacyLiteral => CapabilitySupport::NotApplicable,
                RegexBraceQuantifierPolicy::Unknown => CapabilitySupport::Unknown,
            };
        }
        self.capabilities
            .get(&capability)
            .copied()
            .unwrap_or(CapabilitySupport::Unknown)
    }

    /// Returns whether simultaneous `u` and `v` flags are rejected.
    #[must_use]
    pub const fn unicode_flags_conflict(&self) -> bool {
        self.unicode_flags_conflict
    }

    /// Returns whether Unicode pattern semantics are selected by the profile.
    ///
    /// This is profile state, independent from literal flag validation. The
    /// scanner additionally selects Unicode mode for an ECMAScript-family
    /// literal suffix containing `u` or `v`, including an otherwise invalid
    /// suffix so structural errors remain visible.
    #[must_use]
    pub const fn unicode_semantics(&self) -> bool {
        self.unicode_semantics
    }

    /// Returns whether this profile rejects non-ASCII pattern text.
    #[must_use]
    pub const fn ascii_only(&self) -> bool {
        self.ascii_only
    }

    /// Returns the admitted non-special identity-escape characters, if any.
    #[must_use]
    pub fn allowed_identity_escapes(&self) -> Option<&str> {
        self.allowed_identity_escapes.as_deref()
    }

    /// Returns the maximum statically admitted counted-repeat bound.
    #[must_use]
    pub const fn maximum_counted_repetition(&self) -> Option<usize> {
        self.maximum_counted_repetition
    }

    /// Returns the maximum statically admitted count for an any-character atom.
    #[must_use]
    pub const fn maximum_any_counted_repetition(&self) -> Option<usize> {
        self.maximum_any_counted_repetition
    }

    /// Returns the maximum statically admitted translated alternative count.
    #[must_use]
    pub const fn maximum_alternations(&self) -> Option<usize> {
        self.maximum_alternations
    }

    /// Returns the maximum statically admitted nested-group depth.
    #[must_use]
    pub const fn maximum_group_depth(&self) -> Option<usize> {
        self.maximum_group_depth
    }

    /// Returns the maximum statically admitted cumulative translated wide steps.
    #[must_use]
    pub const fn maximum_wide_steps(&self) -> Option<usize> {
        self.maximum_wide_steps
    }

    /// Returns the maximum statically admitted translated filter length.
    #[must_use]
    pub const fn maximum_pattern_length(&self) -> Option<usize> {
        self.maximum_pattern_length
    }

    /// Returns the position policy for word-boundary escapes.
    #[must_use]
    pub const fn word_boundary_policy(&self) -> RegexWordBoundaryPolicy {
        self.word_boundary_policy
    }

    /// Replaces the allowed external literal flag characters.
    #[must_use]
    pub fn with_allowed_flags(mut self, flags: impl Into<String>) -> Self {
        self.allowed_flags = flags.into();
        self
    }

    /// Replaces the flag characters admitted inside pattern groups.
    #[must_use]
    pub fn with_allowed_inline_flags(mut self, flags: impl Into<String>) -> Self {
        self.allowed_inline_flags = Some(flags.into());
        self
    }

    /// Replaces the brace-quantifier policy.
    #[must_use]
    pub const fn with_brace_quantifier_policy(
        mut self,
        policy: RegexBraceQuantifierPolicy,
    ) -> Self {
        self.brace_quantifier_policy = policy;
        self
    }

    /// Replaces the duplicate named-group policy.
    #[must_use]
    pub const fn with_duplicate_group_policy(mut self, policy: RegexDuplicateGroupPolicy) -> Self {
        self.duplicate_group_policy = policy;
        self
    }

    /// Replaces the duplicate named-group policy.
    #[must_use]
    pub const fn with_duplicate_group_name_policy(
        mut self,
        policy: RegexDuplicateGroupPolicy,
    ) -> Self {
        self.duplicate_group_policy = policy;
        self
    }

    /// Replaces the identity-escape policy.
    #[must_use]
    pub const fn with_escape_policy(mut self, policy: RegexEscapePolicy) -> Self {
        self.escape_policy = policy;
        self
    }

    /// Replaces support for one capability.
    #[must_use]
    pub fn with_capability_support(
        mut self,
        capability: RegexCapability,
        support: CapabilitySupport,
    ) -> Self {
        self.capabilities.insert(capability, support);
        self
    }

    /// Configures rejection of simultaneous `u` and `v` flags.
    #[must_use]
    pub const fn with_unicode_flags_conflict(mut self, conflict: bool) -> Self {
        self.unicode_flags_conflict = conflict;
        self
    }

    /// Configures profile-level Unicode pattern semantics.
    #[must_use]
    pub const fn with_unicode_semantics(mut self, enabled: bool) -> Self {
        self.unicode_semantics = enabled;
        self
    }

    /// Restricts the profile to ASCII pattern text.
    #[must_use]
    pub const fn with_ascii_only(mut self, enabled: bool) -> Self {
        self.ascii_only = enabled;
        self
    }

    /// Replaces the finite identity-escape character admission.
    #[must_use]
    pub fn with_allowed_identity_escapes(mut self, escapes: impl Into<String>) -> Self {
        self.allowed_identity_escapes = Some(escapes.into());
        self
    }

    /// Sets the largest statically admitted counted-repeat bound.
    #[must_use]
    pub const fn with_maximum_counted_repetition(mut self, maximum: Option<usize>) -> Self {
        self.maximum_counted_repetition = maximum;
        self
    }

    /// Sets the largest statically admitted repeat bound for a `.` atom.
    #[must_use]
    pub const fn with_maximum_any_counted_repetition(mut self, maximum: Option<usize>) -> Self {
        self.maximum_any_counted_repetition = maximum;
        self
    }

    /// Sets the largest statically admitted translated alternative count.
    #[must_use]
    pub const fn with_maximum_alternations(mut self, maximum: Option<usize>) -> Self {
        self.maximum_alternations = maximum;
        self
    }

    /// Sets the largest statically admitted nested-group depth.
    #[must_use]
    pub const fn with_maximum_group_depth(mut self, maximum: Option<usize>) -> Self {
        self.maximum_group_depth = maximum;
        self
    }

    /// Sets the maximum cumulative translated wide-step count.
    #[must_use]
    pub const fn with_maximum_wide_steps(mut self, maximum: Option<usize>) -> Self {
        self.maximum_wide_steps = maximum;
        self
    }

    /// Sets the maximum translated filter length.
    #[must_use]
    pub const fn with_maximum_pattern_length(mut self, maximum: Option<usize>) -> Self {
        self.maximum_pattern_length = maximum;
        self
    }

    /// Configures position-specific word-boundary handling.
    #[must_use]
    pub const fn with_word_boundary_policy(mut self, policy: RegexWordBoundaryPolicy) -> Self {
        self.word_boundary_policy = policy;
        self
    }

    /// Mutates the allowed flag characters.
    pub fn set_allowed_flags(&mut self, flags: impl Into<String>) {
        self.allowed_flags = flags.into();
    }

    /// Mutates the flag characters admitted inside pattern groups.
    pub fn set_allowed_inline_flags(&mut self, flags: impl Into<String>) {
        self.allowed_inline_flags = Some(flags.into());
    }

    /// Mutates support for one capability.
    pub fn set_capability_support(
        &mut self,
        capability: RegexCapability,
        support: CapabilitySupport,
    ) {
        self.capabilities.insert(capability, support);
    }

    /// Creates a legacy ECMAScript syntax profile.
    ///
    /// The admitted flags are `dgimsuy`. In legacy mode without `u`,
    /// non-special identity escapes are accepted and ambiguous brace text such
    /// as `{,}` is literal. An observed literal `u` selects strict Unicode
    /// semantics for the scanner. Lookarounds and named captures are
    /// recognized as supported syntax. Duplicate-name acceptance remains
    /// unknown because it depends on the consuming runtime version.
    #[must_use]
    pub fn ecmascript_legacy() -> Self {
        let mut profile = Self::new(RegexDialect::EcmaScript)
            .with_allowed_flags("dgimsuy")
            .with_brace_quantifier_policy(RegexBraceQuantifierPolicy::LegacyLiteral)
            .with_duplicate_group_policy(RegexDuplicateGroupPolicy::Unknown)
            .with_escape_policy(RegexEscapePolicy::IdentityAllowed)
            .with_unicode_flags_conflict(true);
        profile.set_common_ecmascript_support();
        profile.set_capability_support(
            RegexCapability::UnicodePropertyEscape,
            CapabilitySupport::Unknown,
        );
        profile
    }

    /// Creates the JavaScript syntax profile observed by procedural selectors.
    ///
    /// Pattern capabilities otherwise match [`Self::ecmascript_legacy`].
    /// External literal flags are limited to the observed `i`, `m`, and `u`
    /// spellings, while JavaScript inline modifier groups admit `i`, `m`, and
    /// `s`.
    #[must_use]
    pub fn procedural_selector() -> Self {
        Self::ecmascript_legacy()
            .with_allowed_flags("imu")
            .with_allowed_inline_flags("ims")
            .with_capability_support(RegexCapability::InlineFlags, CapabilitySupport::Supported)
    }

    /// Creates a Unicode ECMAScript syntax profile.
    ///
    /// This is a separately named profile with `dgimsuvy` flags, strict brace
    /// counts, and no identity escape for an otherwise unknown character.
    #[must_use]
    pub fn ecmascript_unicode() -> Self {
        let mut profile = Self::new(RegexDialect::EcmaScript)
            .with_allowed_flags("dgimsuvy")
            .with_brace_quantifier_policy(RegexBraceQuantifierPolicy::Strict)
            .with_duplicate_group_policy(RegexDuplicateGroupPolicy::Unknown)
            .with_escape_policy(RegexEscapePolicy::IdentityUnsupported)
            .with_unicode_flags_conflict(true)
            .with_unicode_semantics(true);
        profile.set_common_ecmascript_support();
        profile.set_capability_support(
            RegexCapability::IdentityEscape,
            CapabilitySupport::Unsupported,
        );
        profile
    }

    /// Creates a static RE2-oriented profile.
    ///
    /// External flags are `imsU`. `(?P<name>...)` and `(?<name>...)` are
    /// admitted, while lookarounds and backreferences are not. The
    /// scanner treats duplicate named groups as accepted syntax for this
    /// profile; this is deliberately a static scanner statement, not an
    /// engine-compatibility guarantee.
    #[must_use]
    pub fn re2() -> Self {
        Self::re2_like(RegexDialect::Re2, RegexDuplicateGroupPolicy::Allowed)
    }

    /// Creates a static Go `regexp`-oriented profile.
    ///
    /// This profile uses the same conservative RE2-shaped feature matrix as
    /// the RE2 constructor and records Go's accepted duplicate named captures.
    #[must_use]
    pub fn go() -> Self {
        Self::re2_like(RegexDialect::Go, RegexDuplicateGroupPolicy::Allowed)
    }

    /// Creates a static Rust `regex`-oriented profile.
    ///
    /// External literal flags are empty because flags are expressed inline.
    /// Lookarounds and backreferences are unsupported, while both named-group
    /// spellings, inline flags, counted repetition, and Unicode escapes are
    /// recognized. Duplicate named groups are rejected.
    #[must_use]
    pub fn rust() -> Self {
        let mut profile = Self::new(RegexDialect::Rust)
            .with_allowed_inline_flags("imsRUux")
            .with_brace_quantifier_policy(RegexBraceQuantifierPolicy::Strict)
            .with_duplicate_group_policy(RegexDuplicateGroupPolicy::Unsupported)
            .with_escape_policy(RegexEscapePolicy::IdentityUnsupported);
        profile.set_all_re2_primitives(CapabilitySupport::Supported);
        profile.set_capability_support(
            RegexCapability::EcmaScriptNamedCapture,
            CapabilitySupport::Supported,
        );
        profile.set_capability_support(
            RegexCapability::Re2NamedCapture,
            CapabilitySupport::Supported,
        );
        profile.set_capability_support(
            RegexCapability::PositiveLookahead,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::NegativeLookahead,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::PositiveLookbehind,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::NegativeLookbehind,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::NamedBackreference,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::NumericBackreference,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::DuplicateGroupName,
            CapabilitySupport::Unsupported,
        );
        profile
    }

    /// Creates a conservative WebKit/Safari static profile.
    ///
    /// ASCII character ranges are admitted from the pinned Safari converter
    /// syntax contract. Other body constructs remain unknown until a platform
    /// contract can prove them. This is not a statement about the full
    /// JavaScript engine or browser compilation.
    #[must_use]
    pub fn webkit() -> Self {
        let mut profile = Self::new(RegexDialect::WebKit)
            .with_allowed_flags("dgimsuvy")
            .with_brace_quantifier_policy(RegexBraceQuantifierPolicy::Unknown)
            .with_duplicate_group_policy(RegexDuplicateGroupPolicy::Unknown)
            .with_escape_policy(RegexEscapePolicy::Unknown)
            .with_unicode_flags_conflict(true)
            .with_ascii_only(true);
        profile.set_capability_support(
            RegexCapability::CharacterClassRange,
            CapabilitySupport::Supported,
        );
        profile
    }

    /// Creates an opaque profile that never verifies regex syntax.
    ///
    /// A present, context-recognized literal is returned as opaque with a
    /// warning. Incomplete envelopes additionally retain their structural
    /// error, and no body feature is scanned or marked unsupported.
    #[must_use]
    pub fn opaque() -> Self {
        Self::new(RegexDialect::Opaque)
    }

    /// Returns whether this profile intentionally leaves regex syntax opaque.
    #[must_use]
    pub const fn is_opaque(&self) -> bool {
        matches!(self.dialect, RegexDialect::Opaque)
    }

    fn re2_like(dialect: RegexDialect, duplicates: RegexDuplicateGroupPolicy) -> Self {
        let mut profile = Self::new(dialect)
            .with_allowed_flags("imsU")
            .with_brace_quantifier_policy(RegexBraceQuantifierPolicy::Strict)
            .with_duplicate_group_policy(duplicates)
            .with_escape_policy(RegexEscapePolicy::IdentityUnsupported);
        profile.set_all_re2_primitives(CapabilitySupport::Supported);
        profile.set_capability_support(
            RegexCapability::EcmaScriptNamedCapture,
            CapabilitySupport::Supported,
        );
        profile.set_capability_support(
            RegexCapability::Re2NamedCapture,
            CapabilitySupport::Supported,
        );
        profile.set_capability_support(
            RegexCapability::NamedBackreference,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::NumericBackreference,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::PositiveLookahead,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::NegativeLookahead,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::PositiveLookbehind,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::NegativeLookbehind,
            CapabilitySupport::Unsupported,
        );
        profile.set_capability_support(
            RegexCapability::DuplicateGroupName,
            match duplicates {
                RegexDuplicateGroupPolicy::Allowed => CapabilitySupport::Supported,
                RegexDuplicateGroupPolicy::Unsupported => CapabilitySupport::Unsupported,
                RegexDuplicateGroupPolicy::Unknown => CapabilitySupport::Unknown,
            },
        );
        profile
    }

    fn set_common_ecmascript_support(&mut self) {
        for capability in [
            RegexCapability::Alternation,
            RegexCapability::PositiveLookahead,
            RegexCapability::NegativeLookahead,
            RegexCapability::PositiveLookbehind,
            RegexCapability::NegativeLookbehind,
            RegexCapability::EcmaScriptNamedCapture,
            RegexCapability::NamedBackreference,
            RegexCapability::NumericBackreference,
            RegexCapability::UnicodeEscape,
            RegexCapability::UnicodePropertyEscape,
            RegexCapability::CountedRepetition,
            RegexCapability::CharacterClassEscape,
            RegexCapability::WordBoundaryEscape,
            RegexCapability::CharacterClassRange,
            RegexCapability::IdentityEscape,
            RegexCapability::ReplacementCapture,
            RegexCapability::ReplacementMultiDigitCapture,
            RegexCapability::ReplacementNamedCapture,
            RegexCapability::ReplacementSpecialCapture,
        ] {
            self.set_capability_support(capability, CapabilitySupport::Supported);
        }
        self.set_capability_support(
            RegexCapability::AnchorEscape,
            CapabilitySupport::Unsupported,
        );
        self.set_capability_support(
            RegexCapability::Re2NamedCapture,
            CapabilitySupport::Unsupported,
        );
        self.set_capability_support(
            RegexCapability::UnicodePropertyEscape,
            CapabilitySupport::Unknown,
        );
        self.set_capability_support(RegexCapability::InlineFlags, CapabilitySupport::Unknown);
        self.set_capability_support(
            RegexCapability::UnsupportedGroupConstruct,
            CapabilitySupport::Unsupported,
        );
        self.set_capability_support(
            RegexCapability::DuplicateGroupName,
            CapabilitySupport::Unknown,
        );
    }

    fn set_all_re2_primitives(&mut self, support: CapabilitySupport) {
        for capability in [
            RegexCapability::Alternation,
            RegexCapability::UnicodeEscape,
            RegexCapability::InlineFlags,
            RegexCapability::CountedRepetition,
            RegexCapability::CharacterClassEscape,
            RegexCapability::WordBoundaryEscape,
            RegexCapability::AnchorEscape,
        ] {
            self.set_capability_support(capability, support);
        }
        self.set_capability_support(
            RegexCapability::UnicodePropertyEscape,
            CapabilitySupport::Unknown,
        );
        self.set_capability_support(RegexCapability::CharacterClassRange, support);
        self.set_capability_support(
            RegexCapability::ReplacementCapture,
            CapabilitySupport::Unknown,
        );
        self.set_capability_support(
            RegexCapability::ReplacementMultiDigitCapture,
            CapabilitySupport::Unknown,
        );
        self.set_capability_support(
            RegexCapability::ReplacementNamedCapture,
            CapabilitySupport::Unknown,
        );
        self.set_capability_support(
            RegexCapability::ReplacementSpecialCapture,
            CapabilitySupport::Unknown,
        );
        self.set_capability_support(
            RegexCapability::IdentityEscape,
            CapabilitySupport::Unsupported,
        );
        self.set_capability_support(
            RegexCapability::UnsupportedGroupConstruct,
            CapabilitySupport::Unsupported,
        );
    }
}

impl Default for RegexProfile {
    fn default() -> Self {
        Self::ecmascript_legacy()
    }
}

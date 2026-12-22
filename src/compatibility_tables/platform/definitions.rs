use std::fmt;

use crate::compatibility_tables::{ModifierStage, PlatformAvailability, RegexContextBehavior};
use crate::regex::RegexContext;

use super::*;
/// A custom concrete platform definition.
///
/// A custom platform always inherits support from one concrete built-in or
/// custom platform. Its own overrides replace inherited support only for
/// exactly matching feature keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformDefinition {
    pub(super) name: Box<str>,
    pub(super) base: Platform,
    pub(super) overrides: Vec<(SyntaxFeature, FeatureSupport)>,
    pub(super) regex_overrides: Vec<(RegexContext, RegexContextBehavior)>,
}

impl PlatformDefinition {
    /// Creates a concrete custom-platform definition.
    #[must_use]
    pub fn new(name: impl Into<Box<str>>, base: impl Into<Platform>) -> Self {
        Self {
            name: name.into(),
            base: base.into(),
            overrides: Vec::new(),
            regex_overrides: Vec::new(),
        }
    }

    /// Returns the custom platform's canonical name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the concrete platform used as the inherited base.
    #[must_use]
    pub const fn base(&self) -> &Platform {
        &self.base
    }

    /// Returns declared feature overrides in insertion order.
    #[must_use]
    pub fn overrides(&self) -> &[(SyntaxFeature, FeatureSupport)] {
        &self.overrides
    }

    /// Adds a per-feature override and returns the definition.
    #[must_use]
    pub fn with_override(mut self, feature: SyntaxFeature, support: FeatureSupport) -> Self {
        self.overrides.push((feature, support));
        self
    }

    /// Adds a per-feature override in place.
    pub fn add_override(&mut self, feature: SyntaxFeature, support: FeatureSupport) -> &mut Self {
        self.overrides.push((feature, support));
        self
    }

    /// Alias for [`Self::with_override`].
    #[must_use]
    pub fn with_support(self, feature: SyntaxFeature, support: FeatureSupport) -> Self {
        self.with_override(feature, support)
    }

    /// Returns declared regex overrides in insertion order.
    #[must_use]
    pub fn regex_overrides(&self) -> &[(RegexContext, RegexContextBehavior)] {
        &self.regex_overrides
    }

    /// Returns the regex override for `context`, when one is declared.
    #[must_use]
    pub fn get_regex_override(&self, context: RegexContext) -> Option<&RegexContextBehavior> {
        self.regex_overrides
            .iter()
            .rev()
            .find_map(|(candidate, behavior)| (*candidate == context).then_some(behavior))
    }

    /// Adds a per-context regex override and returns the definition.
    #[must_use]
    pub fn with_regex_override(
        mut self,
        context: RegexContext,
        behavior: RegexContextBehavior,
    ) -> Self {
        self.regex_overrides.push((context, behavior));
        self
    }

    /// Adds a per-context regex override in place.
    pub fn add_regex_override(
        &mut self,
        context: RegexContext,
        behavior: RegexContextBehavior,
    ) -> &mut Self {
        self.regex_overrides.push((context, behavior));
        self
    }
}

/// A custom group definition.
///
/// Members may refer to concrete platforms or other groups. Each group
/// override applies to every distinct concrete platform in its expansion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformGroupDefinition {
    pub(super) name: Box<str>,
    pub(super) members: Vec<PlatformQuery>,
    pub(super) overrides: Vec<(SyntaxFeature, FeatureSupport)>,
    pub(super) regex_overrides: Vec<(RegexContext, RegexContextBehavior)>,
}

impl PlatformGroupDefinition {
    /// Creates a custom group definition.
    #[must_use]
    pub fn new<I, M>(name: impl Into<Box<str>>, members: I) -> Self
    where
        I: IntoIterator<Item = M>,
        M: Into<PlatformQuery>,
    {
        Self {
            name: name.into(),
            members: members.into_iter().map(Into::into).collect(),
            overrides: Vec::new(),
            regex_overrides: Vec::new(),
        }
    }

    /// Creates an empty definition for incremental construction.
    #[must_use]
    pub fn builder(name: impl Into<Box<str>>) -> Self {
        Self::new(name, std::iter::empty::<PlatformQuery>())
    }

    /// Returns the custom group's canonical name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns member queries in declaration order.
    #[must_use]
    pub fn members(&self) -> &[PlatformQuery] {
        &self.members
    }

    /// Returns declared feature overrides in insertion order.
    #[must_use]
    pub fn overrides(&self) -> &[(SyntaxFeature, FeatureSupport)] {
        &self.overrides
    }

    /// Adds a concrete platform or group member.
    #[must_use]
    pub fn with_member(mut self, member: impl Into<PlatformQuery>) -> Self {
        self.members.push(member.into());
        self
    }

    /// Adds a concrete platform or group member in place.
    pub fn add_member(&mut self, member: impl Into<PlatformQuery>) -> &mut Self {
        self.members.push(member.into());
        self
    }

    /// Adds a per-feature override and returns the definition.
    #[must_use]
    pub fn with_override(mut self, feature: SyntaxFeature, support: FeatureSupport) -> Self {
        self.overrides.push((feature, support));
        self
    }

    /// Adds a per-feature override in place.
    pub fn add_override(&mut self, feature: SyntaxFeature, support: FeatureSupport) -> &mut Self {
        self.overrides.push((feature, support));
        self
    }

    /// Returns declared regex overrides in insertion order.
    #[must_use]
    pub fn regex_overrides(&self) -> &[(RegexContext, RegexContextBehavior)] {
        &self.regex_overrides
    }

    /// Returns the regex override for `context`, when one is declared.
    #[must_use]
    pub fn get_regex_override(&self, context: RegexContext) -> Option<&RegexContextBehavior> {
        self.regex_overrides
            .iter()
            .rev()
            .find_map(|(candidate, behavior)| (*candidate == context).then_some(behavior))
    }

    /// Adds a per-context regex override and returns the definition.
    #[must_use]
    pub fn with_regex_override(
        mut self,
        context: RegexContext,
        behavior: RegexContextBehavior,
    ) -> Self {
        self.regex_overrides.push((context, behavior));
        self
    }

    /// Adds a per-context regex override in place.
    pub fn add_regex_override(
        &mut self,
        context: RegexContext,
        behavior: RegexContextBehavior,
    ) -> &mut Self {
        self.regex_overrides.push((context, behavior));
        self
    }
}

/// Short alias for the type emitted while defining a group.
pub type GroupDefinition = PlatformGroupDefinition;

/// An error found while validating platform definitions.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformDefinitionError {
    /// A custom platform or group name is not canonical.
    InvalidName {
        /// Invalid spelling.
        name: String,
        /// Validation requirement.
        reason: &'static str,
    },
    /// A custom name is reserved for a planned built-in target.
    ReservedName {
        /// Reserved canonical spelling.
        name: String,
        /// Availability state that reserves the spelling.
        availability: PlatformAvailability,
    },
    /// A custom name collides with another platform or group.
    DuplicateName {
        /// Conflicting name.
        name: String,
    },
    /// A custom group has no members.
    EmptyGroup {
        /// Group name.
        group: String,
    },
    /// A member reference cannot be resolved to a concrete platform or group.
    UnknownMember {
        /// Owning group.
        group: String,
        /// Unresolved member spelling.
        member: String,
    },
    /// A custom concrete platform base is not a registered concrete platform.
    UnknownBase {
        /// Custom platform name.
        platform: String,
        /// Unresolved base spelling.
        base: String,
    },
    /// Custom platform inheritance contains a cycle.
    InheritanceCycle {
        /// Deterministic cycle path.
        cycle: Vec<String>,
    },
    /// Group membership contains a cycle.
    GroupCycle {
        /// Deterministic cycle path.
        cycle: Vec<String>,
    },
    /// Two declarations assign different support states to the same feature.
    ConflictingOverride {
        /// Platform or group definition containing the conflict.
        owner: String,
        /// Concrete member affected by the conflict, when group expansion
        /// detected it.
        platform: Option<String>,
        /// Conflicting feature key.
        feature: SyntaxFeature,
        /// Previously declared state.
        previous: FeatureSupport,
        /// Conflicting state.
        current: FeatureSupport,
    },
    /// Two declarations assign different behavior to the same regex context.
    ConflictingRegexOverride {
        /// Platform or group definition containing the conflict.
        owner: String,
        /// Concrete member affected by the conflict, when group expansion
        /// detected it.
        platform: Option<String>,
        /// Regex-bearing context with conflicting declarations.
        context: RegexContext,
        /// Previously declared behavior.
        previous: RegexContextBehavior,
        /// Conflicting behavior.
        current: RegexContextBehavior,
    },
    /// A group member is declared more than once without a separate group path.
    DuplicateMember {
        /// Group name.
        group: String,
        /// Duplicate member spelling.
        member: String,
    },
}

impl fmt::Display for PlatformDefinitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName { name, reason } => {
                write!(
                    formatter,
                    "invalid platform definition name {name:?}: {reason}"
                )
            }
            Self::ReservedName { name, availability } => {
                write!(
                    formatter,
                    "platform definition name {name:?} is reserved for a future target ({availability:?})"
                )
            }
            Self::DuplicateName { name } => {
                write!(formatter, "duplicate platform or group name {name:?}")
            }
            Self::EmptyGroup { group } => {
                write!(formatter, "platform group {group:?} has no members")
            }
            Self::UnknownMember { group, member } => {
                write!(
                    formatter,
                    "platform group {group:?} has unknown member {member:?}"
                )
            }
            Self::UnknownBase { platform, base } => {
                write!(
                    formatter,
                    "custom platform {platform:?} has unknown concrete base {base:?}"
                )
            }
            Self::InheritanceCycle { cycle } => {
                write!(
                    formatter,
                    "custom platform inheritance cycle: {}",
                    cycle.join(" -> ")
                )
            }
            Self::GroupCycle { cycle } => {
                write!(
                    formatter,
                    "custom platform group cycle: {}",
                    cycle.join(" -> ")
                )
            }
            Self::ConflictingOverride {
                owner,
                platform,
                feature,
                previous,
                current,
            } => {
                let target = platform.as_deref().map_or_else(String::new, |platform| {
                    format!(" for platform {platform:?}")
                });
                write!(
                    formatter,
                    "conflicting {feature} override in {owner:?}{target}: {previous:?} versus {current:?}"
                )
            }
            Self::ConflictingRegexOverride {
                owner,
                platform,
                context,
                previous,
                current,
            } => {
                let target = platform.as_deref().map_or_else(String::new, |platform| {
                    format!(" for platform {platform:?}")
                });
                write!(
                    formatter,
                    "conflicting {context:?} regex override in {owner:?}{target}: {previous:?} versus {current:?}"
                )
            }
            Self::DuplicateMember { group, member } => {
                write!(
                    formatter,
                    "platform group {group:?} repeats member {member:?}"
                )
            }
        }
    }
}

impl std::error::Error for PlatformDefinitionError {}

/// Short alias for [`PlatformDefinitionError`].
pub type DefinitionError = PlatformDefinitionError;

/// An error returned by a registry platform or feature query.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformQueryError {
    /// A query used an invalid custom name.
    InvalidName {
        /// Invalid query spelling.
        name: String,
        /// Validation requirement.
        reason: &'static str,
    },
    /// A concrete custom platform is not registered.
    UnknownPlatform {
        /// Missing platform name.
        name: String,
    },
    /// A custom group is not registered.
    UnknownGroup {
        /// Missing group name.
        name: String,
    },
    /// A name resolves to neither a platform nor a group.
    UnknownName {
        /// Missing name.
        name: String,
    },
    /// Support is undefined for this platform and feature.
    ///
    /// Returning this error instead of treating [`FeatureSupport::Unknown`]
    /// as supported is the registry's fail-closed contract.
    UndefinedSupport {
        /// Concrete platform whose support is undefined.
        platform: Platform,
        /// Feature with undefined support.
        feature: SyntaxFeature,
    },
    /// One exact consumer modifier matched multiple rows at the same stage.
    AmbiguousModifier {
        /// Concrete platform whose query was ambiguous.
        platform: Platform,
        /// Exact normalized modifier spelling.
        modifier: String,
        /// Processing stage at which ambiguity occurred.
        stage: ModifierStage,
        /// Number of matching exact rows.
        matches: usize,
    },
    /// Regex behavior is undefined for this platform and context.
    UndefinedRegexBehavior {
        /// Concrete platform whose behavior is undefined.
        platform: Platform,
        /// Regex-bearing context without an explicit behavior.
        context: RegexContext,
    },
}

impl fmt::Display for PlatformQueryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName { name, reason } => {
                write!(formatter, "invalid platform query name {name:?}: {reason}")
            }
            Self::UnknownPlatform { name } => {
                write!(formatter, "unknown concrete platform {name:?}")
            }
            Self::UnknownGroup { name } => {
                write!(formatter, "unknown platform group {name:?}")
            }
            Self::UnknownName { name } => {
                write!(formatter, "unknown platform or group name {name:?}")
            }
            Self::UndefinedSupport { platform, feature } => {
                write!(
                    formatter,
                    "support for {feature} is undefined on platform {platform}; refusing the feature"
                )
            }
            Self::AmbiguousModifier {
                platform,
                modifier,
                stage,
                matches,
            } => {
                write!(
                    formatter,
                    "modifier {modifier:?} is ambiguous on platform {platform} at {stage} stage ({matches} matching exact consumer rows)"
                )
            }
            Self::UndefinedRegexBehavior { platform, context } => {
                write!(
                    formatter,
                    "regex behavior for {context:?} is undefined on platform {platform}; refusing the expression"
                )
            }
        }
    }
}

impl std::error::Error for PlatformQueryError {}

/// Short alias for [`PlatformQueryError`].
pub type QueryError = PlatformQueryError;

/// Mutable construction facade for an immutable [`PlatformRegistry`].
#[derive(Clone, Debug, Default)]
pub struct PlatformRegistryBuilder {
    pub(super) platforms: Vec<PlatformDefinition>,
    pub(super) groups: Vec<PlatformGroupDefinition>,
}

impl PlatformRegistryBuilder {
    /// Creates an empty builder containing the built-in platform universe.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            platforms: Vec::new(),
            groups: Vec::new(),
        }
    }

    /// Adds a custom concrete platform and returns the builder.
    #[must_use]
    pub fn platform(mut self, definition: PlatformDefinition) -> Self {
        self.platforms.push(definition);
        self
    }

    /// Adds a custom platform in place.
    pub fn add_platform(&mut self, definition: PlatformDefinition) -> &mut Self {
        self.platforms.push(definition);
        self
    }

    /// Alias for [`Self::platform`].
    #[must_use]
    pub fn with_platform(self, definition: PlatformDefinition) -> Self {
        self.platform(definition)
    }

    /// Adds a custom group and returns the builder.
    #[must_use]
    pub fn group(mut self, definition: PlatformGroupDefinition) -> Self {
        self.groups.push(definition);
        self
    }

    /// Adds a custom group in place.
    pub fn add_group(&mut self, definition: PlatformGroupDefinition) -> &mut Self {
        self.groups.push(definition);
        self
    }

    /// Alias for [`Self::group`].
    #[must_use]
    pub fn with_group(self, definition: PlatformGroupDefinition) -> Self {
        self.group(definition)
    }

    /// Validates every definition and snapshots them into an immutable
    /// registry.
    pub fn build(self) -> Result<PlatformRegistry, PlatformDefinitionError> {
        PlatformRegistry::from_builder(self)
    }
}

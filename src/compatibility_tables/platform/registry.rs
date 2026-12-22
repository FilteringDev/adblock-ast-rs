use std::collections::HashMap;
use std::fmt;

use crate::compatibility_tables::{
    PlatformAvailability, PlatformModifierSupport, PlatformRegexBehavior, RegexContextBehavior,
    SpecificPlatform, built_in_regex_behavior,
};
use crate::nodes::AdblockProduct;
use crate::regex::RegexContext;

use super::compile::*;
use super::*;

/// Immutable platform and feature-support registry.
///
/// Construction validates names, references, inheritance, group graphs, and
/// conflicting overrides. Queries never read process-global mutable state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformRegistry {
    platforms: HashMap<String, RegisteredPlatform>,
    groups: HashMap<String, RegisteredGroup>,
}

impl PlatformRegistry {
    /// Starts a registry builder.
    #[must_use]
    pub const fn builder() -> PlatformRegistryBuilder {
        PlatformRegistryBuilder::new()
    }

    /// Creates a registry containing every known built-in platform and group.
    #[must_use]
    pub fn builtins() -> Self {
        Self::builder()
            .build()
            .expect("the built-in platform registry is internally valid")
    }

    /// Creates a registry containing every known built-in platform and group.
    #[must_use]
    pub fn new() -> Self {
        Self::builtins()
    }

    /// Returns whether a concrete platform name is registered.
    #[must_use]
    pub fn contains_platform(&self, name: &str) -> bool {
        self.platforms.contains_key(name) || Platform::from_name(name).is_some()
    }

    /// Returns whether a group name is registered.
    #[must_use]
    pub fn contains_group(&self, name: &str) -> bool {
        self.groups.contains_key(name) || PlatformGroup::from_name(name).is_some()
    }

    /// Resolves a platform to the existing concrete platform used by
    /// generated compatibility tables.
    pub fn specific_platform(
        &self,
        platform: impl Into<Platform>,
    ) -> Result<SpecificPlatform, PlatformQueryError> {
        let platform = platform.into();
        let key = self.platform_key(&platform)?;
        self.platforms
            .get(&key)
            .map(|registered| registered.specific)
            .ok_or(PlatformQueryError::UnknownPlatform { name: key })
    }

    /// Resolves a platform's inherited adblock product.
    pub fn product(
        &self,
        platform: impl Into<Platform>,
    ) -> Result<AdblockProduct, PlatformQueryError> {
        Ok(self.specific_platform(platform)?.product())
    }

    /// Resolves the availability of one built-in or custom concrete target.
    ///
    /// Custom platforms inherit the availability of their concrete base.
    pub fn availability(
        &self,
        platform: impl Into<Platform>,
    ) -> Result<PlatformAvailability, PlatformQueryError> {
        Ok(self.specific_platform(platform)?.availability())
    }

    /// Returns whether one built-in or custom concrete target is available.
    pub fn is_available(&self, platform: impl Into<Platform>) -> Result<bool, PlatformQueryError> {
        Ok(self.availability(platform)?.is_available())
    }

    /// Expands a concrete or grouped query into distinct concrete platforms.
    pub fn concrete_platforms(
        &self,
        query: impl Into<PlatformQuery>,
    ) -> Result<Vec<Platform>, PlatformQueryError> {
        Ok(self
            .expand_query(&query.into())?
            .into_iter()
            .map(|member| member.platform)
            .collect())
    }

    /// Resolves per-platform feature support.
    ///
    /// Group queries return one result for each distinct concrete platform;
    /// mixed states are never folded into a Boolean or a synthetic status.
    pub fn support<Q, F>(
        &self,
        query: Q,
        feature: F,
    ) -> Result<Vec<PlatformFeatureSupport>, PlatformQueryError>
    where
        Q: Into<PlatformQuery>,
        F: Into<SyntaxFeature>,
    {
        self.query_support(query.into(), feature.into())
    }

    /// Resolves per-platform feature support for borrowed query and feature
    /// values.
    pub fn query_support(
        &self,
        query: impl Into<PlatformQuery>,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<Vec<PlatformFeatureSupport>, PlatformQueryError> {
        let feature = feature.into();
        let members = self.expand_query(&query.into())?;
        let mut results = Vec::with_capacity(members.len());
        for member in members {
            let registered = self
                .platforms
                .get(member.platform.as_str())
                .expect("expanded registry member is registered");
            let support = if registered.specific.availability().is_available() {
                member
                    .overrides
                    .get(&feature)
                    .or_else(|| registered.overrides.get(&feature))
                    .copied()
                    .unwrap_or_else(|| built_in_support(registered.specific, &feature))
            } else {
                FeatureSupport::Unsupported
            };
            if let SyntaxFeature::NetworkModifier(name) = &feature
                && crate::compatibility_tables::consumer_modifiers::is_exact_consumer(
                    registered.specific,
                )
                && !member.overrides.contains_key(&feature)
                && !registered.overrides.contains_key(&feature)
            {
                match crate::compatibility_tables::consumer_modifiers::exact_support(
                    registered.specific,
                    name,
                ) {
                    crate::compatibility_tables::consumer_modifiers::ExactModifierSupport::Ambiguous(
                        stage,
                        matches,
                    ) => {
                        return Err(PlatformQueryError::AmbiguousModifier {
                            platform: member.platform,
                            modifier: name.to_string(),
                            stage,
                            matches,
                        });
                    }
                    crate::compatibility_tables::consumer_modifiers::ExactModifierSupport::Supported => {}
                    crate::compatibility_tables::consumer_modifiers::ExactModifierSupport::Unsupported(
                        _,
                    ) => {}
                    crate::compatibility_tables::consumer_modifiers::ExactModifierSupport::Unknown => {}
                }
            }
            if support == FeatureSupport::Unknown {
                return Err(PlatformQueryError::UndefinedSupport {
                    platform: member.platform,
                    feature,
                });
            }

            results.push(PlatformFeatureSupport {
                platform: member.platform,
                support,
            });
        }
        Ok(results)
    }

    /// Resolves ordered source/delivery-stage support for exact network
    /// modifier consumer facts.
    ///
    /// Group queries return one pipeline result per concrete member. The query
    /// fails on unknown names or stage ambiguity instead of widening support
    /// from another syntax/product catalog. Current families are
    /// `Source`→`Mv2` (uBO MV2, Brave, Firefox), `Source`→`Dnr` (uBOL),
    /// `Source`→`WebKit` (wBlock), and `Source`→`SafariDnr` only for wBlock
    /// Safari-extension `redirect` and `removeparam`. These are static source
    /// admissions, not browser/platform execution results.
    pub fn modifier_support(
        &self,
        query: impl Into<PlatformQuery>,
        modifier: &str,
    ) -> Result<Vec<PlatformModifierSupport>, PlatformQueryError> {
        let mut results = Vec::new();
        for member in self.expand_query(&query.into())? {
            let registered = self
                .platforms
                .get(member.platform.as_str())
                .expect("expanded registry member is registered");
            results.push(
                crate::compatibility_tables::consumer_modifiers::platform_result(
                    member.platform,
                    registered.specific,
                    modifier,
                )?,
            );
        }
        Ok(results)
    }

    /// Resolves support for one concrete platform.
    pub fn concrete_support(
        &self,
        platform: impl Into<Platform>,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<FeatureSupport, PlatformQueryError> {
        let mut results = self.support(PlatformQuery::Platform(platform.into()), feature)?;
        debug_assert_eq!(results.len(), 1);
        Ok(results
            .pop()
            .expect("a concrete platform query has one result")
            .support)
    }

    /// Resolves per-platform regular-expression behavior.
    ///
    /// Group queries produce one result per distinct concrete member. Group
    /// overrides take precedence over registered custom-platform overrides,
    /// and custom definitions take precedence over their inherited built-in
    /// behavior. Availability is never overridable.
    pub fn regex_behavior(
        &self,
        query: impl Into<PlatformQuery>,
        context: RegexContext,
    ) -> Result<Vec<PlatformRegexBehavior>, PlatformQueryError> {
        self.query_regex_behavior(query, context)
    }

    /// Resolves per-platform regular-expression behavior for a query.
    pub fn query_regex_behavior(
        &self,
        query: impl Into<PlatformQuery>,
        context: RegexContext,
    ) -> Result<Vec<PlatformRegexBehavior>, PlatformQueryError> {
        let members = self.expand_query(&query.into())?;
        let mut results = Vec::with_capacity(members.len());
        for member in members {
            let registered = self
                .platforms
                .get(member.platform.as_str())
                .expect("expanded registry member is registered");
            let behavior = if registered.specific.availability().is_available() {
                member
                    .regex_overrides
                    .get(&context)
                    .or_else(|| registered.regex_overrides.get(&context))
                    .cloned()
                    .or_else(|| {
                        built_in_regex_behavior(registered.specific, context)
                            .map(|result| result.behavior().clone())
                    })
                    .ok_or_else(|| PlatformQueryError::UndefinedRegexBehavior {
                        platform: member.platform.clone(),
                        context,
                    })?
            } else {
                RegexContextBehavior::Unsupported
            };
            results.push(PlatformRegexBehavior::new(
                member.platform,
                context,
                behavior,
            ));
        }
        Ok(results)
    }

    /// Resolves regex behavior for one concrete platform.
    pub fn concrete_regex_behavior(
        &self,
        platform: impl Into<Platform>,
        context: RegexContext,
    ) -> Result<PlatformRegexBehavior, PlatformQueryError> {
        let mut results =
            self.query_regex_behavior(PlatformQuery::Platform(platform.into()), context)?;
        debug_assert_eq!(results.len(), 1);
        Ok(results
            .pop()
            .expect("a concrete platform query has one result"))
    }

    /// Returns whether one concrete platform has a presently usable feature.
    ///
    /// Deprecated support is usable. Removed, unsupported, and undefined
    /// states return `false` or a query error, respectively.
    pub fn is_supported(
        &self,
        platform: impl Into<Platform>,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<bool, PlatformQueryError> {
        Ok(self.concrete_support(platform, feature)?.is_usable())
    }

    /// Expands a pipe/negation platform expression against this registry.
    ///
    /// Positive terms add concrete members and `~term` removes members. The
    /// expression must contain at least one concrete member after expansion.
    pub fn evaluate_expression(
        &self,
        expression: &str,
    ) -> Result<Vec<Platform>, PlatformExpressionError> {
        PlatformExpressionEvaluator::evaluate(self, expression)
    }

    /// Resolves feature support for every platform selected by an expression.
    pub fn support_expression(
        &self,
        expression: &str,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<Vec<PlatformFeatureSupport>, PlatformExpressionError> {
        let feature = feature.into();
        if expression.trim().is_empty() {
            return Err(PlatformExpressionError::Empty);
        }
        let mut selected: Vec<PlatformFeatureSupport> = Vec::new();
        for raw_term in expression.split('|') {
            let raw_term = raw_term.trim();
            if raw_term.is_empty() {
                return Err(PlatformExpressionError::EmptyTerm);
            }
            let (negated, name) = raw_term
                .strip_prefix('~')
                .map_or((false, raw_term), |name| (true, name.trim()));
            if name.is_empty() {
                return Err(PlatformExpressionError::EmptyTerm);
            }
            if negated {
                let excluded = self
                    .concrete_platforms(PlatformQuery::named(name))
                    .map_err(PlatformExpressionError::Query)?;
                selected.retain(|result| !excluded.contains(&result.platform));
                continue;
            }
            let incoming = self
                .query_support(PlatformQuery::named(name), feature.clone())
                .map_err(PlatformExpressionError::Query)?;
            for result in incoming {
                if let Some(existing) = selected
                    .iter()
                    .find(|existing| existing.platform == result.platform)
                {
                    if existing.support != result.support {
                        return Err(PlatformExpressionError::ConflictingSupport {
                            platform: result.platform,
                            feature: feature.clone(),
                            previous: existing.support,
                            current: result.support,
                        });
                    }
                } else {
                    selected.push(result);
                }
            }
        }
        if selected.is_empty() {
            return Err(PlatformExpressionError::EmptyResult);
        }
        Ok(selected)
    }

    pub(super) fn from_builder(
        builder: PlatformRegistryBuilder,
    ) -> Result<Self, PlatformDefinitionError> {
        let mut claimed_names = HashMap::new();
        let mut platforms = HashMap::new();

        for specific in SpecificPlatform::KNOWN_ALL {
            let key = specific.as_str().to_owned();
            let platform = Platform::from(*specific);
            claimed_names.insert(key.clone(), "platform");
            platforms.insert(
                key,
                RegisteredPlatform {
                    value: platform,
                    specific: *specific,
                    overrides: HashMap::new(),
                    regex_overrides: HashMap::new(),
                },
            );
        }

        let mut groups = HashMap::new();
        for group in PlatformGroup::ALL {
            let key = group.as_str().to_owned();
            claimed_names.insert(key.clone(), "group");
            groups.insert(
                key,
                RegisteredGroup {
                    members: group
                        .specific_platforms()
                        .expect("built-in group expansion")
                        .into_iter()
                        .map(|specific| ExpandedGroupMember {
                            platform: Platform::from(specific),
                            overrides: HashMap::new(),
                            regex_overrides: HashMap::new(),
                        })
                        .collect(),
                },
            );
        }

        let mut raw_platforms = HashMap::new();
        for definition in builder.platforms {
            validate_platform_name(&definition.name)?;
            claim_name(&mut claimed_names, definition.name.as_ref())?;
            let overrides = compile_overrides(definition.name.as_ref(), definition.overrides)?;
            let regex_overrides =
                compile_regex_overrides(definition.name.as_ref(), definition.regex_overrides)?;
            let name = definition.name.into_string();
            raw_platforms.insert(
                name,
                RawPlatformDefinition {
                    base: definition.base,
                    overrides,
                    regex_overrides,
                },
            );
        }

        let mut raw_groups = HashMap::new();
        for definition in builder.groups {
            validate_platform_name(&definition.name)?;
            if definition.members.is_empty() {
                return Err(PlatformDefinitionError::EmptyGroup {
                    group: definition.name.to_string(),
                });
            }
            claim_name(&mut claimed_names, definition.name.as_ref())?;
            let overrides = compile_overrides(definition.name.as_ref(), definition.overrides)?;
            let regex_overrides =
                compile_regex_overrides(definition.name.as_ref(), definition.regex_overrides)?;
            reject_duplicate_direct_members(definition.name.as_ref(), &definition.members)?;
            let name = definition.name.into_string();
            raw_groups.insert(
                name,
                RawGroupDefinition {
                    members: definition.members,
                    overrides,
                    regex_overrides,
                },
            );
        }

        let custom_names: Vec<_> = raw_platforms.keys().cloned().collect();
        let mut inheritance = Vec::new();
        for name in custom_names {
            resolve_custom_platform(&name, &raw_platforms, &mut platforms, &mut inheritance)?;
        }

        let custom_group_names: Vec<_> = raw_groups.keys().cloned().collect();
        let mut group_cycle = Vec::new();
        for name in custom_group_names {
            resolve_custom_group(
                &name,
                &raw_platforms,
                &raw_groups,
                &platforms,
                &mut groups,
                &mut group_cycle,
            )?;
        }

        Ok(Self { platforms, groups })
    }

    fn expand_query(
        &self,
        query: &PlatformQuery,
    ) -> Result<Vec<ExpandedGroupMember>, PlatformQueryError> {
        match query {
            PlatformQuery::Platform(platform) => {
                let key = self.platform_key(platform)?;
                self.platforms
                    .get(&key)
                    .map(|registered| {
                        vec![ExpandedGroupMember {
                            platform: registered.value.clone(),
                            overrides: HashMap::new(),
                            regex_overrides: HashMap::new(),
                        }]
                    })
                    .ok_or(PlatformQueryError::UnknownPlatform { name: key })
            }
            PlatformQuery::Group(group) => {
                let key = self.group_key(group)?;
                self.groups
                    .get(&key)
                    .map(|group| group.members.clone())
                    .ok_or(PlatformQueryError::UnknownGroup { name: key })
            }
            PlatformQuery::Name(name) => {
                let key = self.name_query_key(name)?;
                if let Some(platform) = self.platforms.get(&key) {
                    return Ok(vec![ExpandedGroupMember {
                        platform: platform.value.clone(),
                        overrides: HashMap::new(),
                        regex_overrides: HashMap::new(),
                    }]);
                }
                self.groups
                    .get(&key)
                    .map(|group| group.members.clone())
                    .ok_or(PlatformQueryError::UnknownName { name: key })
            }
        }
    }

    fn platform_key(&self, platform: &Platform) -> Result<String, PlatformQueryError> {
        if let Some(specific) = platform.specific() {
            return Ok(specific.as_str().to_owned());
        }
        validate_query_name(platform.as_str())?;
        Ok(platform.as_str().to_owned())
    }

    fn group_key(&self, group: &PlatformGroup) -> Result<String, PlatformQueryError> {
        if let Some(generic) = group.generic() {
            return Ok(generic.as_str().to_owned());
        }
        validate_query_name(group.as_str())?;
        Ok(group.as_str().to_owned())
    }

    fn name_query_key(&self, name: &str) -> Result<String, PlatformQueryError> {
        if let Some(platform) = SpecificPlatform::from_name(name) {
            return Ok(platform.as_str().to_owned());
        }
        if let Some(group) = PlatformGroup::from_name(name) {
            return Ok(group.as_str().to_owned());
        }
        validate_query_name(name)?;
        Ok(name.to_owned())
    }
}

impl Default for PlatformRegistry {
    fn default() -> Self {
        Self::builtins()
    }
}

/// Stateless evaluator for AGTree-style platform expressions.
#[derive(Copy, Clone, Debug, Default)]
pub struct PlatformExpressionEvaluator;

impl PlatformExpressionEvaluator {
    /// Evaluates `name|group|~excluded` against an explicit registry.
    pub fn evaluate(
        registry: &PlatformRegistry,
        expression: &str,
    ) -> Result<Vec<Platform>, PlatformExpressionError> {
        if expression.trim().is_empty() {
            return Err(PlatformExpressionError::Empty);
        }
        let mut selected = Vec::new();
        for raw_term in expression.split('|') {
            let raw_term = raw_term.trim();
            if raw_term.is_empty() {
                return Err(PlatformExpressionError::EmptyTerm);
            }
            let (negated, name) = raw_term
                .strip_prefix('~')
                .map_or((false, raw_term), |name| (true, name.trim()));
            if name.is_empty() {
                return Err(PlatformExpressionError::EmptyTerm);
            }
            let members = registry
                .concrete_platforms(PlatformQuery::named(name))
                .map_err(PlatformExpressionError::Query)?;
            if negated {
                selected.retain(|platform: &Platform| !members.contains(platform));
            } else {
                for member in members {
                    if !selected.contains(&member) {
                        selected.push(member);
                    }
                }
            }
        }
        if selected.is_empty() {
            return Err(PlatformExpressionError::EmptyResult);
        }
        Ok(selected)
    }
}

/// Invalid or unresolved platform-expression diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformExpressionError {
    /// The complete expression is empty.
    Empty,
    /// One pipe-separated term is empty.
    EmptyTerm,
    /// The expression did not retain any concrete platform.
    EmptyResult,
    /// A term could not be resolved by the registry.
    Query(PlatformQueryError),
    /// Overlapping groups assign different support to one concrete platform.
    ConflictingSupport {
        /// Affected concrete platform.
        platform: Platform,
        /// Feature whose support conflicts.
        feature: SyntaxFeature,
        /// Previously selected state.
        previous: FeatureSupport,
        /// Newly selected state.
        current: FeatureSupport,
    },
}

impl fmt::Display for PlatformExpressionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("platform expression is empty"),
            Self::EmptyTerm => formatter.write_str("platform expression contains an empty term"),
            Self::EmptyResult => formatter.write_str("platform expression selects no platforms"),
            Self::Query(error) => fmt::Display::fmt(error, formatter),
            Self::ConflictingSupport {
                platform,
                feature,
                previous,
                current,
            } => write!(
                formatter,
                "platform expression assigns conflicting support to {platform} for {feature}: {previous:?} versus {current:?}"
            ),
        }
    }
}

impl std::error::Error for PlatformExpressionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Query(error) => Some(error),
            _ => None,
        }
    }
}

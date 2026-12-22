//! Validation target and permission options.

use std::sync::Arc;

use crate::compatibility_tables::{
    FeatureSupport, Platform, PlatformModifierSupport, PlatformQuery, PlatformQueryError,
    PlatformRegexBehavior, PlatformRegistry, SpecificPlatform, SyntaxFeature,
};
use crate::regex::RegexContext;

pub enum ModifierValidationScope {
    /// A network filtering modifier.
    Network,
    /// A cosmetic filtering modifier.
    Cosmetic,
}

/// Owned validation context for one concrete adblock platform.
///
/// The three trust-related fields deliberately describe separate permissions:
/// the provenance of the filter list, whether trusted scriptlet resources may
/// be loaded, and whether JSONPath mutation syntax is admitted. Safe defaults
/// select AdGuard's Chrome extension with all three permissions disabled.
#[derive(Clone, Debug)]
pub struct ValidationOptions {
    /// Concrete compatibility target.
    pub platform: SpecificPlatform,
    /// Canonical public platform identity, including custom registry names.
    pub target: Platform,
    /// Immutable custom platform and support definitions.
    pub registry: Arc<PlatformRegistry>,
    /// Whether the input comes from a trusted filter-list context.
    pub filter_list_trusted: bool,
    /// Whether the selected environment is eligible to load trusted resources.
    pub trusted_resource_eligible: bool,
    /// Whether JSONPath assignment and `v2:` mutation mode are explicitly allowed.
    pub jsonpath_assignment_allowed: bool,
}

impl ValidationOptions {
    /// Creates safe options for `platform`.
    #[must_use]
    pub fn new(platform: SpecificPlatform) -> Self {
        Self {
            platform,
            target: Platform::from(platform),
            registry: Arc::new(PlatformRegistry::builtins()),
            filter_list_trusted: false,
            trusted_resource_eligible: false,
            jsonpath_assignment_allowed: false,
        }
    }

    /// Creates safe validation options for a built-in or registered custom
    /// concrete platform.
    ///
    /// # Errors
    ///
    /// Returns a typed platform query error for an unknown custom target.
    pub fn for_platform(
        platform: impl Into<Platform>,
        registry: Arc<PlatformRegistry>,
    ) -> Result<Self, PlatformQueryError> {
        let platform = platform.into();
        let specific = registry.specific_platform(platform.clone())?;
        Ok(Self {
            platform: specific,
            target: platform,
            registry,
            filter_list_trusted: false,
            trusted_resource_eligible: false,
            jsonpath_assignment_allowed: false,
        })
    }

    /// Resolves support for one independently tagged syntax feature.
    ///
    /// # Errors
    ///
    /// Returns a typed query error when the target is unregistered or support
    /// was not defined.
    pub fn support(
        &self,
        feature: impl Into<SyntaxFeature>,
    ) -> Result<FeatureSupport, PlatformQueryError> {
        self.registry.concrete_support(self.target.clone(), feature)
    }

    /// Resolves the selected target's behavior for one regex-bearing context.
    ///
    /// # Errors
    ///
    /// Returns a typed query error when the target is unregistered or no
    /// explicit behavior was catalogued for the context.
    pub fn regex_behavior(
        &self,
        context: RegexContext,
    ) -> Result<PlatformRegexBehavior, PlatformQueryError> {
        self.registry
            .concrete_regex_behavior(self.target.clone(), context)
    }

    /// Resolves exact source/delivery-stage support for a network modifier.
    ///
    /// # Errors
    ///
    /// Returns a typed query error for an unknown target, unknown spelling, or
    /// ambiguous exact consumer rows.
    pub fn modifier_support(
        &self,
        modifier: &str,
    ) -> Result<PlatformModifierSupport, PlatformQueryError> {
        self.registry
            .modifier_support(PlatformQuery::Platform(self.target.clone()), modifier)?
            .pop()
            .ok_or_else(|| PlatformQueryError::UnknownPlatform {
                name: self.target.as_str().to_owned(),
            })
    }

    /// Sets the trusted filter-list context flag.
    #[must_use]
    pub fn with_filter_list_trusted(mut self, trusted: bool) -> Self {
        self.filter_list_trusted = trusted;
        self
    }

    /// Sets trusted-resource eligibility.
    #[must_use]
    pub fn with_trusted_resource_eligible(mut self, eligible: bool) -> Self {
        self.trusted_resource_eligible = eligible;
        self
    }

    /// Sets explicit JSONPath assignment permission.
    #[must_use]
    pub fn with_jsonpath_assignment_allowed(mut self, allowed: bool) -> Self {
        self.jsonpath_assignment_allowed = allowed;
        self
    }
}

impl PartialEq for ValidationOptions {
    fn eq(&self, other: &Self) -> bool {
        self.platform == other.platform
            && self.target == other.target
            && self.filter_list_trusted == other.filter_list_trusted
            && self.trusted_resource_eligible == other.trusted_resource_eligible
            && self.jsonpath_assignment_allowed == other.jsonpath_assignment_allowed
            && self.registry == other.registry
    }
}

impl Eq for ValidationOptions {}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self::new(SpecificPlatform::AdgExtChrome)
    }
}

//! Dependency-free extended-CSS evaluation through host-owned capabilities.
//!
//! Evaluation produces bounded action and observation plans; it never embeds a
//! DOM, selector engine, browser, WebKit, Gecko, or Chromium runtime. A host
//! that executes a returned plan remains responsible for actual mutation and
//! platform behavior.

mod evaluator;
mod others;
mod values;

use std::error::Error;
use std::fmt;

use crate::compatibility_tables::{
    ExtendedCssRuntimeNeed, SpecificPlatform, extended_css_platform_dialect,
};
use crate::nodes::{ExtendedCssAction, ExtendedCssRule, SelectorList, SourceSpan};

pub use evaluator::evaluate_extended_css_rule;

/// Machine-readable runtime failure for one extended-CSS evaluation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtendedCssRuntimeErrorKind {
    /// The structured AST cannot be evaluated consistently.
    InvalidModel,
    /// The host does not advertise or implement a required capability.
    UnsupportedCapability,
    /// A runtime work budget was exhausted.
    CapacityExceeded,
    /// The host adapter rejected a query or value.
    HostError,
}

/// A typed failure from extended-CSS evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssRuntimeError {
    kind: ExtendedCssRuntimeErrorKind,
    message: String,
    span: Option<SourceSpan>,
    capability: Option<ExtendedCssRuntimeNeed>,
}

impl ExtendedCssRuntimeError {
    /// Creates a runtime failure without a source span or capability.
    #[must_use]
    pub fn new(kind: ExtendedCssRuntimeErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
            capability: None,
        }
    }

    /// Creates a host-originated query failure.
    #[must_use]
    pub fn host(message: impl Into<String>) -> Self {
        Self::new(ExtendedCssRuntimeErrorKind::HostError, message)
    }

    /// Creates a missing-host-capability failure.
    #[must_use]
    pub fn unsupported(capability: ExtendedCssRuntimeNeed, message: impl Into<String>) -> Self {
        let mut error = Self::new(ExtendedCssRuntimeErrorKind::UnsupportedCapability, message);
        error.capability = Some(capability);
        error
    }

    /// Associates a narrow source range.
    #[must_use]
    pub const fn with_span(mut self, span: SourceSpan) -> Self {
        self.span = Some(span);
        self
    }

    /// Returns the failure classification.
    #[must_use]
    pub const fn kind(&self) -> ExtendedCssRuntimeErrorKind {
        self.kind
    }

    /// Returns the diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the narrow source range, when retained.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    /// Returns the missing host capability, when applicable.
    #[must_use]
    pub const fn capability(&self) -> Option<ExtendedCssRuntimeNeed> {
        self.capability
    }
}

impl fmt::Display for ExtendedCssRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(span) = self.span {
            write!(
                formatter,
                "{} (bytes {}..{})",
                self.message,
                span.start(),
                span.end()
            )
        } else {
            formatter.write_str(&self.message)
        }
    }
}

impl Error for ExtendedCssRuntimeError {}

/// Immutable set of host operations advertised for one evaluation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExtendedCssRuntimeCapabilities(u16);

impl ExtendedCssRuntimeCapabilities {
    /// No optional host capability is advertised.
    pub const NONE: Self = Self(0);
    /// Every admitted host capability is advertised.
    pub const ALL: Self = Self((1 << 10) - 1);

    /// Adds one host capability.
    #[must_use]
    pub const fn with(mut self, need: ExtendedCssRuntimeNeed) -> Self {
        self.0 |= 1 << need_bit(need);
        self
    }

    /// Returns whether `need` is advertised.
    #[must_use]
    pub const fn supports(self, need: ExtendedCssRuntimeNeed) -> bool {
        self.0 & (1 << need_bit(need)) != 0
    }
}

const fn need_bit(need: ExtendedCssRuntimeNeed) -> u16 {
    match need {
        ExtendedCssRuntimeNeed::Dom => 0,
        ExtendedCssRuntimeNeed::Text => 1,
        ExtendedCssRuntimeNeed::Attribute => 2,
        ExtendedCssRuntimeNeed::Property => 3,
        ExtendedCssRuntimeNeed::ComputedCss => 4,
        ExtendedCssRuntimeNeed::MediaQuery => 5,
        ExtendedCssRuntimeNeed::DocumentPath => 6,
        ExtendedCssRuntimeNeed::XPath => 7,
        ExtendedCssRuntimeNeed::ShadowRoot => 8,
        ExtendedCssRuntimeNeed::MutationObservation => 9,
    }
}

/// Hard work bounds for one runtime evaluation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssRuntimeOptions {
    /// Maximum live candidates retained in one selector branch.
    pub max_candidates: usize,
    /// Maximum evaluated selector/operator/action operations.
    pub max_operations: usize,
    /// Maximum planned action targets across all branches.
    pub max_action_targets: usize,
    /// Maximum nested selector-evaluation depth.
    pub max_depth: usize,
    /// Optional concrete product profile overriding the rule's dialect default.
    pub profile: Option<ExtendedCssRuntimeProfile>,
}

impl Default for ExtendedCssRuntimeOptions {
    fn default() -> Self {
        Self {
            max_candidates: 65_536,
            max_operations: 262_144,
            max_action_targets: 65_536,
            max_depth: 32,
            profile: None,
        }
    }
}

impl ExtendedCssRuntimeOptions {
    /// Returns bounded runtime options for one concrete built-in target.
    ///
    /// The selected target profile is explicit, so uBlock Origin MV2 and
    /// uBlock Origin Lite do not inherit runtime behavior from syntax alone.
    #[must_use]
    pub fn for_platform(platform: SpecificPlatform) -> Self {
        Self {
            profile: Some(ExtendedCssRuntimeProfile::for_platform(platform)),
            ..Self::default()
        }
    }
}

/// Selector-list predicate semantics for one procedural runtime product.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtendedCssBranchMode {
    /// One selector-list branch must match.
    Any,
    /// Every selector-list branch must match.
    All,
}

/// Concrete runtime differences that are not representable in source syntax.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExtendedCssRuntimeProfile {
    /// Product identity used for runtime behavior.
    pub product: crate::nodes::ExtendedCssDialect,
    /// `has()`/conditional selector-list branch behavior.
    pub branch_mode: ExtendedCssBranchMode,
    /// Whether `others()` is admitted.
    pub supports_others: bool,
    /// Whether `content()` is admitted.
    pub supports_content: bool,
    /// Whether attribute observation plans are admitted.
    pub supports_watch: bool,
    /// Whether this concrete delivery lane has an extension runtime.
    pub runtime_available: bool,
}

impl ExtendedCssRuntimeProfile {
    /// Resolves runtime behavior for one concrete built-in target.
    #[must_use]
    pub const fn for_platform(platform: SpecificPlatform) -> Self {
        if platform.is_wblock_content_blocker() {
            Self::wblock_content_blocker()
        } else if platform.is_ublock_origin_lite() {
            Self::ublock_lite()
        } else {
            Self::for_dialect(extended_css_platform_dialect(platform))
        }
    }

    /// Resolves default runtime behavior for a typed dialect.
    #[must_use]
    pub const fn for_dialect(dialect: crate::nodes::ExtendedCssDialect) -> Self {
        match dialect {
            crate::nodes::ExtendedCssDialect::AdGuard => Self {
                product: dialect,
                branch_mode: ExtendedCssBranchMode::All,
                supports_others: false,
                supports_content: false,
                supports_watch: false,
                runtime_available: true,
            },
            crate::nodes::ExtendedCssDialect::UBlockOrigin => Self {
                product: dialect,
                branch_mode: ExtendedCssBranchMode::Any,
                supports_others: true,
                supports_content: true,
                supports_watch: true,
                runtime_available: true,
            },
            crate::nodes::ExtendedCssDialect::AdblockPlus => Self {
                product: dialect,
                branch_mode: ExtendedCssBranchMode::Any,
                supports_others: false,
                supports_content: false,
                supports_watch: false,
                runtime_available: true,
            },
            crate::nodes::ExtendedCssDialect::Brave => Self {
                product: dialect,
                branch_mode: ExtendedCssBranchMode::Any,
                supports_others: false,
                supports_content: false,
                supports_watch: false,
                runtime_available: true,
            },
            crate::nodes::ExtendedCssDialect::WBlock => Self {
                product: dialect,
                branch_mode: ExtendedCssBranchMode::Any,
                supports_others: true,
                supports_content: false,
                supports_watch: true,
                runtime_available: true,
            },
            crate::nodes::ExtendedCssDialect::Safari | crate::nodes::ExtendedCssDialect::Common => {
                Self {
                    product: dialect,
                    branch_mode: ExtendedCssBranchMode::Any,
                    supports_others: false,
                    supports_content: false,
                    supports_watch: false,
                    runtime_available: true,
                }
            }
        }
    }

    /// Returns the admitted uBOL profile, whose runtime omits `content()`.
    #[must_use]
    pub const fn ublock_lite() -> Self {
        Self {
            product: crate::nodes::ExtendedCssDialect::UBlockOrigin,
            branch_mode: ExtendedCssBranchMode::Any,
            supports_others: true,
            supports_content: false,
            supports_watch: true,
            runtime_available: true,
        }
    }

    /// Returns the explicit no-runtime profile for wBlock native WebKit.
    #[must_use]
    pub const fn wblock_content_blocker() -> Self {
        Self {
            product: crate::nodes::ExtendedCssDialect::WBlock,
            branch_mode: ExtendedCssBranchMode::Any,
            supports_others: false,
            supports_content: false,
            supports_watch: false,
            runtime_available: false,
        }
    }
}

/// Host DOM boundary used by the dependency-free evaluator.
///
/// Native selector syntax remains host-owned. The adapter must implement the
/// selected operations consistently for stable node handles. Runtime methods
/// never mutate the document; mutation is represented by returned action plans.
pub trait ExtendedCssDomAdapter {
    /// Stable, copyable node identity supplied by the host.
    type Node: Copy + Eq + fmt::Debug;

    /// Returns explicitly advertised host capabilities.
    fn capabilities(&self) -> ExtendedCssRuntimeCapabilities;

    /// Returns every node under an optional scoped root.
    fn all_nodes(
        &self,
        scope: Option<Self::Node>,
    ) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError>;

    /// Selects native CSS candidates beneath an optional scoped root.
    fn query_selector_all(
        &self,
        scope: Option<Self::Node>,
        selector: &SelectorList,
    ) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError>;

    /// Returns whether `node` itself matches a native selector segment.
    fn matches_selector(
        &self,
        node: Self::Node,
        selector: &SelectorList,
    ) -> Result<bool, ExtendedCssRuntimeError>;

    /// Returns semantic text content for one node.
    fn text_content(&self, node: Self::Node) -> Result<String, ExtendedCssRuntimeError>;

    /// Returns JavaScript-like regular-expression matching for a host string.
    fn matches_regex(
        &self,
        pattern: &str,
        flags: &str,
        subject: &str,
    ) -> Result<bool, ExtendedCssRuntimeError>;

    /// Returns sorted attribute names.
    fn attribute_names(&self, node: Self::Node) -> Result<Vec<String>, ExtendedCssRuntimeError> {
        let _ = node;
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::Attribute,
            "host attribute-name access is unavailable",
        ))
    }

    /// Returns an attribute value, or `None` when absent.
    fn attribute_value(
        &self,
        node: Self::Node,
        name: &str,
    ) -> Result<Option<String>, ExtendedCssRuntimeError> {
        let _ = (node, name);
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::Attribute,
            "host attribute-value access is unavailable",
        ))
    }

    /// Returns a stringified property path value, or `None` when absent.
    fn property_value(
        &self,
        node: Self::Node,
        path: &str,
    ) -> Result<Option<String>, ExtendedCssRuntimeError> {
        let _ = (node, path);
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::Property,
            "host property access is unavailable",
        ))
    }

    /// Returns a computed style value for an optional pseudo-element.
    fn computed_style(
        &self,
        node: Self::Node,
        property: &str,
        pseudo_element: Option<&str>,
    ) -> Result<Option<String>, ExtendedCssRuntimeError> {
        let _ = (node, property, pseudo_element);
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::ComputedCss,
            "host computed-style access is unavailable",
        ))
    }

    /// Returns a serialized declaration block used by stylesheet-pattern
    /// selectors, or `None` when the candidate has no applicable block.
    fn computed_style_declaration_block(
        &self,
        node: Self::Node,
    ) -> Result<Option<String>, ExtendedCssRuntimeError> {
        let _ = node;
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::ComputedCss,
            "host computed-style declaration access is unavailable",
        ))
    }

    /// Returns nearest-to-farthest ancestors, excluding `node`.
    fn ancestors(&self, node: Self::Node) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        let _ = node;
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::Dom,
            "host ancestor traversal is unavailable",
        ))
    }

    /// Returns visual siblings other than the supplied node in
    /// previous-nearest-first, then next-nearest-first order. Non-visual
    /// elements such as `script` and `style` must be omitted.
    ///
    /// This ordering is used to retain deterministic `others()` output.
    fn sibling_nodes(&self, node: Self::Node) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        let _ = node;
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::Dom,
            "host sibling traversal is unavailable",
        ))
    }

    /// Returns whether `node` is a retained traversal boundary for `others()`.
    ///
    /// The evaluator does not emit or traverse through a boundary. Browser
    /// adapters should report the document's `body` and `head` roots.
    fn is_others_traversal_boundary(
        &self,
        node: Self::Node,
    ) -> Result<bool, ExtendedCssRuntimeError> {
        let _ = node;
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::Dom,
            "host others() traversal-boundary access is unavailable",
        ))
    }

    /// Evaluates an XPath relative to one node.
    fn xpath(
        &self,
        node: Self::Node,
        expression: &str,
    ) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        let _ = (node, expression);
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::XPath,
            "host XPath evaluation is unavailable",
        ))
    }

    /// Returns content-root nodes, such as template contents.
    fn content_roots(&self, node: Self::Node) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        let _ = node;
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::Dom,
            "host content-root traversal is unavailable",
        ))
    }

    /// Returns shadow-root nodes hosted by one candidate.
    fn shadow_roots(&self, node: Self::Node) -> Result<Vec<Self::Node>, ExtendedCssRuntimeError> {
        let _ = node;
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::ShadowRoot,
            "host shadow-root traversal is unavailable",
        ))
    }

    /// Returns whether a media query is currently active.
    fn media_query_matches(&self, query: &str) -> Result<bool, ExtendedCssRuntimeError> {
        let _ = query;
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::MediaQuery,
            "host media-query evaluation is unavailable",
        ))
    }

    /// Returns the host's serialized current document path and query.
    ///
    /// For browser URL compatibility, non-ASCII path and query characters
    /// should be percent-encoded as they are by the URL standard.
    fn document_path(&self) -> Result<String, ExtendedCssRuntimeError> {
        Err(ExtendedCssRuntimeError::unsupported(
            ExtendedCssRuntimeNeed::DocumentPath,
            "host document-path access is unavailable",
        ))
    }
}

/// Explicit action application boundary for hosts that opt into mutation.
pub trait ExtendedCssActionAdapter: ExtendedCssDomAdapter {
    /// Applies one planned action to one stable host node.
    ///
    /// Implementations own transaction/rollback semantics.
    fn apply_action(
        &mut self,
        node: Self::Node,
        action: &ExtendedCssAction,
    ) -> Result<(), ExtendedCssRuntimeError>;
}

/// One explicit mutation/style action and its planned target nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssActionPlan<N> {
    /// Semantic action selected by the rule.
    pub action: ExtendedCssAction,
    /// Stable host nodes targeted by the action.
    pub nodes: Vec<N>,
}

/// One explicit attribute-observation plan produced by `watch-attr`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssObservationPlan<N> {
    /// Original watch operator.
    pub operator: crate::nodes::ExtendedCssOperator,
    /// Stable nodes to observe.
    pub nodes: Vec<N>,
    /// Attribute names, or an empty list for all attributes.
    pub attributes: Vec<String>,
}

/// Bounded result of evaluating a structured extended-CSS rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCssRuntimeResult<N> {
    /// Ordered union of matched nodes after all selector branches.
    pub matches: Vec<N>,
    /// Ordered action plans; the evaluator itself never mutates the host.
    pub actions: Vec<ExtendedCssActionPlan<N>>,
    /// Ordered host observation plans.
    pub observations: Vec<ExtendedCssObservationPlan<N>>,
    /// Number of host/evaluation operations performed.
    pub operations: usize,
}

/// Dependency-free evaluator for structured extended-CSS values.
#[derive(Copy, Clone, Debug, Default)]
pub struct ExtendedCssRuntime;

impl ExtendedCssRuntime {
    /// Evaluates one rule through an explicitly supplied host adapter.
    ///
    /// # Errors
    ///
    /// Returns a typed error for invalid model shape, missing capability,
    /// exhausted work limits, or host query failure.
    pub fn evaluate<A: ExtendedCssDomAdapter>(
        &self,
        rule: &ExtendedCssRule,
        adapter: &A,
        options: &ExtendedCssRuntimeOptions,
    ) -> Result<ExtendedCssRuntimeResult<A::Node>, ExtendedCssRuntimeError> {
        evaluate_extended_css_rule(rule, adapter, options)
    }

    /// Applies previously planned actions through an explicit mutable host.
    ///
    /// Application is not transactional: an earlier host mutation may remain
    /// if a later node or action fails.
    ///
    /// # Errors
    ///
    /// Returns a typed capacity or host error after the first failed action.
    pub fn apply_actions<A: ExtendedCssActionAdapter>(
        &self,
        adapter: &mut A,
        plans: &[ExtendedCssActionPlan<A::Node>],
        options: &ExtendedCssRuntimeOptions,
    ) -> Result<usize, ExtendedCssRuntimeError> {
        let targets = plans.iter().try_fold(0_usize, |total, plan| {
            total.checked_add(plan.nodes.len()).ok_or_else(|| {
                ExtendedCssRuntimeError::new(
                    ExtendedCssRuntimeErrorKind::CapacityExceeded,
                    "runtime action-target count overflowed",
                )
            })
        })?;
        if targets > options.max_action_targets {
            return Err(ExtendedCssRuntimeError::new(
                ExtendedCssRuntimeErrorKind::CapacityExceeded,
                "runtime action-target limit exceeded",
            ));
        }
        let mut applied = 0;
        for plan in plans {
            for node in &plan.nodes {
                adapter.apply_action(*node, &plan.action)?;
                applied += 1;
            }
        }
        Ok(applied)
    }
}

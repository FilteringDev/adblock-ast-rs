//! Typed host-owned delivery plans for behavior that cannot be serialized as
//! another filter-list dialect.
//!
//! These values describe trusted host actions; they do not contain filter text
//! conversions, execute JavaScript, install browser rules, or invoke a browser.
//! A host may inspect and apply an owned plan through its own runtime boundary.

mod safari;
mod wblock;

use std::fmt;

use crate::nodes::SourceSpan;

pub use safari::{
    MAX_SAFARI_AFFINITY_DEPTH, MAX_SAFARI_PLAN_RULES, SafariAffinityScope, SafariContentBlocker,
    SafariFilterListPlan, SafariFilterListRulePlan, SafariListPlanOptions, SafariRuleLane,
    plan_safari_filter_list,
};
pub use wblock::{WblockRawJavaScriptHandoff, plan_wblock_raw_javascript};

/// The typed failure category returned while constructing a runtime handoff.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RuntimeHandoffErrorKind {
    /// One planner option or platform/configuration pair is invalid.
    InvalidConfiguration,
    /// The selected platform cannot receive this handoff.
    UnsupportedPlatform,
    /// The source AST shape is not admitted by this handoff.
    UnsupportedRule,
    /// Input still contains preprocessor state that the host must resolve.
    UnresolvedPreprocessorState,
    /// The host has not granted the required provenance permission.
    TrustRequired,
    /// The input or retained state exceeds a documented planner bound.
    CapacityExceeded,
}

/// A span-bearing failure while constructing a host-owned runtime handoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeHandoffError {
    kind: RuntimeHandoffErrorKind,
    message: String,
    span: Option<SourceSpan>,
}

impl RuntimeHandoffError {
    /// Creates an error without a source range.
    #[must_use]
    pub fn new(kind: RuntimeHandoffErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            span: None,
        }
    }

    /// Creates an error attached to a source range.
    #[must_use]
    pub fn at(kind: RuntimeHandoffErrorKind, message: impl Into<String>, span: SourceSpan) -> Self {
        Self {
            kind,
            message: message.into(),
            span: Some(span),
        }
    }

    /// Returns the error category.
    #[must_use]
    pub const fn kind(&self) -> RuntimeHandoffErrorKind {
        self.kind
    }

    /// Returns the diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the retained source range, when one was available.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }
}

impl fmt::Display for RuntimeHandoffError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for RuntimeHandoffError {}

pub(crate) fn error_at(
    kind: RuntimeHandoffErrorKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) -> RuntimeHandoffError {
    let message = message.into();
    match span {
        Some(span) => RuntimeHandoffError::at(kind, message, span),
        None => RuntimeHandoffError::new(kind, message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_handoff_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RuntimeHandoffError>();
        assert_send_sync::<WblockRawJavaScriptHandoff>();
        assert_send_sync::<SafariFilterListPlan>();
        assert_send_sync::<SafariFilterListRulePlan>();
        assert_send_sync::<SafariListPlanOptions>();
    }
}

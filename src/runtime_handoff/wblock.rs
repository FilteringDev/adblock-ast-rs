use std::sync::Arc;

use crate::compatibility_tables::{Platform, SpecificPlatform};
use crate::converter::ConversionOptions;
use crate::errors::ValidationErrorKind;
use crate::nodes::{CosmeticRule, DomainList, Rule, Value};
use crate::validator::{ValidationOptions, validate_rule};

use super::{RuntimeHandoffError, RuntimeHandoffErrorKind, error_at};

/// An owned, host-executable wBlock raw JavaScript delivery value.
///
/// This is intentionally not filter syntax. The exact semantic body, domains,
/// exception state, and complete source rule are retained for a wBlock Safari
/// extension host to inspect and deliver through its JavaScript runtime. The
/// crate does not execute the body or contact Safari/WebKit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WblockRawJavaScriptHandoff {
    /// Concrete wBlock Safari-extension delivery target.
    pub target: SpecificPlatform,
    /// Canonical platform identity, including a registered custom alias.
    pub target_platform: Platform,
    /// Exact semantic JavaScript body with retained lexical/source facts.
    pub body: Value<String>,
    /// Exact semantic cosmetic-domain scope.
    pub domains: DomainList,
    /// Whether the source rule is a JavaScript injection exception.
    pub exception: bool,
    /// Complete owned source AST retained for host provenance and debugging.
    pub source_rule: Rule,
}

impl WblockRawJavaScriptHandoff {
    /// Returns the complete source rule retained for this handoff.
    #[must_use]
    pub const fn source_rule(&self) -> &Rule {
        &self.source_rule
    }

    /// Returns the exact semantic JavaScript body.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body.value
    }
}

/// Produces the admitted wBlock host-runtime handoff for raw `#%#` JavaScript.
///
/// Only the four wBlock Safari-extension targets are accepted. Native wBlock
/// content blockers remain unsupported. A non-exception rule follows wBlock's
/// committed `ListInput.trusted` provenance check and therefore requires only
/// `filter_list_trusted`; `trusted_resource_eligible` is not broadened into raw
/// JavaScript eligibility. Exceptions are non-executing under the existing
/// validator contract and carry their source exception state.
///
/// No uBlock, AdGuard, or other filter text is generated, and the JavaScript is
/// not parsed or executed.
///
/// # Errors
///
/// Returns a typed error for an invalid target/configuration, an unsupported
/// source rule, missing list trust, or failed source validation.
pub fn plan_wblock_raw_javascript(
    rule: &Rule,
    options: &ConversionOptions,
) -> Result<WblockRawJavaScriptHandoff, RuntimeHandoffError> {
    if !is_wblock_safari_extension(options.target) {
        return Err(error_at(
            RuntimeHandoffErrorKind::UnsupportedPlatform,
            format!(
                "raw JavaScript host handoff is available only for wBlock Safari-extension targets, not {}",
                options.platform
            ),
            rule.span(),
        ));
    }
    let Rule::Cosmetic(CosmeticRule::JsInjection(js)) = rule else {
        return Err(error_at(
            RuntimeHandoffErrorKind::UnsupportedRule,
            "wBlock raw JavaScript handoff requires a parsed JavaScript-injection rule",
            rule.span(),
        ));
    };

    let validation_options = ValidationOptions {
        platform: options.target,
        target: options.platform.clone(),
        registry: Arc::clone(&options.registry),
        filter_list_trusted: options.filter_list_trusted,
        trusted_resource_eligible: options.trusted_resource_eligible,
        jsonpath_assignment_allowed: options.jsonpath_assignment_allowed,
    };
    let validation = validate_rule(rule, &validation_options);
    if let Some(error) = validation.errors.first() {
        let kind = match error.kind() {
            ValidationErrorKind::InvalidConfiguration => {
                RuntimeHandoffErrorKind::InvalidConfiguration
            }
            ValidationErrorKind::TrustRequired => RuntimeHandoffErrorKind::TrustRequired,
            ValidationErrorKind::UnsupportedPlatform => {
                RuntimeHandoffErrorKind::UnsupportedPlatform
            }
            _ => RuntimeHandoffErrorKind::UnsupportedRule,
        };
        return Err(error_at(
            kind,
            error.to_string(),
            error.span().or(rule.span()),
        ));
    }

    Ok(WblockRawJavaScriptHandoff {
        target: options.target,
        target_platform: options.platform.clone(),
        body: js.body.clone(),
        domains: js.domains.clone(),
        exception: js.exception,
        source_rule: rule.clone(),
    })
}

const fn is_wblock_safari_extension(target: SpecificPlatform) -> bool {
    matches!(
        target,
        SpecificPlatform::WblockExtSafariMacos
            | SpecificPlatform::WblockExtSafariIos
            | SpecificPlatform::WblockExtSafariIpados
            | SpecificPlatform::WblockExtSafariVisionos
    )
}

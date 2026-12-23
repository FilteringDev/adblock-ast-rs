//! Dependency-free, non-evaluating regular-expression classification.
//!
//! This module recognizes regular-expression envelopes in narrowly defined
//! adblock syntax contexts, preserves half-open UTF-8 byte spans, and compares
//! observed syntax with an explicitly supplied [`crate::regex::RegexProfile`].
//! It does not compile or execute a pattern. Profile descriptors are owned by
//! [`crate::regex`] and re-exported here for backward compatibility.
//!
//! All returned offsets are relative to the complete input passed to
//! [`analyze_regex`]. Diagnostics and capabilities are deterministic: records
//! are ordered by source range and then by detection order.

mod alternations;
mod class_escape;
mod extraction;
mod groups;
mod model;
mod quantifiers;
mod scanner;
mod shared;

#[cfg(test)]
mod tests;

use std::borrow::Borrow;

pub use crate::regex::{
    CapabilitySupport, RegexBraceQuantifierPolicy, RegexCapability, RegexContext, RegexDialect,
    RegexDuplicateGroupPolicy, RegexEscapePolicy, RegexProfile, RegexWordBoundaryPolicy,
};
pub use model::{
    RegexAnalysis, RegexCapabilityUse, RegexExtraction, RegexIssue, RegexIssueKind,
    RegexIssueSeverity, RegexLiteral, RegexLiteralKind, RegexNamedGroup, RegexNamedGroupStyle,
    RegexQuantifier, RegexQuantifierKind, RegexSpan,
};

pub(crate) use crate::regex::is_committed_network_regex;
pub(crate) use extraction::{
    ProceduralRegexArgument, procedural_action_arguments, procedural_regex_arguments,
};

use extraction::extract_literal;
use scanner::Scanner;

/// Classifies a possible regex in `input` without compiling or executing it.
///
/// The analyzer applies extraction rules only for the selected `context`.
/// Plain text, URLs, and ordinary paths are not scanned globally for slashes.
/// `profile` may be borrowed or passed by value. Every returned offset is a
/// half-open byte range relative to the complete `input`.
///
/// Structural syntax diagnostics are kept separate from profile support
/// diagnostics. Opaque profiles still report incomplete envelopes, but never
/// scan body features or emit unsupported-feature claims.
#[must_use]
pub fn analyze_regex(
    input: &str,
    context: RegexContext,
    profile: impl Borrow<RegexProfile>,
) -> RegexAnalysis {
    let profile = profile.borrow();
    let Some(literal) = extract_literal(input, context, profile.dialect()) else {
        return RegexAnalysis {
            context,
            dialect: profile.dialect(),
            extraction: RegexExtraction::NotRegex,
            issues: Vec::new(),
            capabilities: Vec::new(),
            quantifiers: Vec::new(),
            named_groups: Vec::new(),
        };
    };

    if profile.is_opaque() {
        let mut issues = Vec::new();
        if !literal.is_complete() {
            issues.push(RegexIssue {
                kind: RegexIssueKind::InvalidEnvelope,
                severity: RegexIssueSeverity::Error,
                span: literal.opening_delimiter_span(),
                message: if literal.kind() == RegexLiteralKind::Substitution {
                    "substitution literal is missing a required closing delimiter"
                } else {
                    "regex literal is missing its closing delimiter"
                }
                .to_owned(),
                capability: None,
                support: None,
            });
        }
        issues.push(RegexIssue {
            kind: RegexIssueKind::OpaqueRegex,
            severity: RegexIssueSeverity::Warning,
            span: literal.span(),
            message: "regex literal cannot be verified by an opaque profile".to_owned(),
            capability: None,
            support: Some(CapabilitySupport::Unknown),
        });
        return RegexAnalysis {
            context,
            dialect: profile.dialect(),
            extraction: RegexExtraction::Opaque(literal.clone()),
            issues,
            capabilities: Vec::new(),
            quantifiers: Vec::new(),
            named_groups: Vec::new(),
        };
    }

    let mut scanner = Scanner::new(input, profile, &literal);
    if !literal.is_complete() {
        scanner.structural_issue(
            RegexIssueKind::InvalidEnvelope,
            literal.opening_delimiter_span(),
            if literal.kind() == RegexLiteralKind::Substitution {
                "substitution literal is missing a required closing delimiter"
            } else {
                "regex literal is missing its closing delimiter"
            },
        );
    }
    scanner.validate_flags(literal.flags_span());
    scanner.scan_pattern();
    if let Some(replacement) = literal.replacement_span() {
        scanner.scan_replacement(replacement);
    }
    scanner.finish(context, profile.dialect())
}

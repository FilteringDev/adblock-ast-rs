//! Public JSONPath dialect and state analysis.

use crate::compatibility_tables::{ArgumentRole, JsonPathDialect};
use crate::nodes::SourceSpan;

use super::parser::valid_json;
use super::path::{
    analyze_adguard_jsonpath, analyze_legacy, analyze_simple_path, analyze_ubo_v2,
    bracket_content_has, split_mutation,
};

/// Explicit AdGuard syntax mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JsonPathMode {
    /// Choose a syntax family from verified expression-leading markers.
    Auto,
    /// Interpret the expression using AdGuard's legacy property-path syntax.
    Legacy,
    /// Interpret the expression using AdGuard's JSONPath syntax.
    JsonPath,
}

impl JsonPathMode {
    /// Parses an AdGuard scriptlet mode token using its documented
    /// case-insensitive, whitespace-trimmed semantics.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "legacy" => Some(Self::Legacy),
            "jsonpath" => Some(Self::JsonPath),
            _ => None,
        }
    }
}

/// The syntax family selected by analysis.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JsonPathSyntax {
    /// AdGuard's legacy dotted property path.
    AdGuardLegacy,
    /// AdGuard's JSONPath-compatible parser.
    AdGuardJsonPath,
    /// uBlock Origin's legacy path parser without `v2:`.
    UBlockOriginLegacy,
    /// uBlock Origin's bounded `v2:` JSONPath parser.
    UBlockOriginV2,
    /// Adblock Plus raw prune-path syntax, analyzed conservatively.
    AdblockPlusRaw,
}

/// Mutation semantics detected independently from selector syntax.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JsonPathOperation {
    /// No recognized mutation suffix.
    Prune,
    /// A top-level `=` assignment.
    Assignment,
    /// A top-level `+=` append assignment.
    Append,
    /// The argument role is not a JSONPath-bearing position.
    None,
}

/// Four-state diagnostic outcome.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JsonPathAnalysisState {
    /// The verified subset was syntactically supported.
    Supported,
    /// The construct is recognizable for the dialect but not implemented here.
    RecognizedUnsupported,
    /// The expression is malformed for the selected dialect.
    Malformed,
    /// The supplied argument role cannot carry JSONPath syntax.
    NotJsonPath,
}

/// Owned JSONPath classification with the exact source expression and span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonPathAnalysis {
    expression: String,
    span: Option<SourceSpan>,
    state: JsonPathAnalysisState,
    syntax: Option<JsonPathSyntax>,
    operation: JsonPathOperation,
    diagnostic: Option<String>,
    requires_assignment_permission: bool,
}

impl JsonPathAnalysis {
    /// Returns the exact decoded expression supplied to the analyzer.
    #[must_use]
    pub fn expression(&self) -> &str {
        &self.expression
    }

    /// Returns the original AST argument span.
    #[must_use]
    pub const fn span(&self) -> Option<SourceSpan> {
        self.span
    }

    /// Returns the four-state classification.
    #[must_use]
    pub const fn state(&self) -> JsonPathAnalysisState {
        self.state
    }

    /// Returns the selected syntax family when this is a JSONPath argument.
    #[must_use]
    pub const fn syntax(&self) -> Option<JsonPathSyntax> {
        self.syntax
    }

    /// Returns the independently classified operation.
    #[must_use]
    pub const fn operation(&self) -> JsonPathOperation {
        self.operation
    }

    /// Returns malformed or unsupported construct detail.
    #[must_use]
    pub fn diagnostic(&self) -> Option<&str> {
        self.diagnostic.as_deref()
    }

    /// Whether trust-gated assignment permission is required.
    ///
    /// uBlock `v2:` mode is conservative trust-gated even when its current
    /// expression only prunes.
    #[must_use]
    pub const fn requires_assignment_permission(&self) -> bool {
        self.requires_assignment_permission
    }
}

/// Analyzes a metadata-designated JSONPath argument in automatic mode.
#[must_use]
pub fn analyze_jsonpath(
    expression: &str,
    span: Option<SourceSpan>,
    dialect: JsonPathDialect,
    role: ArgumentRole,
) -> JsonPathAnalysis {
    analyze_jsonpath_with_mode(expression, span, dialect, role, JsonPathMode::Auto)
}

/// Analyzes a metadata-designated argument with an explicit AdGuard mode.
///
/// `Legacy` and `JsonPath` are meaningful only for AdGuard. They are retained
/// as explicit input rather than inferred from a changed or stripped argument.
#[must_use]
pub fn analyze_jsonpath_with_mode(
    expression: &str,
    span: Option<SourceSpan>,
    dialect: JsonPathDialect,
    role: ArgumentRole,
    mode: JsonPathMode,
) -> JsonPathAnalysis {
    if !matches!(role, ArgumentRole::JsonPath | ArgumentRole::JsonPathNeedle) {
        return JsonPathAnalysis {
            expression: expression.to_owned(),
            span,
            state: JsonPathAnalysisState::NotJsonPath,
            syntax: None,
            operation: JsonPathOperation::None,
            diagnostic: Some("argument role is not JSONPath-bearing".to_owned()),
            requires_assignment_permission: false,
        };
    }
    let trimmed = expression.trim();
    if trimmed.is_empty() {
        return JsonPathAnalysis {
            expression: expression.to_owned(),
            span,
            state: JsonPathAnalysisState::Supported,
            syntax: Some(match dialect {
                JsonPathDialect::AdGuard => JsonPathSyntax::AdGuardLegacy,
                JsonPathDialect::UBlockOrigin => JsonPathSyntax::UBlockOriginLegacy,
                JsonPathDialect::AdblockPlus => JsonPathSyntax::AdblockPlusRaw,
            }),
            operation: JsonPathOperation::Prune,
            diagnostic: None,
            requires_assignment_permission: false,
        };
    }
    if role == ArgumentRole::JsonPathNeedle && is_response_needle(trimmed) {
        // A leading-slash needle is subsequently classified through the
        // platform-selected JsonPathNeedle regex profile.
        if trimmed.strip_prefix("url:").is_some_and(|needle| {
            needle.trim().is_empty() || needle.bytes().any(|byte| byte < 0x20)
        }) {
            return JsonPathAnalysis {
                expression: expression.to_owned(),
                span,
                state: JsonPathAnalysisState::Malformed,
                syntax: None,
                operation: JsonPathOperation::None,
                diagnostic: Some(
                    "URL response needle is empty or contains control bytes".to_owned(),
                ),
                requires_assignment_permission: false,
            };
        }
        return JsonPathAnalysis {
            expression: expression.to_owned(),
            span,
            state: JsonPathAnalysisState::Supported,
            syntax: Some(match dialect {
                JsonPathDialect::AdGuard => JsonPathSyntax::AdGuardLegacy,
                JsonPathDialect::UBlockOrigin => JsonPathSyntax::UBlockOriginLegacy,
                JsonPathDialect::AdblockPlus => JsonPathSyntax::AdblockPlusRaw,
            }),
            operation: JsonPathOperation::Prune,
            diagnostic: None,
            requires_assignment_permission: false,
        };
    }
    match dialect {
        JsonPathDialect::AdGuard => analyze_adguard(expression, span, trimmed, mode),
        JsonPathDialect::UBlockOrigin => analyze_ubo(expression, span, trimmed),
        JsonPathDialect::AdblockPlus => analyze_abp(expression, span, trimmed),
    }
}

fn is_response_needle(value: &str) -> bool {
    value.starts_with('/') || value.starts_with("url:")
}

fn analyze_adguard(
    expression: &str,
    span: Option<SourceSpan>,
    trimmed: &str,
    mode: JsonPathMode,
) -> JsonPathAnalysis {
    let syntax = match mode {
        JsonPathMode::JsonPath => JsonPathSyntax::AdGuardJsonPath,
        JsonPathMode::Legacy => JsonPathSyntax::AdGuardLegacy,
        JsonPathMode::Auto
            if trimmed.starts_with('$')
                || trimmed.starts_with('@')
                || trimmed.starts_with("[?")
                || trimmed.starts_with('.') =>
        {
            JsonPathSyntax::AdGuardJsonPath
        }
        JsonPathMode::Auto => JsonPathSyntax::AdGuardLegacy,
    };
    let (selector, operation, assignment) = split_mutation(trimmed);
    let issue = if selector.is_empty() {
        Some(Issue::malformed("JSONPath selector is empty"))
    } else if assignment.is_some() && !valid_json(assignment.expect("assignment")) {
        Some(Issue::malformed(
            "JSONPath assignment value is not valid JSON",
        ))
    } else if matches!(syntax, JsonPathSyntax::AdGuardLegacy) {
        analyze_legacy(selector)
    } else {
        analyze_adguard_jsonpath(selector)
    };
    result(
        expression,
        span,
        syntax,
        operation,
        issue,
        operation != JsonPathOperation::Prune,
    )
}

fn analyze_ubo(expression: &str, span: Option<SourceSpan>, trimmed: &str) -> JsonPathAnalysis {
    let v2 = trimmed.strip_prefix("v2:");
    let syntax = if v2.is_some() {
        JsonPathSyntax::UBlockOriginV2
    } else {
        JsonPathSyntax::UBlockOriginLegacy
    };
    let raw = v2.unwrap_or(trimmed);
    let (selector, operation, assignment) = split_mutation(raw);
    let issue = if selector.is_empty() {
        Some(Issue::malformed("uBO JSONPath selector is empty"))
    } else if raw.contains("=call(") || raw.contains("=repl(") {
        Some(Issue::unsupported("uBO call/replacement assignment helper"))
    } else if assignment.is_some() && !valid_json(assignment.expect("assignment")) {
        Some(Issue::malformed("uBO assignment value is not valid JSON"))
    } else if selector.contains(';') {
        Some(Issue::unsupported("uBO quantified subquery chain"))
    } else if v2.is_some() {
        analyze_ubo_v2(selector)
    } else {
        analyze_simple_path(selector).or_else(|| {
            if selector.contains('?')
                || selector.contains(':')
                || selector.contains('(')
                || selector.contains(')')
            {
                Some(Issue::unsupported(
                    "advanced selector is not in the supported uBO legacy subset",
                ))
            } else {
                None
            }
        })
    };
    result(
        expression,
        span,
        syntax,
        operation,
        issue,
        v2.is_some() || operation != JsonPathOperation::Prune,
    )
}

fn analyze_abp(expression: &str, span: Option<SourceSpan>, trimmed: &str) -> JsonPathAnalysis {
    let (selector, operation, assignment) = split_mutation(trimmed);
    let issue = if selector.is_empty() {
        Some(Issue::malformed("ABP raw prune path is empty"))
    } else if assignment.is_some() {
        Some(Issue::unsupported("ABP raw prune-path assignment"))
    } else if selector.contains("[?")
        || selector.contains("..")
        || selector.contains("&&")
        || selector.contains("||")
        || bracket_content_has(selector, |content| {
            content.contains(':') || content.contains(',')
        })
    {
        Some(Issue::unsupported("ABP advanced JSONPath selector"))
    } else {
        analyze_simple_path(selector)
    };
    result(
        expression,
        span,
        JsonPathSyntax::AdblockPlusRaw,
        operation,
        issue,
        operation != JsonPathOperation::Prune,
    )
}

fn result(
    expression: &str,
    span: Option<SourceSpan>,
    syntax: JsonPathSyntax,
    operation: JsonPathOperation,
    issue: Option<Issue>,
    requires_assignment_permission: bool,
) -> JsonPathAnalysis {
    let (state, diagnostic) = issue.map_or((JsonPathAnalysisState::Supported, None), |issue| {
        (
            if issue.unsupported {
                JsonPathAnalysisState::RecognizedUnsupported
            } else {
                JsonPathAnalysisState::Malformed
            },
            Some(issue.message.to_owned()),
        )
    });
    JsonPathAnalysis {
        expression: expression.to_owned(),
        span,
        state,
        syntax: Some(syntax),
        operation,
        diagnostic,
        requires_assignment_permission,
    }
}

#[derive(Copy, Clone)]
pub(super) struct Issue {
    message: &'static str,
    pub(super) unsupported: bool,
}

impl Issue {
    pub(super) const fn malformed(message: &'static str) -> Self {
        Self {
            message,
            unsupported: false,
        }
    }

    pub(super) const fn unsupported(message: &'static str) -> Self {
        Self {
            message,
            unsupported: true,
        }
    }
}

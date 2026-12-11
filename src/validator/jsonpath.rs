//! Conservative, non-evaluating JSONPath syntax diagnostics.
//!
//! The analyzer classifies proven selector subsets and never executes a path
//! or parses JSON payloads for application. It keeps the owned expression and
//! original AST span in every result. Unsupported-but-recognized constructs
//! are intentionally warnings at the validator boundary, not validation
//! successes disguised as ordinary values.

use crate::compatibility_tables::{ArgumentRole, JsonPathDialect};
use crate::nodes::SourceSpan;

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
struct Issue {
    message: &'static str,
    unsupported: bool,
}

impl Issue {
    const fn malformed(message: &'static str) -> Self {
        Self {
            message,
            unsupported: false,
        }
    }

    const fn unsupported(message: &'static str) -> Self {
        Self {
            message,
            unsupported: true,
        }
    }
}

fn split_mutation(expression: &str) -> (&str, JsonPathOperation, Option<&str>) {
    let mut brackets = 0_i32;
    let mut parentheses = 0_i32;
    let mut braces = 0_i32;
    let mut quote = None;
    let mut escaped = false;
    let mut regex = false;
    for (index, byte) in expression.as_bytes().iter().enumerate() {
        if regex {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'/' {
                regex = false;
            }
            continue;
        }
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == delimiter {
                quote = None;
            }
            continue;
        }
        match *byte {
            b'\'' | b'"' => quote = Some(*byte),
            b'[' => brackets += 1,
            b']' => brackets -= 1,
            b'(' => parentheses += 1,
            b')' => parentheses -= 1,
            b'{' => braces += 1,
            b'}' => braces -= 1,
            b'/' if brackets == 0
                && parentheses == 0
                && braces == 0
                && index > 0
                && expression.as_bytes()[index - 1] == b'.' =>
            {
                regex = true;
            }
            b'+' if brackets == 0
                && parentheses == 0
                && braces == 0
                && expression.as_bytes().get(index + 1) == Some(&b'=') =>
            {
                return (
                    &expression[..index],
                    JsonPathOperation::Append,
                    Some(&expression[index + 2..]),
                );
            }
            b'=' if brackets == 0 && parentheses == 0 && braces == 0 => {
                return (
                    &expression[..index],
                    JsonPathOperation::Assignment,
                    Some(&expression[index + 1..]),
                );
            }
            _ => {}
        }
    }
    (expression, JsonPathOperation::Prune, None)
}

fn analyze_legacy(selector: &str) -> Option<Issue> {
    if let Some(issue) = analyze_simple_path(selector) {
        return Some(issue);
    }
    if selector.contains('$')
        || selector.contains('@')
        || selector.contains('?')
        || selector.contains(':')
        || selector.contains('(')
        || selector.contains(')')
    {
        return Some(Issue::unsupported(
            "advanced selector is not in the supported legacy subset",
        ));
    }
    None
}

fn analyze_adguard_jsonpath(selector: &str) -> Option<Issue> {
    if contains_top_level(selector, "&&")
        || contains_top_level(selector, "||")
        || selector.contains(" and ")
        || selector.contains(" or ")
    {
        return Some(Issue::unsupported(
            "logical selector operators require full AdGuard semantics",
        ));
    }
    if selector.contains('(') && selector.contains(')') && !selector.contains("[?(") {
        return Some(Issue::unsupported("function or grouped selector"));
    }
    if bracket_content_has(selector, |content| {
        content.contains(':') || content.contains(',') || content.contains("?[")
    }) {
        return Some(Issue::unsupported(
            "AdGuard slice, union, or multiple-filter selector",
        ));
    }
    analyze_simple_path(selector)
}

fn analyze_ubo_v2(selector: &str) -> Option<Issue> {
    if bracket_content_has(selector, |content| {
        content.contains(':')
            && !content.trim_start().starts_with("?")
            && !content.contains("https:")
    }) {
        return Some(Issue::unsupported("uBO v2 array slices are unsupported"));
    }
    if bracket_content_has(selector, |content| content.contains(',')) {
        return Some(Issue::unsupported(
            "uBO v2 multiple selectors are unsupported",
        ));
    }
    if selector.contains("&&")
        || selector.contains("||")
        || selector.contains(" and ")
        || selector.contains(" or ")
    {
        return Some(Issue::unsupported(
            "uBO v2 logical selector operators are unsupported",
        ));
    }
    if selector.contains("@.") && !selector.contains("[?") {
        return Some(Issue::malformed("current-node selector outside a filter"));
    }
    if selector.contains("length(")
        || selector.contains("count(")
        || (selector.contains('(') && !selector.contains("[?"))
    {
        return Some(Issue::unsupported("uBO v2 function selector"));
    }
    analyze_simple_path(selector)
}

fn analyze_simple_path(selector: &str) -> Option<Issue> {
    let bytes = selector.as_bytes();
    let mut index = 0;
    let mut bracket_depth = 0_usize;
    let mut parenthesis_depth = 0_usize;
    let mut brace_depth = 0_usize;
    let mut quote = None;
    let mut escaped = false;
    let mut filter_count = 0_usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'/' && index > 0 && bytes[index - 1] == b'.' {
            let end = consume_regex(bytes, index);
            if end == usize::MAX {
                return Some(Issue::malformed("unclosed JSONPath regular expression"));
            }
            index = end;
            continue;
        }
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == delimiter {
                quote = None;
            }
            index += 1;
            continue;
        }
        match byte {
            b'\'' | b'"' => quote = Some(byte),
            b'[' => {
                bracket_depth += 1;
                if bytes.get(index + 1) == Some(&b'?') {
                    filter_count += 1;
                }
            }
            b']' => {
                if bracket_depth == 0 {
                    return Some(Issue::malformed("unmatched closing bracket"));
                }
                bracket_depth -= 1;
            }
            b'(' if bracket_depth > 0 => parenthesis_depth += 1,
            b')' if bracket_depth > 0 => {
                let Some(next) = parenthesis_depth.checked_sub(1) else {
                    return Some(Issue::malformed("unmatched JSONPath parenthesis"));
                };
                parenthesis_depth = next;
            }
            b'{' if bracket_depth > 0 => brace_depth += 1,
            b'}' if bracket_depth > 0 => {
                let Some(next) = brace_depth.checked_sub(1) else {
                    return Some(Issue::malformed("unmatched JSONPath brace"));
                };
                brace_depth = next;
            }
            b'(' | b')' | b'{' | b'}' => {
                if bracket_depth == 0 {
                    return Some(Issue::malformed("unmatched JSONPath delimiter"));
                }
            }
            0..=0x1f => return Some(Issue::malformed("control character in JSONPath")),
            _ => {}
        }
        index += 1;
    }
    if quote.is_some() {
        return Some(Issue::malformed("unclosed JSONPath string"));
    }
    if bracket_depth != 0 {
        return Some(Issue::malformed("unclosed JSONPath bracket"));
    }
    if parenthesis_depth != 0 || brace_depth != 0 {
        return Some(Issue::malformed("unclosed JSONPath delimiter"));
    }
    if filter_count > 1 {
        return Some(Issue::unsupported("multiple JSONPath filter selectors"));
    }
    validate_path_shape(selector)
}

fn validate_path_shape(selector: &str) -> Option<Issue> {
    let bytes = selector.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'$' | b'@' if index == 0 => {
                index += 1;
            }
            b'.' => {
                index += 1;
                if bytes.get(index) == Some(&b'.') {
                    index += 1;
                }
                if bytes.get(index) == Some(&b'*') {
                    index += 1;
                } else if bytes.get(index) == Some(&b'/') {
                    index = consume_regex(bytes, index);
                    if index == usize::MAX {
                        return Some(Issue::malformed("unclosed JSONPath regular expression"));
                    }
                } else {
                    index = consume_identifier(bytes, index);
                    if index == usize::MAX {
                        return Some(Issue::malformed("missing JSONPath property name"));
                    }
                }
            }
            b'[' => {
                index = consume_bracket(bytes, index);
                if index == usize::MAX {
                    return Some(Issue::malformed("malformed JSONPath bracket selector"));
                }
            }
            b' ' | b'\t' | b'\r' | b'\n' => index += 1,
            b'$' | b'@' if is_adguard_guard_prefix(&selector[..index]) => index += 1,
            b'$' | b'@' => return Some(Issue::malformed("root marker is not at path start")),
            _ if index == 0 => {
                index = consume_identifier(bytes, index);
                if index == usize::MAX {
                    return Some(Issue::malformed("invalid JSONPath property name"));
                }
            }
            _ => return Some(Issue::malformed("invalid JSONPath selector step")),
        }
    }
    None
}

fn is_adguard_guard_prefix(prefix: &str) -> bool {
    if !prefix.starts_with("[?") {
        return false;
    }
    let mut index = 0;
    while index < prefix.len() {
        if prefix.as_bytes().get(index..index + 2) != Some(b"[?") {
            return false;
        }
        let end = consume_bracket(prefix.as_bytes(), index);
        if end == usize::MAX {
            return false;
        }
        index = end;
    }
    true
}

fn consume_identifier(bytes: &[u8], start: usize) -> usize {
    let Some(first) = bytes.get(start).copied() else {
        return issue_length();
    };
    if !first.is_ascii_alphabetic() && first != b'_' && first != b'$' {
        return issue_length();
    }
    let mut index = start + 1;
    while bytes
        .get(index)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
    {
        index += 1;
    }
    index
}

const fn issue_length() -> usize {
    usize::MAX
}

fn consume_regex(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'/' {
            index += 1;
            while bytes.get(index).is_some_and(u8::is_ascii_alphabetic) {
                index += 1;
            }
            return index;
        }
        index += 1;
    }
    issue_length()
}

fn consume_bracket(bytes: &[u8], start: usize) -> usize {
    let mut index = start + 1;
    let mut depth = 1_usize;
    let mut quote = None;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == delimiter {
                quote = None;
            }
        } else {
            match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return if index > start + 1 {
                            index + 1
                        } else {
                            issue_length()
                        };
                    }
                }
                _ => {}
            }
        }
        index += 1;
    }
    issue_length()
}

fn bracket_content_has(selector: &str, mut predicate: impl FnMut(&str) -> bool) -> bool {
    let bytes = selector.as_bytes();
    let mut start = None;
    let mut quote = None;
    let mut escaped = false;
    for (index, byte) in bytes.iter().enumerate() {
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == delimiter {
                quote = None;
            }
            continue;
        }
        match *byte {
            b'\'' | b'"' => quote = Some(*byte),
            b'[' if start.is_none() => start = Some(index + 1),
            b']' => {
                if let Some(open) = start.take()
                    && predicate(&selector[open..index])
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn contains_top_level(value: &str, needle: &str) -> bool {
    let mut bracket = 0_i32;
    for (index, byte) in value.as_bytes().iter().enumerate() {
        match byte {
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            _ if bracket == 0 && value[index..].starts_with(needle) => return true,
            _ => {}
        }
    }
    false
}

fn valid_json(value: &str) -> bool {
    let mut parser = JsonParser::new(value.as_bytes());
    parser.parse_value() && parser.skip_space() == parser.input.len()
}

struct JsonParser<'a> {
    input: &'a [u8],
    index: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    const MAX_DEPTH: usize = 128;

    const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            index: 0,
            depth: 0,
        }
    }

    fn parse_value(&mut self) -> bool {
        self.skip_space();
        match self.input.get(self.index).copied() {
            Some(b'"') => self.parse_string(),
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => false,
        }
    }

    fn parse_object(&mut self) -> bool {
        if !self.enter_container() {
            return false;
        }
        let result = self.parse_object_inner();
        self.depth -= 1;
        result
    }

    fn parse_object_inner(&mut self) -> bool {
        self.index += 1;
        self.skip_space();
        if self.consume(b'}') {
            return true;
        }
        loop {
            if !self.parse_string() || !self.consume_space(b':') || !self.parse_value() {
                return false;
            }
            self.skip_space();
            if self.consume(b'}') {
                return true;
            }
            if !self.consume(b',') {
                return false;
            }
            self.skip_space();
        }
    }

    fn parse_array(&mut self) -> bool {
        if !self.enter_container() {
            return false;
        }
        let result = self.parse_array_inner();
        self.depth -= 1;
        result
    }

    fn parse_array_inner(&mut self) -> bool {
        self.index += 1;
        self.skip_space();
        if self.consume(b']') {
            return true;
        }
        loop {
            if !self.parse_value() {
                return false;
            }
            self.skip_space();
            if self.consume(b']') {
                return true;
            }
            if !self.consume(b',') {
                return false;
            }
        }
    }

    fn parse_string(&mut self) -> bool {
        if !self.consume(b'"') {
            return false;
        }
        while let Some(byte) = self.input.get(self.index).copied() {
            self.index += 1;
            match byte {
                b'"' => return true,
                b'\\' => {
                    let Some(escaped) = self.input.get(self.index).copied() else {
                        return false;
                    };
                    self.index += 1;
                    if escaped == b'u' {
                        for _ in 0..4 {
                            let Some(hex) = self.input.get(self.index).copied() else {
                                return false;
                            };
                            if !hex.is_ascii_hexdigit() {
                                return false;
                            }
                            self.index += 1;
                        }
                    } else if !matches!(
                        escaped,
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                    ) {
                        return false;
                    }
                }
                0..=0x1f => return false,
                _ => {}
            }
        }
        false
    }

    fn parse_number(&mut self) -> bool {
        if self.consume(b'-') && self.input.get(self.index).is_none() {
            return false;
        }
        if self.consume(b'0') {
            if self.input.get(self.index).is_some_and(u8::is_ascii_digit) {
                return false;
            }
        } else {
            let start = self.index;
            while self.input.get(self.index).is_some_and(u8::is_ascii_digit) {
                self.index += 1;
            }
            if self.index == start {
                return false;
            }
        }
        if self.consume(b'.') {
            let start = self.index;
            while self.input.get(self.index).is_some_and(u8::is_ascii_digit) {
                self.index += 1;
            }
            if self.index == start {
                return false;
            }
        }
        if self
            .input
            .get(self.index)
            .is_some_and(|byte| matches!(byte, b'e' | b'E'))
        {
            self.index += 1;
            if self
                .input
                .get(self.index)
                .is_some_and(|byte| matches!(byte, b'+' | b'-'))
            {
                self.index += 1;
            }
            let start = self.index;
            while self.input.get(self.index).is_some_and(u8::is_ascii_digit) {
                self.index += 1;
            }
            if self.index == start {
                return false;
            }
        }
        true
    }

    fn literal(&mut self, literal: &[u8]) -> bool {
        if self.input.get(self.index..self.index + literal.len()) == Some(literal) {
            self.index += literal.len();
            true
        } else {
            false
        }
    }

    fn consume_space(&mut self, expected: u8) -> bool {
        self.skip_space();
        self.consume(expected)
    }

    fn enter_container(&mut self) -> bool {
        if self.depth >= Self::MAX_DEPTH {
            return false;
        }
        self.depth += 1;
        true
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.input.get(self.index) == Some(&expected) {
            self.index += 1;
            true
        } else {
            false
        }
    }

    fn skip_space(&mut self) -> usize {
        while self
            .input
            .get(self.index)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.index += 1;
        }
        self.index
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_dialects_modes_and_mutations() {
        let ubo = analyze_jsonpath(
            "v2:$.items[*].name",
            None,
            JsonPathDialect::UBlockOrigin,
            ArgumentRole::JsonPath,
        );
        assert_eq!(ubo.syntax(), Some(JsonPathSyntax::UBlockOriginV2));
        assert_eq!(ubo.state(), JsonPathAnalysisState::Supported);
        assert_eq!(ubo.operation(), JsonPathOperation::Prune);
        assert!(ubo.requires_assignment_permission());

        let adg = analyze_jsonpath_with_mode(
            "$.items[0:2]",
            None,
            JsonPathDialect::AdGuard,
            ArgumentRole::JsonPath,
            JsonPathMode::JsonPath,
        );
        assert_eq!(adg.syntax(), Some(JsonPathSyntax::AdGuardJsonPath));
        assert_eq!(adg.state(), JsonPathAnalysisState::RecognizedUnsupported);

        let mutation = analyze_jsonpath(
            "$.flag+=true",
            None,
            JsonPathDialect::AdGuard,
            ArgumentRole::JsonPath,
        );
        assert_eq!(mutation.operation(), JsonPathOperation::Append);
        assert!(mutation.requires_assignment_permission());
    }

    #[test]
    fn reports_malformed_and_non_jsonpath_inputs() {
        let malformed = analyze_jsonpath(
            "$.items[",
            None,
            JsonPathDialect::UBlockOrigin,
            ArgumentRole::JsonPath,
        );
        assert_eq!(malformed.state(), JsonPathAnalysisState::Malformed);
        assert_eq!(
            analyze_jsonpath(
                "url:",
                None,
                JsonPathDialect::AdGuard,
                ArgumentRole::JsonPathNeedle,
            )
            .state(),
            JsonPathAnalysisState::Malformed
        );
        let ordinary = analyze_jsonpath(
            "ordinary",
            None,
            JsonPathDialect::AdGuard,
            ArgumentRole::Value,
        );
        assert_eq!(ordinary.state(), JsonPathAnalysisState::NotJsonPath);
    }
}

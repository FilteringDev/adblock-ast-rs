use std::fmt::Write;

use crate::errors::{GenerationError, GenerationErrorKind};
use crate::nodes::{
    AdblockSyntax, AgentCommentRule, CommentMarker, CommentRule, ConfigCommentParams,
    ConfigCommentRule, ConfigNode, ConfigValue, ConfigValueKind, HintCommentRule,
    MetadataCommentRule, Parameter, ParameterList, PreProcessorCommentParams,
    PreProcessorCommentRule, QuoteKind, SimpleCommentRule, SourceSpan,
};
use crate::utils::escape_unescaped_occurrences;

/// Generates one semantic comment rule without its source line ending.
///
/// Comment output is canonical: surrounding rule whitespace is omitted, while
/// semantic values and quote selections are serialized into supported comment
/// forms. Retained raw lexemes are never used for generation.
///
/// # Errors
///
/// Returns [`GenerationError`] for unsupported syntax, incompatible parameters,
/// or structurally empty comment AST parts.
pub fn generate_comment_rule(rule: &CommentRule) -> Result<String, GenerationError> {
    match rule {
        CommentRule::Simple(rule) => generate_simple(rule),
        CommentRule::Metadata(rule) => generate_metadata(rule),
        CommentRule::PreProcessor(rule) => generate_preprocessor(rule),
        CommentRule::Config(rule) => generate_config(rule),
        CommentRule::Hint(rule) => generate_hints(rule),
        CommentRule::Agent(rule) => generate_agents(rule),
        #[allow(unreachable_patterns)]
        _ => Err(error_at(
            GenerationErrorKind::UnsupportedRule,
            "unsupported comment rule variant",
            rule.metadata().span,
        )),
    }
}

fn generate_simple(rule: &SimpleCommentRule) -> Result<String, GenerationError> {
    ensure_syntax(
        rule.metadata.syntax,
        AdblockSyntax::Common,
        rule.metadata.span,
        "simple comments",
    )?;
    ensure_single_line(&rule.text.value, rule.text.span.or(rule.metadata.span))?;
    Ok(format!(
        "{}{}",
        marker_spelling(rule.marker.value)?,
        rule.text.value
    ))
}

fn generate_metadata(rule: &MetadataCommentRule) -> Result<String, GenerationError> {
    ensure_syntax(
        rule.metadata.syntax,
        AdblockSyntax::Common,
        rule.metadata.span,
        "metadata comments",
    )?;
    if !is_known_header(&rule.header.value) {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "metadata comment has an unsupported header",
            rule.header.span.or(rule.metadata.span),
        ));
    }
    if rule
        .value
        .value
        .trim_matches(|character: char| matches!(character, ' ' | '\t'))
        .is_empty()
    {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "metadata comment value cannot be empty",
            rule.value.span.or(rule.metadata.span),
        ));
    }
    ensure_single_line(&rule.value.value, rule.value.span.or(rule.metadata.span))?;
    Ok(format!(
        "{} {}: {}",
        marker_spelling(rule.marker.value)?,
        rule.header.value,
        rule.value.value
    ))
}

fn generate_preprocessor(rule: &PreProcessorCommentRule) -> Result<String, GenerationError> {
    if rule.name.value.is_empty()
        || !rule
            .name
            .value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "preprocessor directive name is invalid",
            rule.name.span.or(rule.metadata.span),
        ));
    }
    let required = rule.name.value.eq_ignore_ascii_case("if")
        || rule.name.value.eq_ignore_ascii_case("include");
    if required && rule.params.is_none() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "preprocessor directive requires parameters",
            rule.name.span.or(rule.metadata.span),
        ));
    }

    let safari_affinity = rule.name.value == "safari_cb_affinity";
    let safari_advanced = rule.name.value == "safari_advanced";
    let safari = safari_affinity || safari_advanced;
    ensure_syntax(
        rule.metadata.syntax,
        if safari {
            AdblockSyntax::AdGuard
        } else {
            AdblockSyntax::Common
        },
        rule.metadata.span,
        "preprocessor comments",
    )?;

    let mut output = format!("!#{}", rule.name.value);
    match &rule.params {
        Some(PreProcessorCommentParams::Value(value)) => {
            if safari {
                return Err(error_at(
                    GenerationErrorKind::InvalidConfiguration,
                    "Safari directives require typed adjacent parameters",
                    value.span.or(rule.metadata.span),
                ));
            }
            if value
                .value
                .trim_matches(|character: char| matches!(character, ' ' | '\t'))
                .is_empty()
            {
                return Err(error_at(
                    GenerationErrorKind::InvalidConfiguration,
                    "preprocessor parameter value cannot be empty",
                    value.span.or(rule.metadata.span),
                ));
            }
            ensure_single_line(&value.value, value.span.or(rule.metadata.span))?;
            output.push(' ');
            output.push_str(&value.value);
        }
        Some(PreProcessorCommentParams::ParameterList(list)) => {
            if !safari_affinity {
                return Err(error_at(
                    GenerationErrorKind::InvalidConfiguration,
                    "semantic parameter lists are supported only for safari_cb_affinity",
                    list.span.or(rule.metadata.span),
                ));
            }
            output.push('(');
            generate_parameters(list, &mut output, ",", rule.metadata.span)?;
            output.push(')');
        }
        Some(PreProcessorCommentParams::Boolean(value)) => {
            if !safari_advanced {
                return Err(error_at(
                    GenerationErrorKind::InvalidConfiguration,
                    "boolean parameters are supported only for safari_advanced",
                    value.span.or(rule.metadata.span),
                ));
            }
            output.push('(');
            output.push_str(if value.value { "true" } else { "false" });
            output.push(')');
        }
        None => {}
        #[allow(unreachable_patterns)]
        _ => {
            return Err(error_at(
                GenerationErrorKind::UnsupportedRule,
                "unsupported preprocessor parameter variant",
                rule.metadata.span,
            ));
        }
    }
    Ok(output)
}

fn generate_config(rule: &ConfigCommentRule) -> Result<String, GenerationError> {
    ensure_syntax(
        rule.metadata.syntax,
        AdblockSyntax::Common,
        rule.metadata.span,
        "config comments",
    )?;
    if rule.command.value.is_empty()
        || !rule
            .command
            .value
            .to_ascii_lowercase()
            .starts_with("aglint")
        || rule.command.value.bytes().any(is_rule_whitespace)
    {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "config command must be a nonempty AGLint command",
            rule.command.span.or(rule.metadata.span),
        ));
    }

    let is_structured_command = rule.command.value.eq_ignore_ascii_case("aglint");
    let mut output = format!(
        "{} {}",
        marker_spelling(rule.marker.value)?,
        rule.command.value
    );
    match (&rule.params, is_structured_command) {
        (Some(ConfigCommentParams::Config(value)), true) => {
            let ConfigValueKind::Object(nodes) = &value.kind else {
                return Err(error_at(
                    GenerationErrorKind::InvalidConfiguration,
                    "the aglint command requires a configuration object",
                    value.span.or(rule.metadata.span),
                ));
            };
            if nodes.is_empty() {
                return Err(error_at(
                    GenerationErrorKind::InvalidConfiguration,
                    "the aglint command requires nonempty configuration",
                    value.span.or(rule.metadata.span),
                ));
            }
            output.push(' ');
            generate_config_object(nodes, &mut output, rule.metadata.span)?;
        }
        (None, true) => {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "the aglint command requires raw configuration",
                rule.command.span.or(rule.metadata.span),
            ));
        }
        (Some(ConfigCommentParams::ParameterList(list)), false) => {
            output.push(' ');
            generate_parameters(list, &mut output, ", ", rule.metadata.span)?;
        }
        (None, false) => {}
        (Some(ConfigCommentParams::Config(_)), false) => {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "structured config parameters are valid only for the aglint command",
                rule.metadata.span,
            ));
        }
        (Some(ConfigCommentParams::ParameterList(_)), true) => {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "the aglint command requires raw configuration",
                rule.metadata.span,
            ));
        }
        #[allow(unreachable_patterns)]
        _ => {
            return Err(error_at(
                GenerationErrorKind::UnsupportedRule,
                "unsupported config parameter variant",
                rule.metadata.span,
            ));
        }
    }
    if let Some(comment) = &rule.comment {
        if !comment.value.starts_with("--") {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "trailing config comments must include '--'",
                comment.span.or(rule.metadata.span),
            ));
        }
        ensure_single_line(&comment.value, comment.span.or(rule.metadata.span))?;
        output.push(' ');
        output.push_str(&comment.value);
    }
    Ok(output)
}

fn generate_hints(rule: &HintCommentRule) -> Result<String, GenerationError> {
    ensure_syntax(
        rule.metadata.syntax,
        AdblockSyntax::AdGuard,
        rule.metadata.span,
        "hint comments",
    )?;
    if rule.hints.is_empty() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "hint comment requires at least one hint",
            rule.metadata.span,
        ));
    }

    let mut output = String::from("!+");
    for hint in &rule.hints {
        if hint.name.value.is_empty()
            || !hint
                .name
                .value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "hint name is invalid",
                hint.name.span.or(rule.metadata.span),
            ));
        }
        output.push(' ');
        output.push_str(&hint.name.value);
        if let Some(params) = &hint.params
            && !params.children.is_empty()
        {
            output.push('(');
            generate_parameters(params, &mut output, ", ", rule.metadata.span)?;
            output.push(')');
        }
    }
    Ok(output)
}

fn generate_agents(rule: &AgentCommentRule) -> Result<String, GenerationError> {
    ensure_syntax(
        rule.metadata.syntax,
        AdblockSyntax::Common,
        rule.metadata.span,
        "agent comments",
    )?;
    if rule.agents.is_empty() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "agent comment requires at least one agent",
            rule.metadata.span,
        ));
    }

    let mut output = String::from("[");
    for (index, agent) in rule.agents.iter().enumerate() {
        if agent.adblock.value.trim().is_empty()
            || agent.adblock.value.contains(';')
            || agent
                .adblock
                .value
                .chars()
                .any(|character| matches!(character, '(' | ')' | '[' | ']'))
        {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "agent product name is invalid",
                agent.adblock.span.or(rule.metadata.span),
            ));
        }
        ensure_single_line(
            &agent.adblock.value,
            agent.adblock.span.or(rule.metadata.span),
        )?;
        if agent
            .adblock
            .value
            .split([' ', '\t'])
            .any(|token| token.as_bytes().first().is_some_and(u8::is_ascii_digit))
        {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "agent product name contains an embedded version",
                agent.adblock.span.or(rule.metadata.span),
            ));
        }
        if agent.product != agent_syntax(&agent.adblock.value) {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "agent product syntax does not match its name",
                agent.adblock.span.or(rule.metadata.span),
            ));
        }
        if let Some(version) = &agent.version
            && !is_agent_version(&version.value)
        {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "agent version is invalid",
                version.span.or(rule.metadata.span),
            ));
        }
        if index > 0 {
            output.push_str("; ");
        }
        output.push_str(&agent.adblock.value);
        if let Some(version) = &agent.version {
            output.push(' ');
            output.push_str(&version.value);
        }
    }
    output.push(']');
    Ok(output)
}

fn generate_parameters(
    list: &ParameterList,
    output: &mut String,
    separator: &str,
    fallback_span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    for (index, parameter) in list.children.iter().enumerate() {
        if index > 0 {
            output.push_str(separator);
        }
        match parameter {
            Parameter::Empty { .. } => {}
            Parameter::Value(argument) => {
                ensure_single_line(
                    &argument.value,
                    argument.span.or(list.span).or(fallback_span),
                )?;
                let quote = match argument.quote {
                    QuoteKind::Unquoted => None,
                    QuoteKind::Single => Some('\''),
                    QuoteKind::Double => Some('"'),
                    QuoteKind::Backtick => Some('`'),
                };
                if let Some(quote) = quote {
                    let escaped = escape_selected_quote(&argument.value, quote);
                    write!(output, "{quote}{escaped}{quote}")
                        .expect("writing to a String cannot fail");
                } else {
                    output.push_str(&escape_unescaped_occurrences(&argument.value, ','));
                }
            }
        }
    }
    Ok(())
}

fn generate_config_object(
    nodes: &[ConfigNode],
    output: &mut String,
    fallback_span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    for (index, node) in nodes.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        generate_json_string(&node.key.value, output);
        output.push(':');
        generate_config_value(&node.value, output, fallback_span)?;
    }
    Ok(())
}

fn generate_config_value(
    value: &ConfigValue,
    output: &mut String,
    fallback_span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    match &value.kind {
        ConfigValueKind::Object(nodes) => {
            output.push('{');
            generate_config_object(nodes, output, value.span.or(fallback_span))?;
            output.push('}');
        }
        ConfigValueKind::Array(values) => {
            output.push('[');
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                generate_config_value(item, output, value.span.or(fallback_span))?;
            }
            output.push(']');
        }
        ConfigValueKind::String(value) => generate_json_string(value, output),
        ConfigValueKind::Number(number) => {
            let Some(number) = normalize_config_number(number) else {
                return Err(error_at(
                    GenerationErrorKind::InvalidConfiguration,
                    "AGLint configuration number is invalid",
                    value.span.or(fallback_span),
                ));
            };
            output.push_str(&number);
        }
        ConfigValueKind::Boolean(true) => output.push_str("true"),
        ConfigValueKind::Boolean(false) => output.push_str("false"),
        ConfigValueKind::Null => output.push_str("null"),
        #[allow(unreachable_patterns)]
        _ => {
            return Err(error_at(
                GenerationErrorKind::UnsupportedRule,
                "unsupported AGLint configuration value",
                value.span.or(fallback_span),
            ));
        }
    }
    Ok(())
}

fn generate_json_string(value: &str, output: &mut String) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{0008}' => output.push_str("\\b"),
            '\u{000c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character <= '\u{001f}' => {
                write!(output, "\\u{:04x}", u32::from(character))
                    .expect("writing to a String cannot fail");
            }
            character => output.push(character),
        }
    }
    output.push('"');
}

fn escape_selected_quote(input: &str, quote: char) -> String {
    let mut output = String::with_capacity(input.len());
    for character in input.chars() {
        if character == quote {
            output.push('\\');
        }
        output.push(character);
    }
    output
}

fn marker_spelling(marker: CommentMarker) -> Result<&'static str, GenerationError> {
    match marker {
        CommentMarker::Regular => Ok("!"),
        CommentMarker::Hashmark => Ok("#"),
    }
}

fn ensure_syntax(
    actual: AdblockSyntax,
    expected: AdblockSyntax,
    span: Option<SourceSpan>,
    context: &str,
) -> Result<(), GenerationError> {
    if actual == expected {
        Ok(())
    } else {
        Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            format!("{context} require {expected} syntax"),
            span,
        ))
    }
}

fn ensure_single_line(value: &str, span: Option<SourceSpan>) -> Result<(), GenerationError> {
    if value.bytes().any(|byte| matches!(byte, b'\r' | b'\n')) {
        Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "comment values cannot contain line endings",
            span,
        ))
    } else {
        Ok(())
    }
}

fn is_known_header(header: &str) -> bool {
    [
        "Checksum",
        "Description",
        "Diff-Path",
        "Expires",
        "Homepage",
        "Last Modified",
        "LastModified",
        "Licence",
        "License",
        "Time Updated",
        "TimeUpdated",
        "Version",
        "Title",
    ]
    .iter()
    .any(|candidate| header.eq_ignore_ascii_case(candidate))
}

fn agent_syntax(name: &str) -> AdblockSyntax {
    if name.eq_ignore_ascii_case("adguard") || name.eq_ignore_ascii_case("adg") {
        AdblockSyntax::AdGuard
    } else if ["ublock", "ublock origin", "ubo"]
        .iter()
        .any(|alias| name.eq_ignore_ascii_case(alias))
    {
        AdblockSyntax::UBlockOrigin
    } else if ["adblock", "adblock plus", "adblockplus", "abp"]
        .iter()
        .any(|alias| name.eq_ignore_ascii_case(alias))
    {
        AdblockSyntax::AdblockPlus
    } else {
        AdblockSyntax::Common
    }
}

fn is_agent_version(value: &str) -> bool {
    let mut parts = value.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    is_digits(major) && is_digits(minor) && parts.all(is_digits)
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_config_number(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut index = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let integer_start = index;
    while bytes.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    let integer_digits = index - integer_start;
    if integer_digits > 1 && bytes[integer_start] == b'0' {
        return false;
    }
    let mut fraction_digits = 0;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let fraction_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        fraction_digits = index - fraction_start;
    }
    if integer_digits == 0 && fraction_digits == 0 {
        return false;
    }
    if matches!(bytes.get(index), Some(b'e' | b'E')) {
        index += 1;
        if matches!(bytes.get(index), Some(b'+' | b'-')) {
            index += 1;
        }
        let exponent_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if exponent_start == index {
            return false;
        }
    }
    index == bytes.len()
}

fn normalize_config_number(value: &str) -> Option<String> {
    if !is_config_number(value) {
        return None;
    }
    let (negative, unsigned) = if let Some(rest) = value.strip_prefix('-') {
        (true, rest)
    } else {
        (false, value.strip_prefix('+').unwrap_or(value))
    };
    let (mantissa, exponent) = unsigned.find(['e', 'E']).map_or((unsigned, ""), |index| {
        (&unsigned[..index], &unsigned[index..])
    });
    let mut normalized = String::new();
    if negative {
        normalized.push('-');
    }
    if let Some(rest) = mantissa.strip_prefix('.') {
        normalized.push_str("0.");
        normalized.push_str(rest);
    } else if mantissa.ends_with('.') {
        normalized.push_str(mantissa);
        normalized.push('0');
    } else {
        normalized.push_str(mantissa);
    }
    normalized.push_str(exponent);
    Some(normalized)
}

fn error_at(
    kind: GenerationErrorKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) -> GenerationError {
    match span {
        Some(span) => GenerationError::at(kind, message, span),
        None => GenerationError::new(kind, message),
    }
}

fn is_rule_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

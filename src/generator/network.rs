use std::net::IpAddr;

use crate::errors::{GenerationError, GenerationErrorKind};
use crate::nodes::{AdblockSyntax, BasicNetworkRule, HostRule, NetworkRule, SourceSpan};
use crate::utils::{is_escaped_at, is_rule_whitespace};

/// Generates one semantic network rule without its source line ending.
///
/// Basic modifiers are emitted with canonical commas and no surrounding
/// spaces. Hosts rules always emit the IP address first; a parsed domain-only
/// rule therefore generates with its implicit `0.0.0.0` address.
///
/// # Errors
///
/// Returns [`GenerationError`] for an unsupported future variant or a
/// structurally invalid network or hosts AST value.
pub fn generate_network_rule(rule: &NetworkRule) -> Result<String, GenerationError> {
    match rule {
        NetworkRule::Basic(rule) => generate_basic(rule),
        NetworkRule::Host(rule) => generate_host(rule),
        #[allow(unreachable_patterns)]
        _ => Err(error_at(
            GenerationErrorKind::UnsupportedRule,
            "unsupported network rule variant",
            rule.metadata().span,
        )),
    }
}

fn generate_basic(rule: &BasicNetworkRule) -> Result<String, GenerationError> {
    ensure_common_syntax(rule.metadata.syntax, rule.metadata.span)?;
    ensure_single_line(
        &rule.pattern.value,
        "network pattern cannot contain a line ending",
        rule.pattern.span.or(rule.metadata.span),
    )?;
    if rule.modifiers.is_none() && contains_modifier_separator(&rule.pattern.value) {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "network pattern cannot contain an unescaped modifier separator",
            rule.pattern.span.or(rule.metadata.span),
        ));
    }
    if rule.pattern.value.is_empty() && rule.modifiers.is_none() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "network rule pattern and modifiers cannot both be empty",
            rule.pattern.span.or(rule.metadata.span),
        ));
    }

    if let Some(modifiers) = &rule.modifiers
        && modifiers.children.is_empty()
    {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "network modifier list cannot be empty",
            modifiers.span.or(rule.metadata.span),
        ));
    }

    let mut output = String::new();
    if rule.exception {
        output.push_str("@@");
    }
    output.push_str(&rule.pattern.value);
    if let Some(modifiers) = &rule.modifiers {
        output.push('$');
        for (index, modifier) in modifiers.children.iter().enumerate() {
            if index > 0 {
                output.push(',');
            }
            if modifier.exception {
                output.push('~');
            }
            if modifier
                .name
                .value
                .trim_matches(|character: char| matches!(character, ' ' | '\t'))
                .is_empty()
            {
                return Err(error_at(
                    GenerationErrorKind::InvalidConfiguration,
                    "network modifier name cannot be empty",
                    modifier
                        .name
                        .span
                        .or(modifier.span)
                        .or(modifiers.span)
                        .or(rule.metadata.span),
                ));
            }
            if contains_unescaped_marker(&modifier.name.value, b',')
                || contains_unescaped_marker(&modifier.name.value, b'=')
                || contains_unescaped_marker(&modifier.name.value, b'~')
            {
                return Err(error_at(
                    GenerationErrorKind::InvalidConfiguration,
                    "network modifier name contains a reserved separator",
                    modifier
                        .name
                        .span
                        .or(modifier.span)
                        .or(modifiers.span)
                        .or(rule.metadata.span),
                ));
            }
            ensure_single_line(
                &modifier.name.value,
                "network modifier name cannot contain a line ending",
                modifier
                    .name
                    .span
                    .or(modifier.span)
                    .or(modifiers.span)
                    .or(rule.metadata.span),
            )?;
            output.push_str(&modifier.name.value);
            if let Some(value) = &modifier.value {
                if value
                    .value
                    .trim_matches(|character: char| matches!(character, ' ' | '\t'))
                    .is_empty()
                {
                    return Err(error_at(
                        GenerationErrorKind::InvalidConfiguration,
                        "network modifier value cannot be empty",
                        value
                            .span
                            .or(modifier.span)
                            .or(modifiers.span)
                            .or(rule.metadata.span),
                    ));
                }
                if contains_unescaped_comma(&value.value) {
                    return Err(error_at(
                        GenerationErrorKind::InvalidConfiguration,
                        "network modifier value contains an unescaped comma",
                        value
                            .span
                            .or(modifier.span)
                            .or(modifiers.span)
                            .or(rule.metadata.span),
                    ));
                }
                ensure_single_line(
                    &value.value,
                    "network modifier value cannot contain a line ending",
                    value
                        .span
                        .or(modifier.span)
                        .or(modifiers.span)
                        .or(rule.metadata.span),
                )?;
                output.push('=');
                output.push_str(&value.value);
            }
        }
    }
    Ok(output)
}

fn generate_host(rule: &HostRule) -> Result<String, GenerationError> {
    ensure_common_syntax(rule.metadata.syntax, rule.metadata.span)?;
    ensure_single_line(
        &rule.ip.value,
        "host rule IP address cannot contain a line ending",
        rule.ip.span.or(rule.metadata.span),
    )?;
    if rule.ip.value.parse::<IpAddr>().is_err() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "host rule IP address is invalid",
            rule.ip.span.or(rule.metadata.span),
        ));
    }
    if rule.hostnames.children.is_empty() {
        return Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            "host rule requires at least one hostname",
            rule.hostnames.span.or(rule.metadata.span),
        ));
    }

    for hostname in &rule.hostnames.children {
        ensure_single_line(
            &hostname.value,
            "host rule hostname cannot contain a line ending",
            hostname.span.or(rule.hostnames.span).or(rule.metadata.span),
        )?;
        if hostname
            .value
            .bytes()
            .any(|byte| matches!(byte, b' ' | b'\t'))
            || !is_valid_hostname(&hostname.value)
        {
            return Err(error_at(
                GenerationErrorKind::InvalidConfiguration,
                "host rule contains an invalid hostname",
                hostname.span.or(rule.hostnames.span).or(rule.metadata.span),
            ));
        }
    }

    let mut output = String::new();
    output.push_str(&rule.ip.value);
    for hostname in &rule.hostnames.children {
        output.push(' ');
        output.push_str(&hostname.value);
    }
    if let Some(comment) = &rule.comment {
        ensure_single_line(
            &comment.value,
            "host rule comment cannot contain a line ending",
            comment.span.or(rule.metadata.span),
        )?;
        output.push_str(" # ");
        output.push_str(&comment.value);
    }
    Ok(output)
}

fn contains_unescaped_marker(value: &str, marker: u8) -> bool {
    value
        .as_bytes()
        .iter()
        .enumerate()
        .any(|(index, byte)| *byte == marker && !is_escaped_at(value, index))
}

fn contains_modifier_separator(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut quote = None;
    let mut regex = false;
    let mut in_class = false;

    for (index, byte) in bytes.iter().copied().enumerate() {
        if is_escaped_at(value, index) {
            continue;
        }
        if regex {
            match byte {
                b'[' if !in_class => in_class = true,
                b']' if in_class => in_class = false,
                b'/' if !in_class => regex = false,
                _ => {}
            }
            continue;
        }
        if let Some(open_quote) = quote {
            if byte == open_quote {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'/' if bytes[..index]
                .iter()
                .all(|character| is_rule_whitespace(*character))
                && has_closing_regex_slash(value, index + 1) =>
            {
                regex = true;
            }
            b'$' if bytes.get(index + 1) != Some(&b'/') => return true,
            _ => {}
        }
    }
    false
}

fn contains_unescaped_comma(value: &str) -> bool {
    #[derive(Copy, Clone)]
    enum State {
        Normal,
        Quote(u8),
        Regex { in_class: bool },
    }

    let bytes = value.as_bytes();
    let mut state = State::Normal;
    for (index, byte) in bytes.iter().copied().enumerate() {
        if is_escaped_at(value, index) {
            continue;
        }
        state = match (state, byte) {
            (State::Quote(quote), current) if quote == current => State::Normal,
            (State::Quote(_), _) => state,
            (State::Regex { in_class: false }, b'[') => State::Regex { in_class: true },
            (State::Regex { in_class: true }, b']') => State::Regex { in_class: false },
            (State::Regex { in_class: false }, b'/') => State::Normal,
            (State::Regex { .. }, _) => state,
            (State::Normal, b'\'' | b'"' | b'`') => State::Quote(byte),
            (State::Normal, b'/')
                if bytes[..index]
                    .iter()
                    .all(|character| is_rule_whitespace(*character)) =>
            {
                State::Regex { in_class: false }
            }
            (State::Normal, b',') => return true,
            (State::Normal, _) => State::Normal,
        };
    }
    false
}

fn has_closing_regex_slash(value: &str, start: usize) -> bool {
    let mut in_class = false;
    for (index, byte) in value.as_bytes().iter().copied().enumerate().skip(start) {
        if is_escaped_at(value, index) {
            continue;
        }
        match byte {
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'/' if !in_class => return true,
            _ => {}
        }
    }
    false
}

fn ensure_common_syntax(
    syntax: AdblockSyntax,
    span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    if syntax == AdblockSyntax::Common {
        Ok(())
    } else {
        Err(error_at(
            GenerationErrorKind::UnsupportedRule,
            format!("network generation is unsupported for {syntax}"),
            span,
        ))
    }
}

fn ensure_single_line(
    value: &str,
    message: &'static str,
    span: Option<SourceSpan>,
) -> Result<(), GenerationError> {
    if value
        .bytes()
        .any(|byte| matches!(byte, b'\r' | b'\n' | b'\x0c'))
    {
        Err(error_at(
            GenerationErrorKind::InvalidConfiguration,
            message,
            span,
        ))
    } else {
        Ok(())
    }
}

fn is_valid_hostname(hostname: &str) -> bool {
    hostname.parse::<IpAddr>().is_ok()
        || if hostname.contains('.') {
            is_valid_domain(hostname)
        } else {
            is_valid_hostname_label(hostname)
        }
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    let mut count = 0;
    for label in domain.split('.') {
        count += 1;
        if label.is_empty()
            || label.len() > 63
            || !label
                .chars()
                .all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
            || !label.chars().next().is_some_and(char::is_alphanumeric)
            || !label.chars().next_back().is_some_and(char::is_alphanumeric)
        {
            return false;
        }
    }
    count >= 2
}

fn is_valid_hostname_label(hostname: &str) -> bool {
    !hostname.is_empty()
        && hostname.len() <= 63
        && hostname
            .chars()
            .all(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
        && hostname.chars().next().is_some_and(char::is_alphanumeric)
        && hostname
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric)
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

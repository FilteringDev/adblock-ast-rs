//! Conservative JSONPath selector and mutation-shape validation.

use super::analysis::{Issue, JsonPathOperation};

pub(super) fn split_mutation(expression: &str) -> (&str, JsonPathOperation, Option<&str>) {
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

pub(super) fn analyze_legacy(selector: &str) -> Option<Issue> {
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

pub(super) fn analyze_adguard_jsonpath(selector: &str) -> Option<Issue> {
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

pub(super) fn analyze_ubo_v2(selector: &str) -> Option<Issue> {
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

pub(super) fn analyze_simple_path(selector: &str) -> Option<Issue> {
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

pub(super) fn bracket_content_has(selector: &str, mut predicate: impl FnMut(&str) -> bool) -> bool {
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

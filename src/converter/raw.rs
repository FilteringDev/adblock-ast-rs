use crate::utils::split_by_unquoted_unescaped_non_regex;

pub(super) fn raw_has_regex_capability(input: &str, category: crate::nodes::RuleCategory) -> bool {
    use crate::nodes::RuleCategory;
    use crate::regex::{RegexContext, RegexProfile};
    use crate::validator::regex::analyze_regex;

    match category {
        RuleCategory::Network => {
            let (pattern, modifiers) = raw_network_parts(input);
            if crate::validator::regex::is_committed_network_regex(pattern) {
                return true;
            }
            if raw_json_replacement_has_regex(input) {
                return true;
            }
            modifiers
                .into_iter()
                .flat_map(|modifier_list| modifier_list.split(','))
                .filter_map(|modifier| {
                    let modifier = modifier.trim_start_matches('~');
                    modifier
                        .split_once('=')
                        .map(|(name, value)| (name.trim(), value))
                })
                .any(|(name, value)| {
                    let context = match name {
                        "domain" | "from" => {
                            return split_by_unquoted_unescaped_non_regex(value, b'|')
                                .into_iter()
                                .any(|item| {
                                    let item = item.strip_prefix('~').unwrap_or(item);
                                    if !crate::validator::regex::is_committed_network_regex(item) {
                                        return false;
                                    }
                                    analyze_regex(
                                        item,
                                        RegexContext::DomainItem,
                                        RegexProfile::ecmascript_legacy(),
                                    )
                                    .is_present()
                                });
                        }
                        "header" => RegexContext::HeaderValue,
                        "hls" => RegexContext::HlsValue,
                        "removeparam" => RegexContext::RemoveParamValue,
                        "replace" => RegexContext::ReplaceValue,
                        "urltransform" => RegexContext::UrlTransformValue,
                        _ => return false,
                    };
                    analyze_regex(value, context, RegexProfile::ecmascript_legacy()).is_present()
                })
        }
        RuleCategory::Cosmetic => {
            if !crate::validator::regex::procedural_regex_arguments(input).is_empty() {
                return true;
            }
            if raw_matches_path_has_regex(input) || raw_scriptlet_has_regex(input) {
                return true;
            }
            let prefix = [
                "##", "#@#", "#?#", "#@?#", "#$?#", "#@$?#", "#$#", "#@$#", "#%#", "#@%#", "$$",
                "$@$",
            ]
            .into_iter()
            .filter_map(|separator| input.find(separator).map(|position| (position, separator)))
            .min_by_key(|(position, _)| *position)
            .map_or(input, |(position, _)| &input[..position]);
            crate::validator::regex::is_committed_network_regex(prefix)
                || raw_cosmetic_domain_has_regex(prefix)
        }
        RuleCategory::Raw | RuleCategory::Empty | RuleCategory::Invalid | RuleCategory::Comment => {
            false
        }
    }
}

fn raw_network_parts(input: &str) -> (&str, Option<&str>) {
    let trimmed = input.trim();
    let content = trimmed.strip_prefix("@@").unwrap_or(trimmed);
    if crate::validator::regex::is_committed_network_regex(content) {
        return (content, None);
    }
    if let Some(pattern_end) = raw_network_regex_end(content) {
        let tail = &content[pattern_end..];
        if let Some(modifiers) = tail.strip_prefix('$') {
            return (&content[..pattern_end], Some(modifiers));
        }
    }
    let separator = content.bytes().enumerate().find_map(|(index, byte)| {
        (byte == b'$' && !crate::utils::is_escaped_at(content, index)).then_some(index)
    });
    separator.map_or((content, None), |separator| {
        (
            content[..separator].trim_end(),
            Some(&content[separator + 1..]),
        )
    })
}

fn raw_network_regex_end(input: &str) -> Option<usize> {
    if !input.starts_with('/') {
        return None;
    }
    let bytes = input.as_bytes();
    let mut in_class = false;
    let mut index = 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        match bytes[index] {
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'/' if !in_class && bytes.get(index + 1) == Some(&b'$') => {
                return Some(index + 1);
            }
            _ => {}
        }
        index += 1;
    }
    None
}

fn raw_json_replacement_has_regex(input: &str) -> bool {
    use crate::regex::{RegexContext, RegexProfile};
    use crate::validator::regex::analyze_regex;

    ["$replace=json:", "$replace=jsonl:"]
        .into_iter()
        .any(|marker| {
            input.find(marker).is_some_and(|start| {
                let payload = &input[start + marker.len()..];
                let end = payload.find(',').unwrap_or(payload.len());
                analyze_regex(
                    &payload[..end],
                    RegexContext::JsonPathInline,
                    RegexProfile::ecmascript_legacy(),
                )
                .is_present()
            })
        })
}

fn raw_cosmetic_domain_has_regex(prefix: &str) -> bool {
    use crate::regex::{RegexContext, RegexProfile};
    use crate::validator::regex::analyze_regex;

    let wrapped_domains = prefix
        .strip_prefix("[$domain=")
        .and_then(|domains| domains.strip_suffix(']'))
        .map(|domains| (domains, b'|'));
    let (domains, separator) = wrapped_domains.unwrap_or((prefix, b','));
    split_by_unquoted_unescaped_non_regex(domains, separator)
        .into_iter()
        .any(|item| {
            let item = item.strip_prefix('~').unwrap_or(item);
            crate::validator::regex::is_committed_network_regex(item)
                && analyze_regex(
                    item,
                    RegexContext::CosmeticDomainItem,
                    RegexProfile::ecmascript_legacy(),
                )
                .is_present()
        })
}

fn raw_matches_path_has_regex(input: &str) -> bool {
    use crate::regex::{RegexContext, RegexProfile};
    use crate::validator::regex::analyze_regex;

    let mut search = 0;
    while let Some(relative) = input[search..].find(":matches-path(") {
        let start = search + relative + ":matches-path(".len();
        let end = input[start..]
            .find(')')
            .map_or(input.len(), |relative| start + relative);
        if analyze_regex(
            input[start..end].trim(),
            RegexContext::MatchesPath,
            RegexProfile::ecmascript_legacy(),
        )
        .is_present()
        {
            return true;
        }
        search = end.saturating_add(1).min(input.len());
    }
    false
}

fn raw_scriptlet_has_regex(input: &str) -> bool {
    use crate::regex::{RegexContext, RegexProfile};
    use crate::validator::regex::analyze_regex;

    let Some(body_start) = input
        .find("//scriptlet(")
        .map(|start| start + "//scriptlet(".len())
        .or_else(|| input.find("+js(").map(|start| start + "+js(".len()))
    else {
        return false;
    };
    for (relative, byte) in input.as_bytes()[body_start..].iter().copied().enumerate() {
        if byte != b'/' {
            continue;
        }
        let start = body_start + relative;
        let previous = start
            .checked_sub(1)
            .and_then(|index| input.as_bytes().get(index))
            .copied();
        if !matches!(
            previous,
            None | Some(b'!' | b'\'' | b'"' | b',' | b' ' | b'\t')
        ) {
            continue;
        }
        let (candidate_start, candidate_end) = if let Some(quote @ (b'\'' | b'"')) = previous {
            let end = find_raw_scriptlet_quote(input, start, quote).unwrap_or(input.len());
            (start, end)
        } else if previous == Some(b'!')
            && start
                .checked_sub(2)
                .and_then(|index| input.as_bytes().get(index))
                .is_some_and(|byte| matches!(byte, b'\'' | b'"'))
        {
            let quote = input.as_bytes()[start - 2];
            let end = find_raw_scriptlet_quote(input, start, quote).unwrap_or(input.len());
            (start - 1, end)
        } else {
            let end = input[start..]
                .bytes()
                .position(|byte| matches!(byte, b',' | b')'))
                .map_or(input.len(), |relative| start + relative);
            (start, end)
        };
        if analyze_regex(
            input[candidate_start..candidate_end].trim(),
            RegexContext::ScriptletArgument,
            RegexProfile::ecmascript_legacy(),
        )
        .is_present()
        {
            return true;
        }
    }
    false
}

fn find_raw_scriptlet_quote(input: &str, start: usize, quote: u8) -> Option<usize> {
    let mut escaped = false;
    for (relative, byte) in input.as_bytes()[start..].iter().copied().enumerate() {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == quote {
            return Some(start + relative);
        }
    }
    None
}

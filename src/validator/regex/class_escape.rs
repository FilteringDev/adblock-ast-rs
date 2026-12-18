use super::model::RegexIssueKind;
use super::scanner::{NumericReferenceUse, Scanner};
use super::shared::{span, uncertain_support};
use super::{
    CapabilitySupport, RegexCapability, RegexDialect, RegexEscapePolicy, RegexNamedGroupStyle,
    RegexSpan,
};

#[derive(Copy, Clone)]
enum ClassTokenKind {
    Literal(char),
    Hyphen,
    Escape,
}

struct ClassToken {
    kind: ClassTokenKind,
    span: RegexSpan,
}

impl<'a> Scanner<'a> {
    pub(super) fn scan_character_class_ranges(&mut self, opening: usize, closing: usize) {
        let mut tokens = Vec::new();
        let mut index = opening + 1;
        while index < closing {
            let start = index;
            let Some(character) = self
                .input
                .get(index..closing)
                .and_then(|source| source.chars().next())
            else {
                break;
            };
            let kind = if character == '\\' {
                index = class_escape_end(self.input, index, closing);
                ClassTokenKind::Escape
            } else {
                index += character.len_utf8();
                if character == '-' {
                    ClassTokenKind::Hyphen
                } else {
                    ClassTokenKind::Literal(character)
                }
            };
            tokens.push(ClassToken {
                kind,
                span: span(start, index),
            });
        }

        let mut token_index = 0_usize;
        while token_index + 2 < tokens.len() {
            let lower = &tokens[token_index];
            let dash = &tokens[token_index + 1];
            let upper = &tokens[token_index + 2];
            if !matches!(dash.kind, ClassTokenKind::Hyphen) {
                token_index += 1;
                continue;
            }
            let range_span = span(lower.span.start(), upper.span.end());
            if let (
                ClassTokenKind::Literal(lower_character),
                ClassTokenKind::Literal(upper_character),
            ) = (lower.kind, upper.kind)
            {
                if lower_character.is_ascii() && upper_character.is_ascii() {
                    self.push_capability(RegexCapability::CharacterClassRange, range_span, None);
                    if lower_character > upper_character {
                        self.structural_issue(
                            RegexIssueKind::MalformedClassRange,
                            range_span,
                            "character-class range endpoints are in descending order",
                        );
                    }
                } else {
                    self.push_capability(
                        RegexCapability::CharacterClassRange,
                        range_span,
                        Some(uncertain_support(
                            self.profile
                                .capability_support(RegexCapability::CharacterClassRange),
                        )),
                    );
                }
            } else {
                self.push_capability(
                    RegexCapability::CharacterClassRange,
                    range_span,
                    Some(uncertain_support(
                        self.profile
                            .capability_support(RegexCapability::CharacterClassRange),
                    )),
                );
            }
            token_index += 3;
        }
    }

    pub(super) fn scan_escape_with_quantifiability(
        &mut self,
        slash: usize,
        end: usize,
        in_class: bool,
        group_depth: usize,
    ) -> (usize, bool) {
        if slash + 1 >= end {
            self.structural_issue(
                RegexIssueKind::DanglingEscape,
                span(slash, end),
                "pattern ends with a dangling backslash",
            );
            return (end, false);
        }
        let bytes = self.input.as_bytes();
        let escaped_start = slash + 1;
        let Some(character) = self
            .input
            .get(escaped_start..end)
            .and_then(|source| source.chars().next())
        else {
            self.structural_issue(
                RegexIssueKind::DanglingEscape,
                span(slash, end),
                "pattern ends with a dangling backslash",
            );
            return (end, false);
        };
        let width = character.len_utf8();
        let one_end = escaped_start + width;
        match bytes[escaped_start] {
            b'd' | b'D' | b's' | b'S' | b'w' | b'W' => {
                self.push_capability(
                    RegexCapability::CharacterClassEscape,
                    span(slash, one_end),
                    None,
                );
                (one_end, true)
            }
            b'b' if in_class => {
                self.push_capability(RegexCapability::UnicodeEscape, span(slash, one_end), None);
                (one_end, true)
            }
            b'b' | b'B' if !in_class => {
                let support =
                    self.word_boundary_support(character, slash, one_end, end, group_depth);
                self.push_capability(
                    RegexCapability::WordBoundaryEscape,
                    span(slash, one_end),
                    Some(support),
                );
                (one_end, false)
            }
            b'A' | b'z'
                if !in_class && !self.profile.dialect().uses_ecmascript_literal_semantics() =>
            {
                self.push_capability(RegexCapability::AnchorEscape, span(slash, one_end), None);
                (one_end, false)
            }
            b'n' | b'r' | b't' | b'f' | b'v' => {
                self.push_capability(RegexCapability::UnicodeEscape, span(slash, one_end), None);
                (one_end, true)
            }
            b'a' if !self.profile.dialect().uses_ecmascript_literal_semantics() => {
                self.push_capability(RegexCapability::UnicodeEscape, span(slash, one_end), None);
                (one_end, true)
            }
            b'0' => {
                let next = self.consume_decimal_escape(escaped_start, end);
                let has_following_digit = next > one_end;
                let support = match self.profile.dialect() {
                    RegexDialect::EcmaScript => {
                        if has_following_digit {
                            if self.unicode_semantics {
                                CapabilitySupport::Unsupported
                            } else {
                                CapabilitySupport::Unknown
                            }
                        } else {
                            self.profile
                                .capability_support(RegexCapability::UnicodeEscape)
                        }
                    }
                    RegexDialect::Rust => CapabilitySupport::Unsupported,
                    RegexDialect::WebKit => uncertain_support(
                        self.profile
                            .capability_support(RegexCapability::UnicodeEscape),
                    ),
                    RegexDialect::Re2 | RegexDialect::Go => CapabilitySupport::Unknown,
                    RegexDialect::Opaque => CapabilitySupport::Unknown,
                };
                self.push_capability(
                    RegexCapability::UnicodeEscape,
                    span(slash, next),
                    Some(support),
                );
                (next, true)
            }
            b'1'..=b'9'
                if !in_class && self.profile.dialect().uses_ecmascript_literal_semantics() =>
            {
                let mut cursor = escaped_start;
                while cursor < end && bytes[cursor].is_ascii_digit() {
                    cursor += 1;
                }
                let number = self.input[escaped_start..cursor].parse().ok();
                self.numeric_references.push(NumericReferenceUse {
                    span: span(slash, cursor),
                    number,
                    resolved_when_seen: number
                        .is_some_and(|number| self.closed_captures.contains(&number)),
                });
                (cursor, true)
            }
            b'1'..=b'9' => {
                let mut cursor = escaped_start;
                while cursor < end && bytes[cursor].is_ascii_digit() {
                    cursor += 1;
                }
                let support = match self.profile.dialect() {
                    RegexDialect::Rust => CapabilitySupport::Unsupported,
                    RegexDialect::EcmaScript if self.unicode_semantics => {
                        CapabilitySupport::Unsupported
                    }
                    _ => CapabilitySupport::Unknown,
                };
                self.push_capability(
                    RegexCapability::UnicodeEscape,
                    span(slash, cursor),
                    Some(support),
                );
                (cursor, true)
            }
            b'k' if bytes.get(one_end) == Some(&b'<') => {
                let name_start = one_end + 1;
                let Some(relative_end) = self.input[name_start..end].find('>') else {
                    self.structural_issue(
                        RegexIssueKind::MalformedGroupName,
                        span(slash, end),
                        "named backreference escape is missing `>`",
                    );
                    return (end, true);
                };
                let name_end = name_start + relative_end;
                let name = self.input[name_start..name_end].to_owned();
                self.record_named_reference(
                    span(slash, name_end + 1),
                    span(name_start, name_end),
                    name,
                    RegexNamedGroupStyle::EcmaScript,
                );
                (name_end + 1, true)
            }
            b'x' => {
                let (next, valid, braced) = consume_hex_code_point(self.input, one_end, end, 2);
                let configured = self
                    .profile
                    .capability_support(RegexCapability::UnicodeEscape);
                let support = if braced {
                    match self.profile.dialect() {
                        RegexDialect::Rust => None,
                        RegexDialect::EcmaScript => Some(CapabilitySupport::Unsupported),
                        RegexDialect::Re2 | RegexDialect::Go | RegexDialect::WebKit => {
                            Some(uncertain_support(configured))
                        }
                        RegexDialect::Opaque => Some(CapabilitySupport::Unknown),
                    }
                } else {
                    None
                };
                self.push_escape_capability(
                    RegexCapability::UnicodeEscape,
                    span(slash, next),
                    valid,
                    support,
                );
                (next, true)
            }
            b'u' => {
                let (next, valid, braced) = self.consume_unicode_escape(one_end, end);
                if valid
                    && braced
                    && self.profile.dialect().uses_ecmascript_literal_semantics()
                    && !self.unicode_semantics
                {
                    self.push_capability(
                        RegexCapability::UnicodeEscape,
                        span(slash, next),
                        Some(uncertain_support(
                            self.profile
                                .capability_support(RegexCapability::UnicodeEscape),
                        )),
                    );
                } else {
                    let configured = self
                        .profile
                        .capability_support(RegexCapability::UnicodeEscape);
                    let support = match self.profile.dialect() {
                        RegexDialect::EcmaScript if braced && !self.unicode_semantics => {
                            Some(uncertain_support(configured))
                        }
                        RegexDialect::Rust => None,
                        RegexDialect::Re2 | RegexDialect::Go | RegexDialect::WebKit => {
                            Some(uncertain_support(configured))
                        }
                        RegexDialect::EcmaScript | RegexDialect::Opaque => None,
                    };
                    self.push_escape_capability(
                        RegexCapability::UnicodeEscape,
                        span(slash, next),
                        valid,
                        support,
                    );
                }
                (next, true)
            }
            b'U' if !self.profile.dialect().uses_ecmascript_literal_semantics() => {
                let (next, valid) = consume_fixed_code_point(self.input, one_end, end, 8);
                let support = match self.profile.dialect() {
                    RegexDialect::Rust => None,
                    _ => Some(uncertain_support(
                        self.profile
                            .capability_support(RegexCapability::UnicodeEscape),
                    )),
                };
                self.push_escape_capability(
                    RegexCapability::UnicodeEscape,
                    span(slash, next),
                    valid,
                    support,
                );
                (next, true)
            }
            b'p' | b'P' if bytes.get(one_end) == Some(&b'{') => {
                let property_semantics =
                    !self.profile.dialect().uses_ecmascript_literal_semantics()
                        || self.unicode_semantics;
                if !property_semantics {
                    self.push_identity_escape(slash, one_end);
                    return (one_end, true);
                }
                let start = one_end + 1;
                if let Some(relative_end) = self.input[start..end].find('}') {
                    let close = start + relative_end;
                    let property = &self.input[start..close];
                    if !valid_unicode_property_name(property) {
                        self.structural_issue(
                            RegexIssueKind::UnsupportedEscape,
                            span(slash, close + 1),
                            "malformed Unicode property escape",
                        );
                    } else {
                        self.push_capability(
                            RegexCapability::UnicodePropertyEscape,
                            span(slash, close + 1),
                            Some(uncertain_support(
                                self.profile
                                    .capability_support(RegexCapability::UnicodePropertyEscape),
                            )),
                        );
                    }
                    (close + 1, true)
                } else {
                    self.push_escape_capability(
                        RegexCapability::UnicodePropertyEscape,
                        span(slash, end),
                        false,
                        None,
                    );
                    (end, true)
                }
            }
            b'c' => {
                if one_end < end && bytes[one_end].is_ascii_alphabetic() {
                    let configured = self
                        .profile
                        .capability_support(RegexCapability::UnicodeEscape);
                    let support = match self.profile.dialect() {
                        RegexDialect::Rust => CapabilitySupport::Unsupported,
                        RegexDialect::Re2 | RegexDialect::Go => uncertain_support(configured),
                        RegexDialect::EcmaScript | RegexDialect::WebKit | RegexDialect::Opaque => {
                            configured
                        }
                    };
                    self.push_capability(
                        RegexCapability::UnicodeEscape,
                        span(slash, one_end + 1),
                        Some(support),
                    );
                    (one_end + 1, true)
                } else {
                    self.structural_issue(
                        RegexIssueKind::UnsupportedEscape,
                        span(slash, one_end),
                        "control escape requires an ASCII letter",
                    );
                    (one_end, true)
                }
            }
            b'-' if in_class => (one_end, true),
            _ if is_escaped_syntax_character(character) => (one_end, true),
            _ => {
                self.push_identity_escape(slash, one_end);
                (one_end, true)
            }
        }
    }

    fn push_identity_escape(&mut self, slash: usize, end: usize) {
        let escaped = self.input[slash + 1..end].chars().next();
        let configured = self
            .profile
            .capability_support(RegexCapability::IdentityEscape);
        let support = if let Some(admitted) = self.profile.allowed_identity_escapes().zip(escaped) {
            if admitted.0.contains(admitted.1) {
                CapabilitySupport::Supported
            } else {
                CapabilitySupport::Unsupported
            }
        } else if self.profile.dialect().uses_ecmascript_literal_semantics()
            && self.unicode_semantics
        {
            CapabilitySupport::Unsupported
        } else if configured != CapabilitySupport::Unknown {
            configured
        } else {
            match self.profile.escape_policy() {
                RegexEscapePolicy::IdentityUnsupported => CapabilitySupport::Unsupported,
                RegexEscapePolicy::IdentityAllowed => CapabilitySupport::Supported,
                RegexEscapePolicy::Unknown => CapabilitySupport::Unknown,
            }
        };
        self.push_capability(
            RegexCapability::IdentityEscape,
            span(slash, end),
            Some(support),
        );
    }

    fn word_boundary_support(
        &self,
        character: char,
        slash: usize,
        after: usize,
        end: usize,
        group_depth: usize,
    ) -> CapabilitySupport {
        use crate::regex::RegexWordBoundaryPolicy;

        match self.profile.word_boundary_policy() {
            RegexWordBoundaryPolicy::Anywhere => self
                .profile
                .capability_support(RegexCapability::WordBoundaryEscape),
            RegexWordBoundaryPolicy::PatternEdges => {
                if character != 'b' {
                    return CapabilitySupport::Unsupported;
                }
                let pattern = self.literal.pattern_span();
                let at_start = group_depth == 0
                    && slash == pattern.start()
                    && following_wblock_word_atom(self, after, end);
                let at_end =
                    group_depth == 0 && after == end && preceding_wblock_word_atom(self, slash);
                if at_start || at_end {
                    CapabilitySupport::Supported
                } else {
                    CapabilitySupport::Unsupported
                }
            }
            RegexWordBoundaryPolicy::Unsupported => CapabilitySupport::Unsupported,
            RegexWordBoundaryPolicy::Unknown => self
                .profile
                .capability_support(RegexCapability::WordBoundaryEscape),
        }
    }

    fn consume_decimal_escape(&self, start: usize, end: usize) -> usize {
        let bytes = self.input.as_bytes();
        let mut cursor = start + 1;
        while cursor < end && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        cursor
    }

    fn consume_unicode_escape(&self, after_u: usize, end: usize) -> (usize, bool, bool) {
        let bytes = self.input.as_bytes();
        if bytes.get(after_u) == Some(&b'{') {
            let (next, valid) = consume_braced_code_point(self.input, after_u, end);
            (next, valid, true)
        } else {
            let (next, valid) = consume_fixed_code_point(self.input, after_u, end, 4);
            (next, valid, false)
        }
    }

    fn push_escape_capability(
        &mut self,
        capability: RegexCapability,
        escape_span: RegexSpan,
        syntactically_valid: bool,
        support_override: Option<CapabilitySupport>,
    ) {
        if syntactically_valid {
            self.push_capability(capability, escape_span, support_override);
        } else {
            self.structural_issue(
                RegexIssueKind::UnsupportedEscape,
                escape_span,
                format!("malformed {}", capability.name()),
            );
        }
    }
}

fn preceding_wblock_word_atom(scanner: &Scanner<'_>, slash: usize) -> bool {
    let bytes = scanner.input.as_bytes();
    let Some(previous) = slash
        .checked_sub(1)
        .and_then(|index| bytes.get(index).copied())
    else {
        return false;
    };
    if previous.is_ascii_alphanumeric() || previous == b'_' {
        return true;
    }
    if previous == b'w' || previous == b'd' {
        return slash >= 2 && bytes[slash - 2] == b'\\';
    }
    if previous != b']' {
        return false;
    }
    let Some(opening) = bytes[..slash - 1].iter().rposition(|byte| *byte == b'[') else {
        return false;
    };
    wblock_word_class(&bytes[opening + 1..slash - 1])
}

fn following_wblock_word_atom(scanner: &Scanner<'_>, after: usize, end: usize) -> bool {
    let bytes = scanner.input.as_bytes();
    let Some(next) = bytes.get(after).copied() else {
        return false;
    };
    if next.is_ascii_alphanumeric() || next == b'_' {
        return true;
    }
    if next == b'\\' {
        return matches!(bytes.get(after + 1), Some(b'd' | b'w'));
    }
    if next != b'[' {
        return false;
    }

    let mut index = after + 1;
    while index < end {
        match bytes[index] {
            b'\\' => index += 2,
            b']' if index > after + 1 => {
                return wblock_word_class(&bytes[after + 1..index]);
            }
            b'[' => return false,
            _ => index += 1,
        }
    }
    false
}

fn wblock_word_class(body: &[u8]) -> bool {
    if body.is_empty() || body.first() == Some(&b'^') {
        return false;
    }
    let mut index = 0;
    while index < body.len() {
        match body[index] {
            byte if byte.is_ascii_alphanumeric() || byte == b'_' => index += 1,
            b'\\' if matches!(body.get(index + 1), Some(b'd' | b'w')) => index += 2,
            b'-' if index > 0
                && body
                    .get(index + 1)
                    .is_some_and(|next| byte_range_endpoints_match(body[index - 1], *next)) =>
            {
                index += 1;
            }
            _ => return false,
        }
    }
    true
}

fn byte_range_endpoints_match(left: u8, right: u8) -> bool {
    [
        u8::is_ascii_digit,
        u8::is_ascii_lowercase,
        u8::is_ascii_uppercase,
    ]
    .into_iter()
    .any(|class| class(&left) && class(&right))
}

fn class_escape_end(input: &str, slash: usize, end: usize) -> usize {
    let Some(escaped) = input
        .get(slash + 1..end)
        .and_then(|source| source.chars().next())
    else {
        return end;
    };
    let after_escaped = slash + 1 + escaped.len_utf8();
    let bytes = input.as_bytes();
    match escaped {
        'x' if bytes.get(after_escaped) == Some(&b'{') => {
            consume_braced_code_point(input, after_escaped, end).0
        }
        'x' => consume_fixed_hex(input, after_escaped, end, 2).0,
        'u' if bytes.get(after_escaped) == Some(&b'{') => input[after_escaped + 1..end]
            .find('}')
            .map_or(end, |relative| after_escaped + relative + 2),
        'u' => consume_fixed_hex(input, after_escaped, end, 4).0,
        'U' => consume_fixed_hex(input, after_escaped, end, 8).0,
        'p' | 'P' if bytes.get(after_escaped) == Some(&b'{') => input[after_escaped + 1..end]
            .find('}')
            .map_or(end, |relative| after_escaped + relative + 2),
        'k' if bytes.get(after_escaped) == Some(&b'<') => input[after_escaped + 1..end]
            .find('>')
            .map_or(end, |relative| after_escaped + relative + 2),
        '0'..='9' => {
            let mut cursor = after_escaped;
            while cursor < end && bytes[cursor].is_ascii_digit() {
                cursor += 1;
            }
            cursor
        }
        _ => after_escaped,
    }
}

fn valid_unicode_property_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('=').count() <= 2
        && name.split('=').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

fn is_escaped_syntax_character(character: char) -> bool {
    matches!(
        character,
        '^' | '$' | '\\' | '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '/'
    )
}

fn consume_fixed_hex(input: &str, start: usize, end: usize, count: usize) -> (usize, bool) {
    let mut cursor = start;
    let mut valid = true;
    let mut consumed = 0_usize;
    while cursor < end && consumed < count {
        let Some(character) = input
            .get(cursor..end)
            .and_then(|source| source.chars().next())
        else {
            break;
        };
        valid &= character.is_ascii_hexdigit();
        cursor += character.len_utf8();
        consumed += 1;
    }
    (cursor, valid && consumed == count)
}

fn consume_hex_code_point(
    input: &str,
    start: usize,
    end: usize,
    fixed_digits: usize,
) -> (usize, bool, bool) {
    if input.as_bytes().get(start) == Some(&b'{') {
        let (next, valid) = consume_braced_code_point(input, start, end);
        (next, valid, true)
    } else {
        let (next, valid) = consume_fixed_code_point(input, start, end, fixed_digits);
        (next, valid, false)
    }
}

fn consume_fixed_code_point(input: &str, start: usize, end: usize, count: usize) -> (usize, bool) {
    let (next, valid_digits) = consume_fixed_hex(input, start, end, count);
    let valid_value = valid_digits
        && u32::from_str_radix(&input[start..next], 16).is_ok_and(is_unicode_scalar_value);
    (next, valid_value)
}

fn consume_braced_code_point(input: &str, opening: usize, end: usize) -> (usize, bool) {
    let start = opening + 1;
    let Some(relative) = input[start..end].find('}') else {
        return (end, false);
    };
    let close = start + relative;
    let digits = &input[start..close];
    let valid = (1..=6).contains(&digits.len())
        && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        && u32::from_str_radix(digits, 16).is_ok_and(is_unicode_scalar_value);
    (close + 1, valid)
}

const fn is_unicode_scalar_value(value: u32) -> bool {
    value <= 0x10_ffff && (value < 0xd800 || value > 0xdfff)
}

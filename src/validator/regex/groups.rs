use std::collections::BTreeSet;

use super::model::{
    RegexCapabilityUse, RegexIssue, RegexIssueKind, RegexIssueSeverity, RegexNamedGroup,
};
use super::scanner::{GroupFrame, GroupKind, NamedReferenceUse, Scanner};
use super::shared::{span, uncertain_support};
use super::{
    CapabilitySupport, RegexCapability, RegexDialect, RegexDuplicateGroupPolicy,
    RegexNamedGroupStyle, RegexSpan,
};

#[derive(Copy, Clone, PartialEq, Eq)]
enum GroupNameValidity {
    Valid,
    Invalid,
    Unknown,
}

impl<'a> Scanner<'a> {
    pub(super) fn scan_open_group(
        &mut self,
        opening: usize,
        end: usize,
        groups: &mut Vec<GroupFrame>,
    ) -> usize {
        let bytes = self.input.as_bytes();
        if bytes.get(opening + 1) != Some(&b'?') {
            groups.push(self.capture_frame(opening, GroupKind::Capture, None));
            return opening + 1;
        }

        if bytes.get(opening + 2) == Some(&b'=') {
            self.push_capability(
                RegexCapability::PositiveLookahead,
                span(opening, opening + 3),
                None,
            );
            groups.push(GroupFrame {
                opening: span(opening, opening + 1),
                kind: GroupKind::Lookaround,
                capture_number: None,
                capture_name: None,
            });
            return opening + 3;
        }
        if bytes.get(opening + 2) == Some(&b'!') {
            self.push_capability(
                RegexCapability::NegativeLookahead,
                span(opening, opening + 3),
                None,
            );
            groups.push(GroupFrame {
                opening: span(opening, opening + 1),
                kind: GroupKind::Lookaround,
                capture_number: None,
                capture_name: None,
            });
            return opening + 3;
        }
        if bytes.get(opening + 2) == Some(&b':') {
            groups.push(GroupFrame {
                opening: span(opening, opening + 1),
                kind: GroupKind::NonCapturing,
                capture_number: None,
                capture_name: None,
            });
            return opening + 3;
        }
        if bytes.get(opening + 2) == Some(&b'<') {
            if bytes.get(opening + 3) == Some(&b'=') {
                self.push_capability(
                    RegexCapability::PositiveLookbehind,
                    span(opening, opening + 4),
                    None,
                );
                groups.push(GroupFrame {
                    opening: span(opening, opening + 1),
                    kind: GroupKind::Lookaround,
                    capture_number: None,
                    capture_name: None,
                });
                return opening + 4;
            }
            if bytes.get(opening + 3) == Some(&b'!') {
                self.push_capability(
                    RegexCapability::NegativeLookbehind,
                    span(opening, opening + 4),
                    None,
                );
                groups.push(GroupFrame {
                    opening: span(opening, opening + 1),
                    kind: GroupKind::Lookaround,
                    capture_number: None,
                    capture_name: None,
                });
                return opening + 4;
            }
            let next = self.scan_named_open(
                opening,
                opening + 3,
                end,
                RegexNamedGroupStyle::EcmaScript,
                groups,
            );
            return next;
        }
        if bytes.get(opening + 2..opening + 4) == Some(b"P<") {
            return self.scan_named_open(
                opening,
                opening + 4,
                end,
                RegexNamedGroupStyle::Re2,
                groups,
            );
        }
        if bytes.get(opening + 2..opening + 4) == Some(b"P=") {
            return self.scan_re2_named_backreference(opening, end);
        }

        if let Some(next) = self.scan_inline_flags(opening, end, groups) {
            return next;
        }

        self.push_capability(
            RegexCapability::UnsupportedGroupConstruct,
            span(opening, (opening + 2).min(end)),
            None,
        );
        groups.push(GroupFrame {
            opening: span(opening, opening + 1),
            kind: GroupKind::Unsupported,
            capture_number: None,
            capture_name: None,
        });
        (opening + 2).min(end)
    }

    fn capture_frame(
        &mut self,
        opening: usize,
        kind: GroupKind,
        capture_name: Option<String>,
    ) -> GroupFrame {
        self.capture_count += 1;
        GroupFrame {
            opening: span(opening, opening + 1),
            kind,
            capture_number: Some(self.capture_count),
            capture_name,
        }
    }

    fn scan_named_open(
        &mut self,
        opening: usize,
        name_start: usize,
        end: usize,
        style: RegexNamedGroupStyle,
        groups: &mut Vec<GroupFrame>,
    ) -> usize {
        let Some(relative_end) = self.input[name_start..end].find('>') else {
            groups.push(self.capture_frame(opening, GroupKind::Named, None));
            self.structural_issue(
                RegexIssueKind::MalformedGroupName,
                span(name_start, end),
                "named capture is missing the closing `>`",
            );
            return end;
        };
        let name_end = name_start + relative_end;
        let name_span = span(name_start, name_end);
        let name = self.input[name_start..name_end].to_owned();
        let capability = match style {
            RegexNamedGroupStyle::EcmaScript => RegexCapability::EcmaScriptNamedCapture,
            RegexNamedGroupStyle::Re2 => RegexCapability::Re2NamedCapture,
        };
        let prefix_span = span(opening, name_end + 1);
        let validity = group_name_validity(&name, self.profile.dialect(), style);
        let support_override = (validity == GroupNameValidity::Unknown)
            .then(|| uncertain_support(self.profile.capability_support(capability)));
        self.push_capability(capability, prefix_span, support_override);
        let capture_name = match validity {
            GroupNameValidity::Invalid => {
                self.structural_issue(
                    RegexIssueKind::MalformedGroupName,
                    name_span,
                    "named capture name is not a valid identifier",
                );
                None
            }
            GroupNameValidity::Unknown => {
                self.uncertain_capture_name = true;
                None
            }
            GroupNameValidity::Valid => {
                self.push_named_group(RegexNamedGroup {
                    name: name.clone(),
                    span: name_span,
                    style,
                });
                if let Some(previous) = self.named_captures.insert(name.clone(), name_span) {
                    let support = match self.profile.duplicate_group_policy() {
                        RegexDuplicateGroupPolicy::Allowed => CapabilitySupport::Supported,
                        RegexDuplicateGroupPolicy::Unsupported => CapabilitySupport::Unsupported,
                        RegexDuplicateGroupPolicy::Unknown => CapabilitySupport::Unknown,
                    };
                    if support != CapabilitySupport::Supported {
                        self.push_issue(RegexIssue {
                            kind: RegexIssueKind::DuplicateGroupName,
                            severity: if support == CapabilitySupport::Unsupported {
                                RegexIssueSeverity::Error
                            } else {
                                RegexIssueSeverity::Warning
                            },
                            span: name_span,
                            message: format!(
                                "named capture `{name}` duplicates the name at bytes {}..{}",
                                previous.start(),
                                previous.end()
                            ),
                            capability: Some(RegexCapability::DuplicateGroupName),
                            support: Some(support),
                        });
                    }
                    let order = self.capability_order;
                    self.capability_order += 1;
                    self.capabilities.push((
                        order,
                        RegexCapabilityUse {
                            capability: RegexCapability::DuplicateGroupName,
                            support,
                            span: name_span,
                        },
                    ));
                }
                Some(name)
            }
        };
        groups.push(self.capture_frame(opening, GroupKind::Named, capture_name));
        name_end + 1
    }

    fn scan_re2_named_backreference(&mut self, opening: usize, end: usize) -> usize {
        let name_start = opening + 4;
        let Some(relative_end) = self.input[name_start..end].find(')') else {
            self.structural_issue(
                RegexIssueKind::MalformedGroupName,
                span(name_start, end),
                "named backreference is missing the closing `)`",
            );
            return end;
        };
        let name_end = name_start + relative_end;
        let name_span = span(name_start, name_end);
        let name = self.input[name_start..name_end].to_owned();
        self.record_named_reference(
            span(opening, name_end + 1),
            name_span,
            name,
            RegexNamedGroupStyle::Re2,
        );
        name_end + 1
    }

    pub(super) fn record_named_reference(
        &mut self,
        reference_span: RegexSpan,
        name_span: RegexSpan,
        name: String,
        style: RegexNamedGroupStyle,
    ) {
        let validity = group_name_validity(&name, self.profile.dialect(), style);
        match validity {
            GroupNameValidity::Invalid => self.structural_issue(
                RegexIssueKind::MalformedGroupName,
                name_span,
                "named backreference name is not a valid identifier",
            ),
            GroupNameValidity::Unknown => self.uncertain_capture_name = true,
            GroupNameValidity::Valid => {}
        }
        self.named_references.push(NamedReferenceUse {
            span: reference_span,
            resolved_when_seen: validity == GroupNameValidity::Valid
                && self.closed_named_captures.contains(&name),
            name: (validity == GroupNameValidity::Valid).then_some(name),
        });
    }

    pub(super) fn resolve_references(&mut self) {
        let numeric_references = std::mem::take(&mut self.numeric_references);
        for reference in numeric_references {
            let support = self
                .profile
                .capability_support(RegexCapability::NumericBackreference);
            let override_support =
                (!reference.resolved_when_seen).then(|| uncertain_support(support));
            self.push_capability(
                RegexCapability::NumericBackreference,
                reference.span,
                override_support,
            );
            if reference.number.is_none() && support != CapabilitySupport::Unsupported {
                self.structural_issue(
                    RegexIssueKind::UnsupportedEscape,
                    reference.span,
                    "numeric backreference is too large to classify",
                );
            }
        }

        let named_references = std::mem::take(&mut self.named_references);
        for reference in named_references {
            let support = self
                .profile
                .capability_support(RegexCapability::NamedBackreference);
            let override_support =
                (!reference.resolved_when_seen).then(|| uncertain_support(support));
            self.push_capability(
                RegexCapability::NamedBackreference,
                reference.span,
                override_support,
            );
            if reference.name.is_none() && support == CapabilitySupport::Supported {
                self.uncertain_capture_name = true;
            }
        }
    }

    fn scan_inline_flags(
        &mut self,
        opening: usize,
        end: usize,
        groups: &mut Vec<GroupFrame>,
    ) -> Option<usize> {
        let bytes = self.input.as_bytes();
        let mut cursor = opening + 2;
        let flag_start = cursor;
        while cursor < end && (bytes[cursor].is_ascii_alphabetic() || bytes[cursor] == b'-') {
            cursor += 1;
        }
        if cursor == flag_start || !matches!(bytes.get(cursor), Some(b':' | b')')) {
            return None;
        }
        self.push_capability(
            RegexCapability::InlineFlags,
            span(opening, cursor + 1),
            None,
        );
        self.validate_inline_flags(flag_start, cursor);
        if bytes[cursor] == b':' {
            groups.push(GroupFrame {
                opening: span(opening, opening + 1),
                kind: GroupKind::InlineFlags,
                capture_number: None,
                capture_name: None,
            });
        }
        Some(cursor + 1)
    }

    fn validate_inline_flags(&mut self, start: usize, end: usize) {
        let mut seen = BTreeSet::new();
        let mut saw_hyphen = false;
        let mut flags_after_hyphen = 0_usize;
        let mut index = start;
        while index < end {
            let byte = self.input.as_bytes()[index];
            if byte == b'-' {
                if saw_hyphen {
                    self.structural_issue(
                        RegexIssueKind::InvalidFlag,
                        span(index, index + 1),
                        "inline regex flags may contain at most one `-`",
                    );
                } else {
                    saw_hyphen = true;
                }
                index += 1;
                continue;
            }
            if saw_hyphen {
                flags_after_hyphen += 1;
            }
            let character = char::from(byte);
            let flag_span = span(index, index + 1);
            if !self.profile.allowed_inline_flags().contains(character) {
                self.structural_issue(
                    RegexIssueKind::InvalidFlag,
                    flag_span,
                    format!("inline flag `{character}` is not allowed by the regex profile"),
                );
            }
            if !seen.insert(character) {
                self.structural_issue(
                    RegexIssueKind::DuplicateFlag,
                    flag_span,
                    format!("duplicate inline regex flag `{character}`"),
                );
            }
            if self.profile.unicode_flags_conflict() && character == 'u' && seen.contains(&'v')
                || self.profile.unicode_flags_conflict() && character == 'v' && seen.contains(&'u')
            {
                self.structural_issue(
                    RegexIssueKind::InvalidFlag,
                    flag_span,
                    "inline regex flags `u` and `v` are mutually exclusive",
                );
            }
            index += 1;
        }
        if saw_hyphen && flags_after_hyphen == 0 {
            let hyphen = start
                + self.input.as_bytes()[start..end]
                    .iter()
                    .position(|byte| *byte == b'-')
                    .expect("inline flag separator was seen");
            self.structural_issue(
                RegexIssueKind::InvalidFlag,
                span(hyphen, hyphen + 1),
                "inline flag `-` must be followed by at least one flag",
            );
        }
    }
}

fn group_name_validity(
    name: &str,
    dialect: RegexDialect,
    style: RegexNamedGroupStyle,
) -> GroupNameValidity {
    if name.contains('\\') {
        return GroupNameValidity::Unknown;
    }
    if !name.is_ascii() {
        return GroupNameValidity::Unknown;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return GroupNameValidity::Invalid;
    };
    let ecmascript_name = matches!(dialect, RegexDialect::EcmaScript | RegexDialect::WebKit)
        && style == RegexNamedGroupStyle::EcmaScript;
    let first_valid = first == '_' || first.is_alphabetic() || ecmascript_name && first == '$';
    let rest_valid = chars.all(|character| {
        character == '_' || character.is_alphanumeric() || ecmascript_name && character == '$'
    });
    if first_valid && rest_valid {
        GroupNameValidity::Valid
    } else {
        GroupNameValidity::Invalid
    }
}

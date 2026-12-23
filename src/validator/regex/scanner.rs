use std::collections::{BTreeMap, BTreeSet};

use super::alternations::translated_estimate;
use super::model::{
    RegexAnalysis, RegexCapabilityUse, RegexExtraction, RegexIssue, RegexIssueKind,
    RegexIssueSeverity, RegexLiteral, RegexNamedGroup, RegexQuantifier,
};
use super::shared::{char_width, span};
use super::{
    CapabilitySupport, RegexCapability, RegexContext, RegexDialect, RegexProfile,
    RegexQuantifierKind, RegexSpan,
};

#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum GroupKind {
    Capture,
    NonCapturing,
    Lookaround,
    Named,
    InlineFlags,
    Unsupported,
}

pub(super) struct GroupFrame {
    pub(super) opening: RegexSpan,
    pub(super) kind: GroupKind,
    pub(super) capture_number: Option<usize>,
    pub(super) capture_name: Option<String>,
}

pub(super) struct NumericReferenceUse {
    pub(super) span: RegexSpan,
    pub(super) number: Option<usize>,
    pub(super) resolved_when_seen: bool,
}

pub(super) struct NamedReferenceUse {
    pub(super) span: RegexSpan,
    pub(super) name: Option<String>,
    pub(super) resolved_when_seen: bool,
}

pub(super) struct Scanner<'a> {
    pub(super) input: &'a str,
    pub(super) profile: &'a RegexProfile,
    pub(super) literal: &'a RegexLiteral,
    pub(super) unicode_semantics: bool,
    pub(super) v_mode: bool,
    pub(super) issues: Vec<(usize, RegexIssue)>,
    pub(super) capabilities: Vec<(usize, RegexCapabilityUse)>,
    pub(super) quantifiers: Vec<(usize, RegexQuantifier)>,
    pub(super) named_groups: Vec<(usize, RegexNamedGroup)>,
    pub(super) alternation_count: usize,
    pub(super) capture_count: usize,
    pub(super) closed_captures: BTreeSet<usize>,
    pub(super) named_captures: BTreeMap<String, RegexSpan>,
    pub(super) closed_named_captures: BTreeSet<String>,
    pub(super) uncertain_capture_name: bool,
    pub(super) numeric_references: Vec<NumericReferenceUse>,
    pub(super) named_references: Vec<NamedReferenceUse>,
    pub(super) issue_order: usize,
    pub(super) capability_order: usize,
    pub(super) quantifier_order: usize,
    pub(super) named_group_order: usize,
}

fn translated_pattern_estimate(pattern: &str) -> Option<(usize, usize)> {
    #[derive(Clone)]
    enum Atom {
        Wide,
        Class {
            ranges: Vec<(u8, u8)>,
            negated: bool,
            length: usize,
        },
        Literal {
            byte: u8,
            length: usize,
        },
    }

    fn class_contains(class: &[(u8, u8)], byte: u8) -> bool {
        class
            .iter()
            .any(|(start, end)| (*start..=*end).contains(&byte))
    }

    fn parse_class(bytes: &[u8], start: usize) -> Option<(Atom, usize)> {
        let negated = bytes.get(start + 1) == Some(&b'^');
        let mut ranges = Vec::new();
        let mut index = start + 1 + usize::from(negated);
        while index < bytes.len() {
            match bytes[index] {
                b']' => {
                    let length = if negated {
                        3 + ranges
                            .iter()
                            .map(|(start, end)| usize::from(start != end) * 2 + 1)
                            .sum::<usize>()
                    } else {
                        2 + ranges
                            .iter()
                            .map(|(start, end)| usize::from(start != end) * 2 + 1)
                            .sum::<usize>()
                    };
                    return Some((
                        Atom::Class {
                            ranges,
                            negated,
                            length,
                        },
                        index + 1,
                    ));
                }
                b'\\' => {
                    index += 1;
                    let escaped = *bytes.get(index)?;
                    match escaped {
                        b'd' => ranges.push((b'0', b'9')),
                        b'w' => {
                            ranges.extend([(b'a', b'z'), (b'A', b'Z'), (b'0', b'9'), (b'_', b'_')]);
                        }
                        b'S' => {
                            return Some((
                                Atom::Wide,
                                bytes[index..].iter().position(|x| *x == b']')? + index + 1,
                            ));
                        }
                        byte => ranges.push((byte, byte)),
                    }
                    index += 1;
                }
                byte => {
                    if bytes.get(index + 1) == Some(&b'-')
                        && bytes.get(index + 2).is_some_and(|end| *end != b']')
                    {
                        ranges.push((byte, *bytes.get(index + 2)?));
                        index += 3;
                    } else {
                        ranges.push((byte, byte));
                        index += 1;
                    }
                }
            }
        }
        None
    }

    fn repeat_count(bytes: &[u8], index: usize) -> Option<(usize, usize, usize, bool)> {
        match bytes.get(index).copied() {
            Some(b'?') => Some((1, 1, index + 1, false)),
            Some(b'*') => Some((0, 1, index + 1, true)),
            Some(b'+') => Some((1, 1, index + 1, true)),
            Some(b'{') => {
                let end = bytes[index + 1..].iter().position(|byte| *byte == b'}')? + index + 1;
                let body = &bytes[index + 1..end];
                let fields = body.split(|byte| *byte == b',').collect::<Vec<_>>();
                let minimum: usize = std::str::from_utf8(fields.first()?).ok()?.parse().ok()?;
                let maximum = if fields.len() == 1 {
                    minimum
                } else if fields[1].is_empty() {
                    minimum.max(1)
                } else {
                    std::str::from_utf8(fields[1]).ok()?.parse::<usize>().ok()?
                };
                let extra = fields.len().saturating_sub(1);
                if extra > 1 {
                    return None;
                }
                let lazy = bytes.get(end + 1) == Some(&b'?');
                Some((
                    maximum,
                    maximum.saturating_sub(minimum),
                    end + 1 + usize::from(lazy),
                    fields.len() == 2 && fields[1].is_empty(),
                ))
            }
            _ => Some((1, 0, index, false)),
        }
    }

    let bytes = pattern.as_bytes();
    if !pattern.is_ascii() {
        return None;
    }
    let mut anchored = bytes.first() == Some(&b'^');
    let mut has_prefix = false;
    let mut previous_literal = None;
    let mut leading_class = None;
    let mut index = usize::from(anchored);
    let mut steps = 0usize;
    let mut length = 0usize;
    while index < bytes.len() {
        let (atom, atom_end) = match bytes[index] {
            b'.' => (Atom::Wide, index + 1),
            b'[' => {
                let (atom, end) = parse_class(bytes, index)?;
                (atom, end)
            }
            b'\\' => {
                let escaped = *bytes.get(index + 1)?;
                let end = index + 2;
                match escaped {
                    b'd' => (
                        Atom::Class {
                            ranges: vec![(b'0', b'9')],
                            negated: false,
                            length: 5,
                        },
                        end,
                    ),
                    b'D' => (
                        Atom::Class {
                            ranges: vec![(b'0', b'9')],
                            negated: true,
                            length: 6,
                        },
                        end,
                    ),
                    b'w' => (
                        Atom::Class {
                            ranges: vec![(b'a', b'z'), (b'A', b'Z'), (b'0', b'9'), (b'_', b'_')],
                            negated: false,
                            length: 13,
                        },
                        end,
                    ),
                    b'W' => (
                        Atom::Class {
                            ranges: vec![(b'a', b'z'), (b'A', b'Z'), (b'0', b'9'), (b'_', b'_')],
                            negated: true,
                            length: 14,
                        },
                        end,
                    ),
                    b'S' => (Atom::Wide, end),
                    byte => (Atom::Literal { byte, length: 2 }, end),
                }
            }
            b'(' | b')' | b'|' => return None,
            b'^' | b'$' => {
                index += 1;
                continue;
            }
            byte => (Atom::Literal { byte, length: 1 }, index + 1),
        };
        let (copies, optional_suffix, next, unbounded) = repeat_count(bytes, atom_end)?;
        let fixed_copies = copies.saturating_sub(usize::from(unbounded));
        for _ in 0..fixed_copies {
            match &atom {
                Atom::Wide => {
                    steps = steps.saturating_add(1);
                    has_prefix = true;
                    previous_literal = None;
                    leading_class = None;
                }
                Atom::Class {
                    ranges, negated, ..
                } => {
                    if *negated {
                        steps = steps.saturating_add(1);
                    } else if !has_prefix {
                        if leading_class
                            .as_ref()
                            .is_none_or(|previous| previous == ranges)
                        {
                            leading_class = Some(ranges.clone());
                        } else {
                            has_prefix = true;
                            leading_class = None;
                            if !anchored {
                                steps = steps.saturating_add(1);
                            }
                        }
                    } else if !anchored
                        && previous_literal.is_none_or(|byte| class_contains(ranges, byte))
                    {
                        steps = steps.saturating_add(1);
                    }
                }
                Atom::Literal { byte, .. } => {
                    has_prefix = true;
                    previous_literal = Some(*byte);
                    leading_class = None;
                }
            }
        }
        if unbounded {
            anchored = false;
            has_prefix = true;
            previous_literal = None;
            leading_class = None;
        }
        let atom_length = match &atom {
            Atom::Wide | Atom::Literal { length: 1, .. } => 1,
            Atom::Class { length, .. } | Atom::Literal { length, .. } => *length,
        };
        length = length.saturating_add(
            atom_length
                .saturating_mul(copies)
                .saturating_add(optional_suffix)
                .saturating_add(usize::from(copies == 0 && unbounded)),
        );
        index = next;
    }
    Some((steps, length))
}

impl<'a> Scanner<'a> {
    pub(super) fn new(
        input: &'a str,
        profile: &'a RegexProfile,
        literal: &'a RegexLiteral,
    ) -> Self {
        let flags = literal.flags_span();
        let ecmascript = profile.dialect().uses_ecmascript_literal_semantics();
        let v_mode = ecmascript && input[flags.range()].bytes().any(|flag| flag == b'v');
        let unicode_semantics = profile.unicode_semantics()
            || v_mode
            || ecmascript && input[flags.range()].bytes().any(|flag| flag == b'u');
        Self {
            input,
            profile,
            literal,
            unicode_semantics,
            v_mode,
            issues: Vec::new(),
            capabilities: Vec::new(),
            quantifiers: Vec::new(),
            named_groups: Vec::new(),
            alternation_count: 0,
            capture_count: 0,
            closed_captures: BTreeSet::new(),
            named_captures: BTreeMap::new(),
            closed_named_captures: BTreeSet::new(),
            uncertain_capture_name: false,
            numeric_references: Vec::new(),
            named_references: Vec::new(),
            issue_order: 0,
            capability_order: 0,
            quantifier_order: 0,
            named_group_order: 0,
        }
    }

    pub(super) fn finish(mut self, context: RegexContext, dialect: RegexDialect) -> RegexAnalysis {
        let literal = self.literal.clone();
        self.issues
            .sort_by_key(|(order, issue)| (issue.span.start(), issue.span.end(), *order));
        self.capabilities
            .sort_by_key(|(order, usage)| (usage.span.start(), usage.span.end(), *order));
        self.quantifiers.sort_by_key(|(order, quantifier)| {
            (quantifier.span.start(), quantifier.span.end(), *order)
        });
        self.named_groups
            .sort_by_key(|(order, group)| (group.span.start(), group.span.end(), *order));
        RegexAnalysis {
            context,
            dialect,
            extraction: RegexExtraction::Literal(literal),
            issues: self.issues.into_iter().map(|(_, issue)| issue).collect(),
            capabilities: self
                .capabilities
                .into_iter()
                .map(|(_, usage)| usage)
                .collect(),
            quantifiers: self
                .quantifiers
                .into_iter()
                .map(|(_, quantifier)| quantifier)
                .collect(),
            named_groups: self
                .named_groups
                .into_iter()
                .map(|(_, group)| group)
                .collect(),
        }
    }

    pub(super) fn structural_issue(
        &mut self,
        kind: RegexIssueKind,
        span: RegexSpan,
        message: impl Into<String>,
    ) {
        self.push_issue(RegexIssue {
            kind,
            severity: RegexIssueSeverity::Error,
            span,
            message: message.into(),
            capability: None,
            support: None,
        });
    }

    pub(super) fn push_issue(&mut self, issue: RegexIssue) {
        let order = self.issue_order;
        self.issue_order += 1;
        self.issues.push((order, issue));
    }

    pub(super) fn push_capability(
        &mut self,
        capability: RegexCapability,
        span: RegexSpan,
        support_override: Option<CapabilitySupport>,
    ) -> CapabilitySupport {
        let support =
            support_override.unwrap_or_else(|| self.profile.capability_support(capability));
        let order = self.capability_order;
        self.capability_order += 1;
        self.capabilities.push((
            order,
            RegexCapabilityUse {
                capability,
                support,
                span,
            },
        ));
        match support {
            CapabilitySupport::Unsupported | CapabilitySupport::Unknown => {
                let severity = if support == CapabilitySupport::Unsupported {
                    RegexIssueSeverity::Error
                } else {
                    RegexIssueSeverity::Warning
                };
                let kind = if capability.is_escape() {
                    RegexIssueKind::UnsupportedEscape
                } else {
                    RegexIssueKind::UnsupportedCapability
                };
                let adjective = if support == CapabilitySupport::Unsupported {
                    "unsupported"
                } else {
                    "of unknown support"
                };
                self.push_issue(RegexIssue {
                    kind,
                    severity,
                    span,
                    message: format!(
                        "{} is {} in the {} regex profile",
                        capability.name(),
                        adjective,
                        self.profile.dialect().name()
                    ),
                    capability: Some(capability),
                    support: Some(support),
                });
            }
            CapabilitySupport::Supported | CapabilitySupport::NotApplicable => {}
        }
        support
    }

    pub(super) fn push_quantifier(&mut self, quantifier: RegexQuantifier) {
        let order = self.quantifier_order;
        self.quantifier_order += 1;
        self.quantifiers.push((order, quantifier));
    }

    pub(super) fn push_named_group(&mut self, group: RegexNamedGroup) {
        let order = self.named_group_order;
        self.named_group_order += 1;
        self.named_groups.push((order, group));
    }

    pub(super) fn validate_flags(&mut self, flags: RegexSpan) {
        if flags.is_empty() {
            return;
        }
        let source = &self.input[flags.range()];
        let mut seen = BTreeSet::new();
        let mut index = 0;
        while index < source.len() {
            let character = source[index..]
                .chars()
                .next()
                .expect("flag iteration stays on a character boundary");
            let width = character.len_utf8();
            let absolute = span(flags.start() + index, flags.start() + index + width);
            let allowed = character.is_ascii() && self.profile.allowed_flags().contains(character);
            if !allowed {
                self.structural_issue(
                    RegexIssueKind::InvalidFlag,
                    absolute,
                    format!("flag `{character}` is not allowed by the regex profile"),
                );
            }
            if !seen.insert(character) {
                self.structural_issue(
                    RegexIssueKind::DuplicateFlag,
                    absolute,
                    format!("duplicate regex flag `{character}`"),
                );
            }
            if self.profile.unicode_flags_conflict() && character == 'u' && seen.contains(&'v')
                || self.profile.unicode_flags_conflict() && character == 'v' && seen.contains(&'u')
            {
                self.structural_issue(
                    RegexIssueKind::InvalidFlag,
                    absolute,
                    "regex flags `u` and `v` are mutually exclusive",
                );
            }
            index += width;
        }
    }

    pub(super) fn scan_pattern(&mut self) {
        let bytes = self.input.as_bytes();
        let pattern = self.literal.pattern_span();
        let mut index = pattern.start();
        let end = pattern.end();
        let mut groups: Vec<GroupFrame> = Vec::new();
        let mut class_start = None;
        let mut class_depth = 0_usize;
        let mut quantifiable = false;

        if self.profile.ascii_only()
            && let Some(relative) = self.input[pattern.range()]
                .bytes()
                .position(|byte| !byte.is_ascii())
        {
            let position = pattern.start() + relative;
            let width = self.input[position..]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
            self.push_issue(RegexIssue {
                kind: RegexIssueKind::TranslationLimit,
                severity: RegexIssueSeverity::Error,
                span: span(position, position + width),
                message: "non-ASCII pattern text is unsupported by the regex translation profile"
                    .to_owned(),
                capability: None,
                support: Some(CapabilitySupport::Unsupported),
            });
        }
        if let (Some(maximum), Some(alternatives)) = (
            self.profile.maximum_alternations(),
            translated_estimate(&self.input[pattern.range()]),
        ) && alternatives > maximum
        {
            self.push_issue(RegexIssue {
                kind: RegexIssueKind::TranslationLimit,
                severity: RegexIssueSeverity::Error,
                span: pattern,
                message: format!(
                    "translated regex alternatives {alternatives} exceed the admitted {maximum}"
                ),
                capability: Some(RegexCapability::Alternation),
                support: Some(CapabilitySupport::Unsupported),
            });
        }
        let estimate = translated_pattern_estimate(&self.input[pattern.range()]);
        if let (Some(maximum), Some((steps, _))) =
            (self.profile.maximum_wide_steps(), estimate.as_ref())
            && *steps > maximum
        {
            self.push_issue(RegexIssue {
                kind: RegexIssueKind::TranslationLimit,
                severity: RegexIssueSeverity::Error,
                span: pattern,
                message: format!(
                    "translated pattern has {steps} wide steps beyond the admitted {maximum}"
                ),
                capability: None,
                support: Some(CapabilitySupport::Unsupported),
            });
        }
        if let Some(maximum) = self.profile.maximum_pattern_length() {
            match estimate.as_ref() {
                Some((_, length)) if *length > maximum => self.push_issue(RegexIssue {
                    kind: RegexIssueKind::TranslationLimit,
                    severity: RegexIssueSeverity::Error,
                    span: pattern,
                    message: format!(
                        "translated pattern length {length} exceeds the admitted {maximum}"
                    ),
                    capability: None,
                    support: Some(CapabilitySupport::Unsupported),
                }),
                None => self.push_issue(RegexIssue {
                    kind: RegexIssueKind::TranslationLimit,
                    severity: RegexIssueSeverity::Warning,
                    span: pattern,
                    message: "translated pattern size and wide-step count could not be proven"
                        .to_owned(),
                    capability: None,
                    support: Some(CapabilitySupport::Unknown),
                }),
                _ => {}
            }
        }

        while index < end {
            if class_start.is_some() {
                match bytes[index] {
                    b'\\' => {
                        let (next, _) =
                            self.scan_escape_with_quantifiability(index, end, true, groups.len());
                        index = next;
                    }
                    b'[' if self.v_mode => {
                        class_depth += 1;
                        index += 1;
                    }
                    b']' => {
                        class_depth -= 1;
                        if class_depth == 0 {
                            if let Some(opening) = class_start {
                                if self.v_mode {
                                    self.push_capability(
                                        RegexCapability::CharacterClassRange,
                                        span(opening, index + 1),
                                        Some(CapabilitySupport::Unknown),
                                    );
                                } else {
                                    self.scan_character_class_ranges(opening, index);
                                }
                            }
                            class_start = None;
                            quantifiable = true;
                        }
                        index += 1;
                    }
                    _ => {
                        index += char_width(self.input, index);
                    }
                }
                continue;
            }

            match bytes[index] {
                b'[' => {
                    class_start = Some(index);
                    class_depth = 1;
                    quantifiable = false;
                    index += 1;
                }
                b'\\' => {
                    let (next, escaped_kind) =
                        self.scan_escape_with_quantifiability(index, end, false, groups.len());
                    index = next;
                    quantifiable = escaped_kind;
                }
                b'(' => {
                    if self
                        .profile
                        .maximum_group_depth()
                        .is_some_and(|maximum| groups.len() >= maximum)
                    {
                        self.push_issue(RegexIssue {
                            kind: RegexIssueKind::TranslationLimit,
                            severity: RegexIssueSeverity::Error,
                            span: span(index, index + 1),
                            message: "group nesting exceeds the regex translation profile limit"
                                .to_owned(),
                            capability: None,
                            support: Some(CapabilitySupport::Unsupported),
                        });
                    }
                    let is_named_backreference = bytes.get(index + 2..index + 4) == Some(b"P=");
                    let next = self.scan_open_group(index, end, &mut groups);
                    if next <= index {
                        index += 1;
                    } else {
                        index = next;
                    }
                    quantifiable = is_named_backreference;
                }
                b')' => {
                    if let Some(group) = groups.pop() {
                        if let Some(number) = group.capture_number {
                            self.closed_captures.insert(number);
                            if let Some(name) = group.capture_name {
                                self.closed_named_captures.insert(name);
                            }
                        }
                        quantifiable = group.kind != GroupKind::Lookaround;
                    } else {
                        self.structural_issue(
                            RegexIssueKind::UnexpectedClosingGroup,
                            span(index, index + 1),
                            "closing `)` has no matching group",
                        );
                        quantifiable = false;
                    }
                    index += 1;
                }
                b'/' => {
                    self.structural_issue(
                        RegexIssueKind::InvalidEnvelope,
                        span(index, index + 1),
                        "slash-delimited pattern body contains an unescaped `/`",
                    );
                    quantifiable = true;
                    index += 1;
                }
                b'|' => {
                    self.alternation_count += 1;
                    let support = self
                        .profile
                        .maximum_alternations()
                        .filter(|maximum| self.alternation_count >= *maximum)
                        .map(|_| CapabilitySupport::Unsupported);
                    self.push_capability(
                        RegexCapability::Alternation,
                        span(index, index + 1),
                        support,
                    );
                    quantifiable = false;
                    index += 1;
                }
                b'*' => {
                    self.scan_simple_quantifier(
                        index,
                        end,
                        RegexQuantifierKind::ZeroOrMore,
                        quantifiable,
                        &mut quantifiable,
                    );
                    index = self.quantifier_end(index, end);
                }
                b'+' => {
                    self.scan_simple_quantifier(
                        index,
                        end,
                        RegexQuantifierKind::OneOrMore,
                        quantifiable,
                        &mut quantifiable,
                    );
                    index = self.quantifier_end(index, end);
                }
                b'?' => {
                    self.scan_simple_quantifier(
                        index,
                        end,
                        RegexQuantifierKind::Optional,
                        quantifiable,
                        &mut quantifiable,
                    );
                    index = self.quantifier_end(index, end);
                }
                b'{' => {
                    index = self.scan_brace_quantifier(index, end, quantifiable, &mut quantifiable);
                }
                b'^' | b'$' => {
                    quantifiable = false;
                    index += 1;
                }
                b']' if self.strict_unicode_syntax() => {
                    self.structural_issue(
                        RegexIssueKind::UnexpectedClosingClass,
                        span(index, index + 1),
                        "closing `]` has no matching character class in Unicode mode",
                    );
                    quantifiable = true;
                    index += 1;
                }
                b'}' if self.strict_unicode_syntax() => {
                    self.structural_issue(
                        RegexIssueKind::UnexpectedClosingBrace,
                        span(index, index + 1),
                        "closing `}` has no matching quantifier in Unicode mode",
                    );
                    quantifiable = true;
                    index += 1;
                }
                b']' | b'}' => {
                    quantifiable = true;
                    index += 1;
                }
                _ => {
                    quantifiable = true;
                    index += char_width(self.input, index);
                }
            }
        }

        if let Some(opening) = class_start {
            self.structural_issue(
                RegexIssueKind::UnclosedClass,
                span(opening, opening + 1),
                "character class has no closing `]`",
            );
        }
        for group in groups {
            self.structural_issue(
                RegexIssueKind::UnclosedGroup,
                group.opening,
                match group.kind {
                    GroupKind::Capture => "capturing group has no closing `)`",
                    GroupKind::NonCapturing => "non-capturing group has no closing `)`",
                    GroupKind::Lookaround => "lookaround group has no closing `)`",
                    GroupKind::Named => "named capture has no closing `)`",
                    GroupKind::InlineFlags => "inline-flag group has no closing `)`",
                    GroupKind::Unsupported => "group construct has no closing `)`",
                },
            );
        }
        self.resolve_references();
    }

    pub(super) fn strict_unicode_syntax(&self) -> bool {
        self.profile.dialect().uses_ecmascript_literal_semantics() && self.unicode_semantics
    }

    pub(super) fn scan_replacement(&mut self, replacement: RegexSpan) {
        let bytes = self.input.as_bytes();
        let mut index = replacement.start();
        let is_ecmascript = self.profile.dialect().uses_ecmascript_literal_semantics();
        while index < replacement.end() {
            if bytes[index] == b'\\' {
                if !is_ecmascript
                    && bytes.get(index + 1) == Some(&b'$')
                    && bytes.get(index + 2).is_some_and(u8::is_ascii_digit)
                {
                    index += 1;
                    continue;
                }
                index += 1;
                if index < replacement.end() {
                    index += char_width(self.input, index);
                }
                continue;
            }
            if bytes[index] != b'$' {
                index += char_width(self.input, index);
                continue;
            }
            let Some(next) = bytes.get(index + 1).copied() else {
                break;
            };
            match next {
                b'$' => {
                    self.push_capability(
                        RegexCapability::ReplacementCapture,
                        span(index, index + 2),
                        Some(CapabilitySupport::NotApplicable),
                    );
                    index += 2;
                }
                b'&' | b'`' | b'\'' => {
                    self.push_capability(
                        RegexCapability::ReplacementSpecialCapture,
                        span(index, index + 2),
                        None,
                    );
                    index += 2;
                }
                b'0'..=b'9' => {
                    let first_end = index + 2;
                    let first = usize::from(next - b'0');
                    let two_digit_end = (first_end < replacement.end()
                        && bytes[first_end].is_ascii_digit())
                    .then_some(first_end + 1);
                    let (capture_end, active) = if is_ecmascript {
                        if let Some(two_digit_end) = two_digit_end {
                            let two_digit = first
                                .saturating_mul(10)
                                .saturating_add(usize::from(bytes[first_end] - b'0'));
                            if two_digit > 0 && two_digit <= self.capture_count {
                                (two_digit_end, true)
                            } else if first > 0 && first <= self.capture_count {
                                (first_end, true)
                            } else {
                                (two_digit_end, false)
                            }
                        } else {
                            (first_end, first > 0 && first <= self.capture_count)
                        }
                    } else {
                        (two_digit_end.unwrap_or(first_end), true)
                    };
                    let capability = if !is_ecmascript && first == 0 {
                        RegexCapability::ReplacementSpecialCapture
                    } else if capture_end - index > 2 {
                        RegexCapability::ReplacementMultiDigitCapture
                    } else {
                        RegexCapability::ReplacementCapture
                    };
                    self.push_capability(
                        capability,
                        span(index, capture_end),
                        if active {
                            None
                        } else {
                            Some(CapabilitySupport::NotApplicable)
                        },
                    );
                    index = capture_end;
                }
                b'<' => {
                    let name_start = index + 2;
                    let Some(relative_end) = bytes[name_start..replacement.end()]
                        .iter()
                        .position(|byte| *byte == b'>')
                    else {
                        index += 1;
                        continue;
                    };
                    let name_end = name_start + relative_end;
                    let capture_end = name_end + 1;
                    let support = if is_ecmascript {
                        let name = &self.input[name_start..name_end];
                        if self.named_captures.contains_key(name) {
                            None
                        } else if self.uncertain_capture_name {
                            Some(CapabilitySupport::Unknown)
                        } else {
                            Some(CapabilitySupport::NotApplicable)
                        }
                    } else {
                        None
                    };
                    self.push_capability(
                        RegexCapability::ReplacementNamedCapture,
                        span(index, capture_end),
                        support,
                    );
                    index = capture_end;
                }
                b'{' => {
                    let name_start = index + 2;
                    let capture_end = bytes[name_start..replacement.end()]
                        .iter()
                        .position(|byte| *byte == b'}')
                        .map_or(index + 1, |relative| name_start + relative + 1);
                    self.push_capability(
                        RegexCapability::ReplacementCapture,
                        span(index, capture_end),
                        is_ecmascript.then_some(CapabilitySupport::NotApplicable),
                    );
                    index = capture_end;
                }
                _ => {
                    if !is_ecmascript {
                        index += 1;
                    } else {
                        index += char_width(self.input, index);
                    }
                }
            }
        }
    }
}

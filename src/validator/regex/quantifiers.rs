use super::scanner::Scanner;
use super::shared::span;
use super::{
    CapabilitySupport, RegexBraceQuantifierPolicy, RegexCapability, RegexCapabilityUse, RegexIssue,
    RegexIssueKind, RegexIssueSeverity, RegexQuantifier, RegexQuantifierKind,
};

impl<'a> Scanner<'a> {
    pub(super) fn scan_simple_quantifier(
        &mut self,
        index: usize,
        end: usize,
        kind: RegexQuantifierKind,
        had_atom: bool,
        quantifiable: &mut bool,
    ) {
        let mut quantifier_end = index + 1;
        let lazy = self.input.as_bytes().get(quantifier_end) == Some(&b'?') && quantifier_end < end;
        if lazy {
            quantifier_end += 1;
        }
        let (minimum, maximum) = match kind {
            RegexQuantifierKind::ZeroOrMore => (0, None),
            RegexQuantifierKind::OneOrMore => (1, None),
            RegexQuantifierKind::Optional => (0, Some(1)),
            RegexQuantifierKind::Exact
            | RegexQuantifierKind::AtLeast
            | RegexQuantifierKind::Range
            | RegexQuantifierKind::Ambiguous => unreachable!("non-simple quantifier kind"),
        };
        self.push_quantifier(RegexQuantifier {
            kind,
            span: span(index, quantifier_end),
            minimum: Some(minimum),
            maximum,
            lazy,
        });
        if !had_atom {
            self.structural_issue(
                RegexIssueKind::MalformedQuantifier,
                span(index, quantifier_end),
                "quantifier has no preceding repeatable atom",
            );
        }
        *quantifiable = false;
    }

    pub(super) fn quantifier_end(&self, index: usize, end: usize) -> usize {
        let next = index + 1;
        if next < end && self.input.as_bytes()[next] == b'?' {
            next + 1
        } else {
            next
        }
    }

    pub(super) fn scan_brace_quantifier(
        &mut self,
        opening: usize,
        end: usize,
        had_atom: bool,
        quantifiable: &mut bool,
    ) -> usize {
        let bytes = self.input.as_bytes();
        let policy = self.effective_brace_quantifier_policy();
        let first = bytes.get(opening + 1).copied();
        let candidate = first.is_some_and(|byte| byte.is_ascii_digit() || byte == b',');
        if !candidate && policy == RegexBraceQuantifierPolicy::LegacyLiteral {
            return opening + 1;
        }
        let Some(relative_close) = self.input[opening + 1..end].find('}') else {
            if candidate || policy != RegexBraceQuantifierPolicy::LegacyLiteral {
                self.classify_unrecognized_brace(
                    opening,
                    end,
                    had_atom,
                    RegexIssueKind::MalformedQuantifier,
                    "incomplete brace quantifier has profile-dependent syntax",
                );
                return end;
            }
            return opening + 1;
        };
        let close = opening + 1 + relative_close;
        let body = &self.input[opening + 1..close];
        if body.is_empty() || body.starts_with(',') {
            self.classify_unrecognized_brace(
                opening,
                close + 1,
                had_atom,
                RegexIssueKind::AmbiguousQuantifier,
                "ambiguous brace text has profile-dependent literal or quantifier syntax",
            );
            return close + 1;
        }
        if !body.as_bytes()[0].is_ascii_digit() {
            if policy != RegexBraceQuantifierPolicy::LegacyLiteral {
                self.classify_unrecognized_brace(
                    opening,
                    close + 1,
                    had_atom,
                    RegexIssueKind::MalformedQuantifier,
                    "brace text is not a valid strict quantifier",
                );
                return close + 1;
            }
            return opening + 1;
        }
        let Some(parsed) = parse_counted_quantifier(body) else {
            self.classify_unrecognized_brace(
                opening,
                close + 1,
                had_atom,
                RegexIssueKind::MalformedQuantifier,
                "brace quantifier is malformed or has profile-dependent literal syntax",
            );
            return close + 1;
        };
        if parsed.minimum_is_greater_than_maximum() {
            self.structural_issue(
                RegexIssueKind::MalformedQuantifier,
                span(opening, close + 1),
                "quantifier maximum is smaller than its minimum",
            );
            return close + 1;
        }
        let mut quantifier_end = close + 1;
        let lazy = bytes.get(quantifier_end) == Some(&b'?') && quantifier_end < end;
        if lazy {
            quantifier_end += 1;
        }
        self.push_quantifier(RegexQuantifier {
            kind: parsed.kind,
            span: span(opening, quantifier_end),
            minimum: Some(parsed.minimum),
            maximum: parsed.maximum,
            lazy,
        });
        let effective_maximum = parsed.maximum.unwrap_or(parsed.minimum);
        let any_atom = opening > self.literal.pattern_span().start()
            && bytes[opening - 1] == b'.'
            && bytes
                .get(opening.wrapping_sub(2))
                .is_none_or(|byte| *byte != b'\\');
        let exceeds_bound = self
            .profile
            .maximum_counted_repetition()
            .is_some_and(|maximum| effective_maximum > maximum)
            || any_atom
                && self
                    .profile
                    .maximum_any_counted_repetition()
                    .is_some_and(|maximum| effective_maximum > maximum);
        self.push_capability(
            RegexCapability::CountedRepetition,
            span(opening, quantifier_end),
            exceeds_bound.then_some(CapabilitySupport::Unsupported),
        );
        if !had_atom {
            self.structural_issue(
                RegexIssueKind::MalformedQuantifier,
                span(opening, quantifier_end),
                "counted quantifier has no preceding repeatable atom",
            );
        }

        *quantifiable = false;
        quantifier_end
    }

    fn classify_unrecognized_brace(
        &mut self,
        start: usize,
        end: usize,
        had_atom: bool,
        issue_kind: RegexIssueKind,
        message: &'static str,
    ) {
        self.push_quantifier(RegexQuantifier {
            kind: RegexQuantifierKind::Ambiguous,
            span: span(start, end),
            minimum: None,
            maximum: None,
            lazy: false,
        });
        let policy = self.effective_brace_quantifier_policy();
        match policy {
            RegexBraceQuantifierPolicy::Strict => {
                self.push_issue(RegexIssue {
                    kind: issue_kind,
                    severity: RegexIssueSeverity::Error,
                    span: span(start, end),
                    message: message.to_owned(),
                    capability: Some(RegexCapability::AmbiguousBraceQuantifier),
                    support: Some(CapabilitySupport::Unsupported),
                });
                let order = self.capability_order;
                self.capability_order += 1;
                self.capabilities.push((
                    order,
                    RegexCapabilityUse {
                        capability: RegexCapability::AmbiguousBraceQuantifier,
                        support: CapabilitySupport::Unsupported,
                        span: span(start, end),
                    },
                ));
            }
            RegexBraceQuantifierPolicy::LegacyLiteral => {
                let order = self.capability_order;
                self.capability_order += 1;
                self.capabilities.push((
                    order,
                    RegexCapabilityUse {
                        capability: RegexCapability::AmbiguousBraceQuantifier,
                        support: CapabilitySupport::NotApplicable,
                        span: span(start, end),
                    },
                ));
            }
            RegexBraceQuantifierPolicy::Unknown => {
                self.push_issue(RegexIssue {
                    kind: issue_kind,
                    severity: RegexIssueSeverity::Warning,
                    span: span(start, end),
                    message: message.to_owned(),
                    capability: Some(RegexCapability::AmbiguousBraceQuantifier),
                    support: Some(CapabilitySupport::Unknown),
                });
                let order = self.capability_order;
                self.capability_order += 1;
                self.capabilities.push((
                    order,
                    RegexCapabilityUse {
                        capability: RegexCapability::AmbiguousBraceQuantifier,
                        support: CapabilitySupport::Unknown,
                        span: span(start, end),
                    },
                ));
            }
        }

        if !had_atom && policy == RegexBraceQuantifierPolicy::Strict {
            self.structural_issue(
                RegexIssueKind::MalformedQuantifier,
                span(start, end),
                "ambiguous brace quantifier has no preceding atom",
            );
        }
    }

    fn effective_brace_quantifier_policy(&self) -> RegexBraceQuantifierPolicy {
        if self.profile.dialect().uses_ecmascript_literal_semantics() && self.unicode_semantics {
            RegexBraceQuantifierPolicy::Strict
        } else {
            self.profile.brace_quantifier_policy()
        }
    }
}

struct ParsedCountedQuantifier {
    kind: RegexQuantifierKind,
    minimum: usize,
    maximum: Option<usize>,
}

impl ParsedCountedQuantifier {
    const fn minimum_is_greater_than_maximum(&self) -> bool {
        match self.maximum {
            Some(maximum) => self.minimum > maximum,
            None => false,
        }
    }
}

fn parse_counted_quantifier(body: &str) -> Option<ParsedCountedQuantifier> {
    let bytes = body.as_bytes();
    let first_comma = bytes.iter().position(|byte| *byte == b',');
    match first_comma {
        None => {
            if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let minimum = body.parse().ok()?;
            Some(ParsedCountedQuantifier {
                kind: RegexQuantifierKind::Exact,
                minimum,
                maximum: Some(minimum),
            })
        }
        Some(comma) => {
            if comma == 0
                || !bytes[..comma].iter().all(u8::is_ascii_digit)
                || bytes[comma + 1..].iter().any(|byte| !byte.is_ascii_digit())
            {
                return None;
            }
            let minimum = body[..comma].parse().ok()?;
            if comma + 1 == body.len() {
                Some(ParsedCountedQuantifier {
                    kind: RegexQuantifierKind::AtLeast,
                    minimum,
                    maximum: None,
                })
            } else {
                Some(ParsedCountedQuantifier {
                    kind: RegexQuantifierKind::Range,
                    minimum,
                    maximum: Some(body[comma + 1..].parse().ok()?),
                })
            }
        }
    }
}

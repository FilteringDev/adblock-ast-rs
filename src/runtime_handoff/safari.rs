use crate::nodes::{
    CommentRule, FilterList, Parameter, PreProcessorCommentParams, PreProcessorCommentRule,
    QuoteKind, Rule,
};

use super::{RuntimeHandoffError, RuntimeHandoffErrorKind, error_at};

/// Maximum input rules admitted by the default AdGuard Safari list planner.
pub const MAX_SAFARI_PLAN_RULES: usize = 65_536;
/// Maximum nested `safari_cb_affinity` directives admitted by the planner.
pub const MAX_SAFARI_AFFINITY_DEPTH: usize = 4_096;

/// One named AdGuard Safari content-blocker slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SafariContentBlocker {
    /// The general content blocker.
    General,
    /// The privacy content blocker.
    Privacy,
    /// The social widgets and annoyances content blocker.
    Social,
    /// The other content blocker.
    Other,
    /// The custom content blocker.
    Custom,
    /// The security content blocker.
    Security,
}

impl SafariContentBlocker {
    /// Returns the directive spelling for this slot.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Privacy => "privacy",
            Self::Social => "social",
            Self::Other => "other",
            Self::Custom => "custom",
            Self::Security => "security",
        }
    }
}

/// The effective affinity for one planned rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafariAffinityScope {
    /// Use the default content-blocker slot owned by the host batch.
    Default,
    /// Deliver the rule to the exact named Safari slots.
    Slots(Vec<SafariContentBlocker>),
}

/// The delivery lane selected by the active Safari advanced directive.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SafariRuleLane {
    /// The native Safari content-blocker lane.
    Native,
    /// The host-owned advanced-protection lane.
    Advanced,
}

/// One retained source rule in a bounded AdGuard Safari list plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafariFilterListRulePlan {
    /// Source-order index in the input filter-list AST.
    pub source_index: usize,
    /// Complete owned source rule.
    pub source_rule: Rule,
    /// Effective affinity after nested directive processing.
    pub affinity: SafariAffinityScope,
    /// Native or advanced delivery lane selected for this host setting.
    pub lane: SafariRuleLane,
}

/// A source-ordered, host-owned AdGuard Safari filter-list plan.
///
/// Directive comments are interpreted but do not appear as plan entries. The
/// input AST is never mutated, and the plan is not JSON or an executable
/// browser/browser-extension payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafariFilterListPlan {
    /// Host setting used while selecting native/advanced-gated rules.
    pub advanced_blocking_enabled: bool,
    /// Retained rules in original filter-list order.
    pub rules: Vec<SafariFilterListRulePlan>,
}

impl SafariFilterListPlan {
    /// Returns retained rules in original source order.
    #[must_use]
    pub fn rules(&self) -> &[SafariFilterListRulePlan] {
        &self.rules
    }
}

/// Bounded options for interpreting AdGuard Safari list directives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafariListPlanOptions {
    /// Whether the host enables the advanced-protection delivery lane.
    pub advanced_blocking_enabled: bool,
    /// Whether the caller establishes that conditional/include preprocessing
    /// completed before this AST was parsed.
    ///
    /// This does not permit unresolved directives in the input: a list that
    /// still contains `!#if`, `!#else`, `!#endif`, or `!#include` is rejected.
    pub filter_list_preprocessed: bool,
    /// Maximum number of input AST children accepted, including comments.
    pub max_rules: usize,
    /// Maximum nested affinity directive depth.
    pub max_affinity_depth: usize,
}

impl SafariListPlanOptions {
    /// Selects the advanced-protection host setting.
    #[must_use]
    pub const fn with_advanced_blocking(mut self, enabled: bool) -> Self {
        self.advanced_blocking_enabled = enabled;
        self
    }

    /// Establishes that stateful filter-list preprocessing completed before
    /// planning.
    ///
    /// The input AST must not retain unresolved `!#if`, `!#else`, `!#endif`, or
    /// `!#include` directives; setting this flag does not evaluate them.
    #[must_use]
    pub const fn with_filter_list_preprocessed(mut self, preprocessed: bool) -> Self {
        self.filter_list_preprocessed = preprocessed;
        self
    }

    /// Sets the maximum input-child count, up to the documented hard bound.
    #[must_use]
    pub const fn with_max_rules(mut self, max_rules: usize) -> Self {
        self.max_rules = max_rules;
        self
    }

    /// Sets the affinity nesting bound, up to the documented hard bound.
    #[must_use]
    pub const fn with_max_affinity_depth(mut self, max_affinity_depth: usize) -> Self {
        self.max_affinity_depth = max_affinity_depth;
        self
    }

    fn checked(&self) -> Result<(), RuntimeHandoffError> {
        if self.max_rules == 0 || self.max_rules > MAX_SAFARI_PLAN_RULES {
            return Err(RuntimeHandoffError::new(
                RuntimeHandoffErrorKind::InvalidConfiguration,
                format!("Safari planner max_rules must be in 1..={MAX_SAFARI_PLAN_RULES}"),
            ));
        }
        if self.max_affinity_depth == 0 || self.max_affinity_depth > MAX_SAFARI_AFFINITY_DEPTH {
            return Err(RuntimeHandoffError::new(
                RuntimeHandoffErrorKind::InvalidConfiguration,
                format!(
                    "Safari planner max_affinity_depth must be in 1..={MAX_SAFARI_AFFINITY_DEPTH}"
                ),
            ));
        }
        Ok(())
    }
}

impl Default for SafariListPlanOptions {
    fn default() -> Self {
        Self {
            advanced_blocking_enabled: false,
            filter_list_preprocessed: false,
            max_rules: MAX_SAFARI_PLAN_RULES,
            max_affinity_depth: MAX_SAFARI_AFFINITY_DEPTH,
        }
    }
}

#[derive(Clone)]
enum AffinityEntry {
    Slots(Vec<SafariContentBlocker>),
    Fallback,
    Ignored,
}

#[derive(Copy, Clone)]
enum AdvancedState {
    Active(bool),
}

/// Plans an owned AdGuard Safari list without converting or serializing rules.
///
/// The typed `safari_cb_affinity` stack and `safari_advanced` state are local to
/// this call. Extra affinity closes are no-ops, unknown affinity keywords
/// ignore their complete nested block, and rules are retained only when the
/// active advanced status matches the host setting. Ordinary comments and
/// directives remain in the original AST and are not emitted as planned rules.
///
/// The caller must explicitly establish that `!#if`, `!#else`, `!#endif`, and
/// `!#include` preprocessing completed before parsing this input. The planner
/// does not evaluate conditional or inclusion state and rejects any unresolved
/// stateful directive before constructing a result.
///
/// The output preserves source order and is bounded by configured input and
/// nesting limits. It carries no JSON, browser execution, DNR installation, or
/// WebKit invocation semantics.
///
/// # Errors
///
/// Returns a typed error for invalid planner bounds, excessive input/nesting,
/// malformed manually constructed directive ASTs, or invalid/raw source rule
/// nodes that cannot be safely handed to a host. Missing preprocessing
/// provenance is invalid configuration; a retained unresolved directive is an
/// [`RuntimeHandoffErrorKind::UnresolvedPreprocessorState`] error.
pub fn plan_safari_filter_list(
    filter_list: &FilterList,
    options: &SafariListPlanOptions,
) -> Result<SafariFilterListPlan, RuntimeHandoffError> {
    options.checked()?;
    if filter_list.children.len() > options.max_rules {
        return Err(error_at(
            RuntimeHandoffErrorKind::CapacityExceeded,
            format!(
                "Safari list planner received {} rules; limit is {}",
                filter_list.children.len(),
                options.max_rules
            ),
            filter_list.span,
        ));
    }
    if !options.filter_list_preprocessed {
        return Err(RuntimeHandoffError::new(
            RuntimeHandoffErrorKind::InvalidConfiguration,
            "Safari list planning requires an explicitly preprocessed input AST",
        ));
    }
    reject_unresolved_preprocessor_state(filter_list)?;

    let mut affinity_stack = Vec::new();
    let mut ignored_affinity_depth = 0usize;
    let mut advanced_state = None;
    let mut planned = Vec::new();

    for (source_index, rule) in filter_list.children.iter().enumerate() {
        if let Rule::Comment(CommentRule::PreProcessor(directive)) = rule {
            process_directive(
                directive,
                options,
                &mut affinity_stack,
                &mut ignored_affinity_depth,
                &mut advanced_state,
            )?;
            continue;
        }
        if matches!(rule, Rule::Comment(_) | Rule::Empty(_)) {
            continue;
        }
        if matches!(rule, Rule::Invalid(_) | Rule::Raw(_)) {
            return Err(error_at(
                RuntimeHandoffErrorKind::UnsupportedRule,
                "Safari list planner requires semantic source rules",
                rule.span(),
            ));
        }
        if ignored_affinity_depth != 0 {
            continue;
        }
        let lane = match advanced_state {
            None => SafariRuleLane::Native,
            Some(AdvancedState::Active(required)) => {
                if required != options.advanced_blocking_enabled {
                    continue;
                }
                if required {
                    SafariRuleLane::Advanced
                } else {
                    SafariRuleLane::Native
                }
            }
        };
        planned.push(SafariFilterListRulePlan {
            source_index,
            source_rule: rule.clone(),
            affinity: current_affinity(&affinity_stack),
            lane,
        });
    }

    Ok(SafariFilterListPlan {
        advanced_blocking_enabled: options.advanced_blocking_enabled,
        rules: planned,
    })
}

fn reject_unresolved_preprocessor_state(
    filter_list: &FilterList,
) -> Result<(), RuntimeHandoffError> {
    for rule in &filter_list.children {
        let Rule::Comment(CommentRule::PreProcessor(directive)) = rule else {
            continue;
        };
        let category = if directive.name.value.eq_ignore_ascii_case("if") {
            Some("if")
        } else if directive.name.value.eq_ignore_ascii_case("else") {
            Some("else")
        } else if directive.name.value.eq_ignore_ascii_case("endif") {
            Some("endif")
        } else if directive.name.value.eq_ignore_ascii_case("include") {
            Some("include")
        } else {
            None
        };
        if let Some(category) = category {
            return Err(error_at(
                RuntimeHandoffErrorKind::UnresolvedPreprocessorState,
                format!("Safari list planner cannot resolve `!#{category}` preprocessing state"),
                directive.metadata.span,
            ));
        }
    }
    Ok(())
}

fn process_directive(
    directive: &PreProcessorCommentRule,
    options: &SafariListPlanOptions,
    affinity_stack: &mut Vec<AffinityEntry>,
    ignored_affinity_depth: &mut usize,
    advanced_state: &mut Option<AdvancedState>,
) -> Result<(), RuntimeHandoffError> {
    match directive.name.value.as_str() {
        "safari_cb_affinity" => {
            process_affinity(directive, options, affinity_stack, ignored_affinity_depth)
        }
        "safari_advanced" => {
            if *ignored_affinity_depth == 0 {
                *advanced_state = process_advanced(directive, *advanced_state)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn process_affinity(
    directive: &PreProcessorCommentRule,
    options: &SafariListPlanOptions,
    stack: &mut Vec<AffinityEntry>,
    ignored_depth: &mut usize,
) -> Result<(), RuntimeHandoffError> {
    match &directive.params {
        None => {
            if let Some(removed) = stack.pop()
                && matches!(removed, AffinityEntry::Ignored)
            {
                *ignored_depth -= 1;
            }
            Ok(())
        }
        Some(PreProcessorCommentParams::ParameterList(parameters)) => {
            if stack.len() >= options.max_affinity_depth {
                return Err(error_at(
                    RuntimeHandoffErrorKind::CapacityExceeded,
                    format!(
                        "Safari affinity nesting exceeds limit {}",
                        options.max_affinity_depth
                    ),
                    directive.metadata.span,
                ));
            }
            let entry = affinity_entry(parameters.children.as_slice());
            if matches!(entry, AffinityEntry::Ignored) {
                *ignored_depth += 1;
            }
            stack.push(entry);
            Ok(())
        }
        _ => Err(error_at(
            RuntimeHandoffErrorKind::UnsupportedRule,
            "safari_cb_affinity requires its typed parameter list or no parameters",
            directive.metadata.span,
        )),
    }
}

fn process_advanced(
    directive: &PreProcessorCommentRule,
    state: Option<AdvancedState>,
) -> Result<Option<AdvancedState>, RuntimeHandoffError> {
    match &directive.params {
        None => Ok(if state.is_some() {
            None
        } else {
            Some(AdvancedState::Active(true))
        }),
        Some(PreProcessorCommentParams::Boolean(required)) => {
            Ok(Some(AdvancedState::Active(required.value)))
        }
        _ => Err(error_at(
            RuntimeHandoffErrorKind::UnsupportedRule,
            "safari_advanced requires its typed boolean parameter or no parameters",
            directive.metadata.span,
        )),
    }
}

fn affinity_entry(parameters: &[Parameter]) -> AffinityEntry {
    if parameters.is_empty() {
        return AffinityEntry::Fallback;
    }
    let mut slots = Vec::new();
    for parameter in parameters {
        let Parameter::Value(argument) = parameter else {
            return AffinityEntry::Ignored;
        };
        if argument.quote != QuoteKind::Unquoted {
            return AffinityEntry::Ignored;
        }
        let keyword = argument.value.trim();
        if keyword == "all" {
            slots = all_slots();
            continue;
        }
        let Some(slot) = (match keyword {
            "general" => Some(SafariContentBlocker::General),
            "privacy" => Some(SafariContentBlocker::Privacy),
            "social" => Some(SafariContentBlocker::Social),
            "other" => Some(SafariContentBlocker::Other),
            "custom" => Some(SafariContentBlocker::Custom),
            "security" => Some(SafariContentBlocker::Security),
            _ => None,
        }) else {
            return AffinityEntry::Ignored;
        };
        if !slots.contains(&slot) {
            slots.push(slot);
        }
    }
    AffinityEntry::Slots(slots)
}

fn current_affinity(stack: &[AffinityEntry]) -> SafariAffinityScope {
    match stack.last() {
        Some(AffinityEntry::Slots(slots)) => SafariAffinityScope::Slots(slots.clone()),
        Some(AffinityEntry::Ignored) | Some(AffinityEntry::Fallback) | None => {
            SafariAffinityScope::Default
        }
    }
}

fn all_slots() -> Vec<SafariContentBlocker> {
    vec![
        SafariContentBlocker::General,
        SafariContentBlocker::Privacy,
        SafariContentBlocker::Social,
        SafariContentBlocker::Other,
        SafariContentBlocker::Custom,
        SafariContentBlocker::Security,
    ]
}

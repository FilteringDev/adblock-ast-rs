use crate::compatibility_tables::{
    ExtendedCssCapability, ExtendedCssRuntimeNeed, extended_css_action,
    extended_css_action_by_kind, extended_css_operator, extended_css_operator_by_kind,
};
use crate::nodes::{
    ExtendedCssAction, ExtendedCssActionKind, ExtendedCssArgument, ExtendedCssArgumentValue,
    ExtendedCssOperator, ExtendedCssOperatorKind, ExtendedCssPattern, ExtendedCssRule,
    ExtendedCssSelector, ExtendedCssSelectorComponent, ExtendedCssSelectorList, SourceSpan, Value,
};

use super::values::{
    MatchMode, css_property_argument, integer_argument, matches_inline_path_pattern,
    matches_inline_pattern, matches_path_pattern, matches_pattern, name_value_argument,
    pattern_argument, pattern_from_argument, raw_argument, selector_argument,
};
use super::{
    ExtendedCssActionPlan, ExtendedCssDomAdapter, ExtendedCssObservationPlan,
    ExtendedCssRuntimeError, ExtendedCssRuntimeErrorKind, ExtendedCssRuntimeOptions,
    ExtendedCssRuntimeProfile, ExtendedCssRuntimeResult,
};

pub fn evaluate_extended_css_rule<A: ExtendedCssDomAdapter>(
    rule: &ExtendedCssRule,
    adapter: &A,
    options: &ExtendedCssRuntimeOptions,
) -> Result<ExtendedCssRuntimeResult<A::Node>, ExtendedCssRuntimeError> {
    if let Some(action) = rule.body.selector.first_nested_action() {
        return Err(error(
            ExtendedCssRuntimeErrorKind::InvalidModel,
            "extended-CSS action cannot appear below a structural operator",
            action.span.or(rule.body.span),
        ));
    }
    let mut budget = Budget::new(options);
    let profile = options
        .profile
        .unwrap_or_else(|| ExtendedCssRuntimeProfile::for_dialect(rule.dialect));
    if !profile.runtime_available {
        return Err(error(
            ExtendedCssRuntimeErrorKind::UnsupportedCapability,
            "extended-CSS runtime is unavailable on the selected delivery lane",
            rule.metadata.span,
        ));
    }
    let mut observations = Vec::new();
    if let Some(modifiers) = &rule.modifiers {
        for modifier in &modifiers.children {
            if modifier.name.value != "matches-path" {
                return Err(error(
                    ExtendedCssRuntimeErrorKind::UnsupportedCapability,
                    format!(
                        "extended-CSS runtime cannot evaluate cosmetic modifier {:?}",
                        modifier.name.value
                    ),
                    modifier.span.or(rule.metadata.span),
                ));
            }
            let path_pattern = modifier.value.as_ref().ok_or_else(|| {
                error(
                    ExtendedCssRuntimeErrorKind::InvalidModel,
                    "matches-path modifier requires a value",
                    modifier.span,
                )
            })?;
            budget.operation()?;
            require_capability(
                adapter,
                ExtendedCssRuntimeNeed::DocumentPath,
                path_pattern.span.or(modifier.span),
            )?;
            let path = adapter.document_path()?;
            let path_matches = matches_inline_path_pattern(
                adapter,
                &path_pattern.value,
                &path,
                profile.product == crate::nodes::ExtendedCssDialect::UBlockOrigin,
            )?;
            if path_matches == modifier.exception {
                return Ok(ExtendedCssRuntimeResult {
                    matches: Vec::new(),
                    actions: Vec::new(),
                    observations: Vec::new(),
                    operations: budget.operations,
                });
            }
        }
    }
    if let Some(media) = &rule.body.media_query {
        budget.operation()?;
        require_capability(adapter, ExtendedCssRuntimeNeed::MediaQuery, media.span)?;
        if !adapter.media_query_matches(&media.value)? {
            return Ok(ExtendedCssRuntimeResult {
                matches: Vec::new(),
                actions: Vec::new(),
                observations: Vec::new(),
                operations: budget.operations,
            });
        }
    }

    let mut matches = Vec::new();
    let mut actions = Vec::new();
    for branch in &rule.body.selector.children {
        let evaluation = evaluate_branch(
            branch,
            None,
            profile,
            adapter,
            options,
            &mut budget,
            &mut observations,
            0,
        )?;
        extend_unique(&mut matches, evaluation.nodes);
        budget.candidates(matches.len())?;
        if let Some(action) = evaluation.action {
            budget.action_targets(evaluation.action_nodes.len())?;
            actions.push(ExtendedCssActionPlan {
                action,
                nodes: evaluation.action_nodes,
            });
        }
    }
    if let Some(declarations) = &rule.body.declarations {
        if declarations.value.trim().is_empty() {
            let shared_remove = !rule.body.selector.children.is_empty()
                && rule.body.selector.children.iter().all(|branch| {
                    matches!(
                        branch.components.last(),
                        Some(ExtendedCssSelectorComponent::Action(action))
                            if action.kind == Some(ExtendedCssActionKind::Remove)
                    )
                });
            if !shared_remove {
                return Err(error(
                    ExtendedCssRuntimeErrorKind::InvalidModel,
                    "runtime declaration action cannot be empty",
                    declarations.span.or(rule.body.span),
                ));
            }
        } else {
            let action = ExtendedCssAction::new("style")
                .with_kind(ExtendedCssActionKind::Style)
                .with_argument(ExtendedCssArgument::new(ExtendedCssArgumentValue::Raw(
                    declarations.clone(),
                )));
            budget.action_targets(matches.len())?;
            actions.push(ExtendedCssActionPlan {
                action,
                nodes: matches.clone(),
            });
        }
    }
    Ok(ExtendedCssRuntimeResult {
        matches,
        actions,
        observations,
        operations: budget.operations,
    })
}

struct BranchEvaluation<N> {
    nodes: Vec<N>,
    action: Option<ExtendedCssAction>,
    action_nodes: Vec<N>,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_branch<A: ExtendedCssDomAdapter>(
    branch: &ExtendedCssSelector,
    scope: Option<A::Node>,
    profile: ExtendedCssRuntimeProfile,
    adapter: &A,
    options: &ExtendedCssRuntimeOptions,
    budget: &mut Budget,
    observations: &mut Vec<ExtendedCssObservationPlan<A::Node>>,
    depth: usize,
) -> Result<BranchEvaluation<A::Node>, ExtendedCssRuntimeError> {
    if branch.components.is_empty() {
        return Err(error(
            ExtendedCssRuntimeErrorKind::InvalidModel,
            "extended-CSS selector branch cannot be empty",
            branch.span,
        ));
    }
    budget.depth(depth)?;
    let mut candidates: Option<Vec<A::Node>> = None;
    let mut action = None;
    let mut action_nodes = Vec::new();
    let last = branch.components.len() - 1;
    for (index, component) in branch.components.iter().enumerate() {
        match component {
            ExtendedCssSelectorComponent::Css(selector) => {
                budget.operation()?;
                require_capability(adapter, ExtendedCssRuntimeNeed::Dom, selector.span)?;
                candidates = Some(if let Some(current) = candidates.take() {
                    let mut next = Vec::new();
                    for candidate in current {
                        next.extend(adapter.query_selector_all(Some(candidate), selector)?);
                    }
                    deduplicate(next)
                } else {
                    adapter.query_selector_all(scope, selector)?
                });
                if let Some(nodes) = &candidates {
                    budget.candidates(nodes.len())?;
                }
            }
            ExtendedCssSelectorComponent::Operator(operator) => {
                let nodes = candidates
                    .take()
                    .map_or_else(|| adapter.all_nodes(scope), Ok)?;
                budget.candidates(nodes.len())?;
                candidates = Some(evaluate_operator(
                    operator,
                    nodes,
                    profile,
                    adapter,
                    options,
                    budget,
                    observations,
                    depth,
                )?);
            }
            ExtendedCssSelectorComponent::Action(candidate_action) => {
                if index != last {
                    return Err(error(
                        ExtendedCssRuntimeErrorKind::InvalidModel,
                        "extended-CSS action must be final",
                        candidate_action.span.or(branch.span),
                    ));
                }
                if action.is_some() {
                    return Err(error(
                        ExtendedCssRuntimeErrorKind::InvalidModel,
                        "extended-CSS selector contains multiple actions",
                        candidate_action.span,
                    ));
                }
                let capability = resolve_action(candidate_action)?;
                require_capabilities(adapter, capability, candidate_action.span)?;
                budget.operation()?;
                let nodes = candidates
                    .take()
                    .map_or_else(|| adapter.all_nodes(scope), Ok)?;
                budget.candidates(nodes.len())?;
                candidates = Some(nodes.clone());
                action_nodes = nodes;
                action = Some(candidate_action.clone());
            }
        }
    }
    let nodes = candidates.map_or_else(|| adapter.all_nodes(scope), Ok)?;
    budget.candidates(nodes.len())?;
    Ok(BranchEvaluation {
        nodes,
        action,
        action_nodes,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_operator<A: ExtendedCssDomAdapter>(
    operator: &ExtendedCssOperator,
    candidates: Vec<A::Node>,
    profile: ExtendedCssRuntimeProfile,
    adapter: &A,
    options: &ExtendedCssRuntimeOptions,
    budget: &mut Budget,
    observations: &mut Vec<ExtendedCssObservationPlan<A::Node>>,
    depth: usize,
) -> Result<Vec<A::Node>, ExtendedCssRuntimeError> {
    let capability = resolve_operator(operator)?;
    require_capabilities(adapter, capability, operator.span)?;
    budget.operation()?;
    let kind = operator
        .kind
        .or_else(|| kind_from_name(&operator.name.value))
        .ok_or_else(|| {
            error(
                ExtendedCssRuntimeErrorKind::InvalidModel,
                format!(
                    "extended-CSS operator {:?} has no semantic kind",
                    operator.name.value
                ),
                operator.span,
            )
        })?;
    let argument = operator.argument.as_ref();
    match kind {
        ExtendedCssOperatorKind::Has
        | ExtendedCssOperatorKind::If
        | ExtendedCssOperatorKind::Is => {
            let nested = selector_argument(argument, operator.span)?;
            retain_nested_candidates(
                candidates, nested, false, profile, adapter, options, budget, depth,
            )
        }
        ExtendedCssOperatorKind::Not | ExtendedCssOperatorKind::IfNot => {
            let nested = selector_argument(argument, operator.span)?;
            retain_nested_candidates(
                candidates, nested, true, profile, adapter, options, budget, depth,
            )
        }
        ExtendedCssOperatorKind::Contains => evaluate_text_pattern(
            candidates,
            pattern_argument(argument, operator.span)?,
            MatchMode::Contains,
            adapter,
        ),
        ExtendedCssOperatorKind::MatchesAttribute => evaluate_attribute(
            candidates,
            name_value_argument(argument, operator.span)?,
            adapter,
        ),
        ExtendedCssOperatorKind::MatchesProperty => evaluate_property(
            candidates,
            name_value_argument(argument, operator.span)?,
            adapter,
        ),
        ExtendedCssOperatorKind::Properties => evaluate_stylesheet_pattern(
            candidates,
            pattern_argument(argument, operator.span)?,
            adapter,
        ),
        ExtendedCssOperatorKind::MatchesCss
        | ExtendedCssOperatorKind::MatchesCssBefore
        | ExtendedCssOperatorKind::MatchesCssAfter => evaluate_css(
            candidates,
            css_property_argument(argument, operator.span)?,
            if kind == ExtendedCssOperatorKind::MatchesCssBefore {
                Some("before")
            } else if kind == ExtendedCssOperatorKind::MatchesCssAfter {
                Some("after")
            } else {
                None
            },
            adapter,
        ),
        ExtendedCssOperatorKind::MatchesMedia => {
            let raw = raw_argument(argument, operator.span)?;
            if adapter.media_query_matches(&raw)? {
                Ok(candidates)
            } else {
                Ok(Vec::new())
            }
        }
        ExtendedCssOperatorKind::MatchesPath => {
            let pattern = pattern_argument(argument, operator.span)?;
            let path = adapter.document_path()?;
            if matches_path_pattern(
                adapter,
                pattern,
                &path,
                profile.product == crate::nodes::ExtendedCssDialect::UBlockOrigin,
            )? {
                Ok(candidates)
            } else {
                Ok(Vec::new())
            }
        }
        ExtendedCssOperatorKind::MinTextLength => {
            let minimum = integer_argument(argument, operator.span)? as usize;
            let mut output = Vec::new();
            for candidate in candidates {
                if adapter.text_content(candidate)?.chars().count() >= minimum {
                    output.push(candidate);
                }
            }
            Ok(output)
        }
        ExtendedCssOperatorKind::Others => {
            if !profile.supports_others {
                return Err(error(
                    ExtendedCssRuntimeErrorKind::UnsupportedCapability,
                    format!(
                        "others() is unavailable in {:?} runtime profile",
                        profile.product
                    ),
                    operator.span,
                ));
            }
            let output = if profile.product == crate::nodes::ExtendedCssDialect::UBlockOrigin {
                super::others::evaluate_ubo_others(adapter, candidates, budget)?
            } else {
                let selected = candidates.clone();
                let mut output = Vec::new();
                for candidate in candidates {
                    for sibling in adapter.sibling_nodes(candidate)? {
                        if !selected.contains(&sibling) {
                            extend_unique(&mut output, [sibling]);
                        }
                    }
                }
                output
            };
            budget.candidates(output.len())?;
            Ok(output)
        }
        ExtendedCssOperatorKind::Content | ExtendedCssOperatorKind::Shadow => {
            if kind == ExtendedCssOperatorKind::Content && !profile.supports_content {
                return Err(error(
                    ExtendedCssRuntimeErrorKind::UnsupportedCapability,
                    format!(
                        "content() is unavailable in {:?} runtime profile",
                        profile.product
                    ),
                    operator.span,
                ));
            }
            let nested = selector_argument(argument, operator.span)?;
            let mut output = Vec::new();
            for candidate in candidates {
                let roots = if kind == ExtendedCssOperatorKind::Content {
                    adapter.content_roots(candidate)?
                } else {
                    adapter.shadow_roots(candidate)?
                };
                for root in roots {
                    let evaluation = evaluate_selector_list(
                        nested,
                        Some(root),
                        profile,
                        adapter,
                        options,
                        budget,
                        depth + 1,
                    )?;
                    if !evaluation.actions.is_empty() {
                        return Err(error(
                            ExtendedCssRuntimeErrorKind::InvalidModel,
                            "nested content/shadow selectors cannot carry actions",
                            operator.span,
                        ));
                    }
                    extend_unique(&mut output, evaluation.nodes);
                }
            }
            Ok(output)
        }
        ExtendedCssOperatorKind::Upward => {
            evaluate_upward(candidates, argument, adapter, operator.span)
        }
        ExtendedCssOperatorKind::WatchAttribute => {
            if !profile.supports_watch {
                return Err(error(
                    ExtendedCssRuntimeErrorKind::UnsupportedCapability,
                    format!(
                        "watch-attr() is unavailable in {:?} runtime profile",
                        profile.product
                    ),
                    operator.span,
                ));
            }
            let attributes = argument
                .and_then(|argument| match &argument.value {
                    ExtendedCssArgumentValue::Raw(value) => Some(
                        value
                            .value
                            .split(',')
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .map(ToOwned::to_owned)
                            .collect::<Vec<_>>(),
                    ),
                    _ => None,
                })
                .unwrap_or_default();
            budget.action_targets(candidates.len())?;
            observations.push(ExtendedCssObservationPlan {
                operator: operator.clone(),
                nodes: candidates.clone(),
                attributes,
            });
            Ok(candidates)
        }
        ExtendedCssOperatorKind::XPath => {
            let expression = raw_argument(argument, operator.span)?;
            let mut output = Vec::new();
            for candidate in candidates {
                extend_unique(&mut output, adapter.xpath(candidate, &expression)?);
            }
            Ok(output)
        }
        ExtendedCssOperatorKind::EmptyTrimmed => {
            if !capability.support(profile.product).is_supported() {
                return Err(error(
                    ExtendedCssRuntimeErrorKind::UnsupportedCapability,
                    format!(
                        "empty-trimmed() is unavailable in {:?} runtime profile",
                        profile.product
                    ),
                    operator.span,
                ));
            }
            let mut output = Vec::new();
            for candidate in candidates {
                if adapter.text_content(candidate)?.trim().is_empty() {
                    output.push(candidate);
                }
            }
            Ok(output)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn retain_nested_candidates<A: ExtendedCssDomAdapter>(
    candidates: Vec<A::Node>,
    nested: &ExtendedCssSelectorList,
    inverse: bool,
    profile: ExtendedCssRuntimeProfile,
    adapter: &A,
    options: &ExtendedCssRuntimeOptions,
    budget: &mut Budget,
    depth: usize,
) -> Result<Vec<A::Node>, ExtendedCssRuntimeError> {
    let mut output = Vec::new();
    for candidate in candidates {
        let branch_matches = nested
            .children
            .iter()
            .map(|branch| {
                let mut observations = Vec::new();
                let result = evaluate_branch(
                    branch,
                    Some(candidate),
                    profile,
                    adapter,
                    options,
                    budget,
                    &mut observations,
                    depth + 1,
                )?;
                if !observations.is_empty() {
                    return Err(error(
                        ExtendedCssRuntimeErrorKind::InvalidModel,
                        "nested selector predicate cannot contain observations",
                        branch.span,
                    ));
                }
                if !result.action_nodes.is_empty() || result.action.is_some() {
                    return Err(error(
                        ExtendedCssRuntimeErrorKind::InvalidModel,
                        "nested selector predicate cannot contain an action",
                        branch.span,
                    ));
                }
                Ok(!result.nodes.is_empty())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let matched = match profile.branch_mode {
            super::ExtendedCssBranchMode::All => branch_matches.iter().all(|matched| *matched),
            super::ExtendedCssBranchMode::Any => branch_matches.iter().any(|matched| *matched),
        };
        if matched != inverse {
            output.push(candidate);
        }
    }
    Ok(output)
}

fn evaluate_selector_list<A: ExtendedCssDomAdapter>(
    selector: &ExtendedCssSelectorList,
    scope: Option<A::Node>,
    profile: ExtendedCssRuntimeProfile,
    adapter: &A,
    options: &ExtendedCssRuntimeOptions,
    budget: &mut Budget,
    depth: usize,
) -> Result<NestedEvaluation<A::Node>, ExtendedCssRuntimeError> {
    let mut nodes = Vec::new();
    let mut actions = Vec::new();
    for branch in &selector.children {
        let mut observations = Vec::new();
        let result = evaluate_branch(
            branch,
            scope,
            profile,
            adapter,
            options,
            budget,
            &mut observations,
            depth,
        )?;
        if !observations.is_empty() {
            return Err(error(
                ExtendedCssRuntimeErrorKind::InvalidModel,
                "nested selectors cannot contain observation operators",
                branch.span,
            ));
        }
        extend_unique(&mut nodes, result.nodes);
        if let Some(action) = result.action {
            actions.push(ExtendedCssActionPlan {
                action,
                nodes: result.action_nodes,
            });
        }
    }
    budget.candidates(nodes.len())?;
    Ok(NestedEvaluation { nodes, actions })
}

struct NestedEvaluation<N> {
    nodes: Vec<N>,
    actions: Vec<ExtendedCssActionPlan<N>>,
}

fn evaluate_text_pattern<A: ExtendedCssDomAdapter>(
    candidates: Vec<A::Node>,
    pattern: &ExtendedCssPattern,
    mode: MatchMode,
    adapter: &A,
) -> Result<Vec<A::Node>, ExtendedCssRuntimeError> {
    let mut output = Vec::new();
    for candidate in candidates {
        if matches_pattern(adapter, pattern, &adapter.text_content(candidate)?, mode)? {
            output.push(candidate);
        }
    }
    Ok(output)
}

fn evaluate_attribute<A: ExtendedCssDomAdapter>(
    candidates: Vec<A::Node>,
    (name, value): (&Value<String>, Option<&ExtendedCssArgument>),
    adapter: &A,
) -> Result<Vec<A::Node>, ExtendedCssRuntimeError> {
    let mut output = Vec::new();
    let pattern = value.map(pattern_from_argument).transpose()?;
    for candidate in candidates {
        let mut matched = false;
        for attribute in adapter.attribute_names(candidate)? {
            if !matches_inline_pattern(adapter, &name.value, &attribute)? {
                continue;
            }
            let Some(attribute_value) = adapter.attribute_value(candidate, &attribute)? else {
                continue;
            };
            let pattern_matches = match pattern {
                Some(pattern) => {
                    matches_pattern(adapter, pattern, &attribute_value, MatchMode::Exact)?
                }
                None => true,
            };
            if pattern_matches {
                matched = true;
                break;
            }
        }
        if matched {
            output.push(candidate);
        }
    }
    Ok(output)
}

fn evaluate_property<A: ExtendedCssDomAdapter>(
    candidates: Vec<A::Node>,
    (path, value): (&Value<String>, Option<&ExtendedCssArgument>),
    adapter: &A,
) -> Result<Vec<A::Node>, ExtendedCssRuntimeError> {
    let pattern = value.map(pattern_from_argument).transpose()?;
    let mut output = Vec::new();
    for candidate in candidates {
        let Some(property) = adapter.property_value(candidate, &path.value)? else {
            continue;
        };
        let pattern_matches = match pattern {
            Some(pattern) => matches_pattern(adapter, pattern, &property, MatchMode::Exact)?,
            None => true,
        };
        if pattern_matches {
            output.push(candidate);
        }
    }
    Ok(output)
}

fn evaluate_stylesheet_pattern<A: ExtendedCssDomAdapter>(
    candidates: Vec<A::Node>,
    pattern: &ExtendedCssPattern,
    adapter: &A,
) -> Result<Vec<A::Node>, ExtendedCssRuntimeError> {
    let mut output = Vec::new();
    for candidate in candidates {
        if let Some(declarations) = adapter.computed_style_declaration_block(candidate)?
            && super::values::matches_stylesheet_pattern(adapter, pattern, &declarations)?
        {
            output.push(candidate);
        }
    }
    Ok(output)
}

fn evaluate_css<A: ExtendedCssDomAdapter>(
    candidates: Vec<A::Node>,
    (property, pattern): (&Value<String>, &ExtendedCssPattern),
    pseudo_element: Option<&str>,
    adapter: &A,
) -> Result<Vec<A::Node>, ExtendedCssRuntimeError> {
    let mut output = Vec::new();
    for candidate in candidates {
        if let Some(value) = adapter.computed_style(candidate, &property.value, pseudo_element)?
            && matches_pattern(adapter, pattern, &value, MatchMode::Exact)?
        {
            output.push(candidate);
        }
    }
    Ok(output)
}

fn evaluate_upward<A: ExtendedCssDomAdapter>(
    candidates: Vec<A::Node>,
    argument: Option<&ExtendedCssArgument>,
    adapter: &A,
    span: Option<SourceSpan>,
) -> Result<Vec<A::Node>, ExtendedCssRuntimeError> {
    let argument = argument.ok_or_else(|| {
        error(
            ExtendedCssRuntimeErrorKind::InvalidModel,
            "upward requires a numeric or selector argument",
            span,
        )
    })?;
    let mut output = Vec::new();
    for candidate in candidates {
        let ancestors = adapter.ancestors(candidate)?;
        let selected = match &argument.value {
            ExtendedCssArgumentValue::Integer(distance) => {
                if !(1..=255).contains(&distance.value) {
                    return Err(error(
                        ExtendedCssRuntimeErrorKind::InvalidModel,
                        "upward distance must be between 1 and 255",
                        distance.span.or(argument.span),
                    ));
                }
                ancestors.get((distance.value - 1) as usize).copied()
            }
            ExtendedCssArgumentValue::Selector(selector) => {
                let mut selected = None;
                for ancestor in ancestors {
                    if selector_matches_node(adapter, ancestor, selector)? {
                        selected = Some(ancestor);
                        break;
                    }
                }
                selected
            }
            _ => {
                return Err(error(
                    ExtendedCssRuntimeErrorKind::InvalidModel,
                    "upward accepts only an integer or selector",
                    argument.span,
                ));
            }
        };
        if let Some(selected) = selected {
            extend_unique(&mut output, [selected]);
        }
    }
    Ok(output)
}

fn selector_matches_node<A: ExtendedCssDomAdapter>(
    adapter: &A,
    node: A::Node,
    selector: &ExtendedCssSelectorList,
) -> Result<bool, ExtendedCssRuntimeError> {
    for branch in &selector.children {
        if branch.components.len() != 1 {
            return Err(error(
                ExtendedCssRuntimeErrorKind::UnsupportedCapability,
                "upward selector arguments currently require one native selector segment",
                branch.span,
            ));
        }
        let ExtendedCssSelectorComponent::Css(native) = &branch.components[0] else {
            return Err(error(
                ExtendedCssRuntimeErrorKind::UnsupportedCapability,
                "upward selector arguments require native selector segments",
                branch.span,
            ));
        };
        if adapter.matches_selector(node, native)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn resolve_operator(
    operator: &ExtendedCssOperator,
) -> Result<&'static ExtendedCssCapability, ExtendedCssRuntimeError> {
    operator.kind.map_or_else(
        || {
            extended_css_operator(&operator.name.value).ok_or_else(|| {
                error(
                    ExtendedCssRuntimeErrorKind::InvalidModel,
                    format!("unknown extended-CSS operator {:?}", operator.name.value),
                    operator.span,
                )
            })
        },
        |kind| Ok(extended_css_operator_by_kind(kind)),
    )
}

fn resolve_action(
    action: &ExtendedCssAction,
) -> Result<&'static ExtendedCssCapability, ExtendedCssRuntimeError> {
    action.kind.map_or_else(
        || {
            extended_css_action(&action.name.value).ok_or_else(|| {
                error(
                    ExtendedCssRuntimeErrorKind::InvalidModel,
                    format!("unknown extended-CSS action {:?}", action.name.value),
                    action.span,
                )
            })
        },
        |kind| Ok(extended_css_action_by_kind(kind)),
    )
}

fn require_capabilities<A: ExtendedCssDomAdapter>(
    adapter: &A,
    capability: &ExtendedCssCapability,
    span: Option<SourceSpan>,
) -> Result<(), ExtendedCssRuntimeError> {
    for need in capability.runtime_needs {
        require_capability(adapter, *need, span)?;
    }
    Ok(())
}

fn require_capability<A: ExtendedCssDomAdapter>(
    adapter: &A,
    need: ExtendedCssRuntimeNeed,
    span: Option<SourceSpan>,
) -> Result<(), ExtendedCssRuntimeError> {
    if adapter.capabilities().supports(need) {
        Ok(())
    } else {
        Err(ExtendedCssRuntimeError::unsupported(
            need,
            format!("host does not provide required extended-CSS capability {need:?}"),
        )
        .with_optional_span(span))
    }
}

fn kind_from_name(name: &str) -> Option<ExtendedCssOperatorKind> {
    Some(match extended_css_operator(name)?.canonical_name {
        "has" => ExtendedCssOperatorKind::Has,
        "is" => ExtendedCssOperatorKind::Is,
        "not" => ExtendedCssOperatorKind::Not,
        "has-text" => ExtendedCssOperatorKind::Contains,
        "if" => ExtendedCssOperatorKind::If,
        "if-not" => ExtendedCssOperatorKind::IfNot,
        "matches-attr" => ExtendedCssOperatorKind::MatchesAttribute,
        "matches-property" => ExtendedCssOperatorKind::MatchesProperty,
        "matches-css" => ExtendedCssOperatorKind::MatchesCss,
        "matches-css-before" => ExtendedCssOperatorKind::MatchesCssBefore,
        "matches-css-after" => ExtendedCssOperatorKind::MatchesCssAfter,
        "matches-media" => ExtendedCssOperatorKind::MatchesMedia,
        "matches-path" => ExtendedCssOperatorKind::MatchesPath,
        "min-text-length" => ExtendedCssOperatorKind::MinTextLength,
        "others" => ExtendedCssOperatorKind::Others,
        "content" => ExtendedCssOperatorKind::Content,
        "shadow" => ExtendedCssOperatorKind::Shadow,
        "upward" => ExtendedCssOperatorKind::Upward,
        "watch-attr" => ExtendedCssOperatorKind::WatchAttribute,
        "xpath" => ExtendedCssOperatorKind::XPath,
        "-abp-properties" => ExtendedCssOperatorKind::Properties,
        "empty-trimmed" => ExtendedCssOperatorKind::EmptyTrimmed,
        _ => return None,
    })
}

fn deduplicate<N: Copy + Eq>(nodes: Vec<N>) -> Vec<N> {
    let mut output = Vec::new();
    for node in nodes {
        if !output.contains(&node) {
            output.push(node);
        }
    }
    output
}

fn extend_unique<N: Copy + Eq>(output: &mut Vec<N>, nodes: impl IntoIterator<Item = N>) {
    for node in nodes {
        if !output.contains(&node) {
            output.push(node);
        }
    }
}

fn error(
    kind: ExtendedCssRuntimeErrorKind,
    message: impl Into<String>,
    span: Option<SourceSpan>,
) -> ExtendedCssRuntimeError {
    let error = ExtendedCssRuntimeError::new(kind, message);
    span.map_or(error.clone(), |span| error.with_span(span))
}

trait OptionalSpan {
    fn with_optional_span(self, span: Option<SourceSpan>) -> Self;
}

impl OptionalSpan for ExtendedCssRuntimeError {
    fn with_optional_span(self, span: Option<SourceSpan>) -> Self {
        match span {
            Some(span) => self.with_span(span),
            None => self,
        }
    }
}

pub(super) struct Budget<'a> {
    options: &'a ExtendedCssRuntimeOptions,
    operations: usize,
    action_targets: usize,
}

impl<'a> Budget<'a> {
    const fn new(options: &'a ExtendedCssRuntimeOptions) -> Self {
        Self {
            options,
            operations: 0,
            action_targets: 0,
        }
    }

    pub(super) fn operation(&mut self) -> Result<(), ExtendedCssRuntimeError> {
        self.operations = self.operations.checked_add(1).ok_or_else(|| {
            error(
                ExtendedCssRuntimeErrorKind::CapacityExceeded,
                "runtime operation count overflowed",
                None,
            )
        })?;
        if self.operations > self.options.max_operations {
            return Err(error(
                ExtendedCssRuntimeErrorKind::CapacityExceeded,
                "runtime operation limit exceeded",
                None,
            ));
        }
        Ok(())
    }

    pub(super) fn candidates(&self, count: usize) -> Result<(), ExtendedCssRuntimeError> {
        if count > self.options.max_candidates {
            Err(error(
                ExtendedCssRuntimeErrorKind::CapacityExceeded,
                "runtime candidate limit exceeded",
                None,
            ))
        } else {
            Ok(())
        }
    }

    fn action_targets(&mut self, count: usize) -> Result<(), ExtendedCssRuntimeError> {
        self.action_targets = self.action_targets.checked_add(count).ok_or_else(|| {
            error(
                ExtendedCssRuntimeErrorKind::CapacityExceeded,
                "runtime action-target count overflowed",
                None,
            )
        })?;
        if self.action_targets > self.options.max_action_targets {
            return Err(error(
                ExtendedCssRuntimeErrorKind::CapacityExceeded,
                "runtime action-target limit exceeded",
                None,
            ));
        }
        Ok(())
    }

    fn depth(&self, depth: usize) -> Result<(), ExtendedCssRuntimeError> {
        if depth > self.options.max_depth {
            Err(error(
                ExtendedCssRuntimeErrorKind::CapacityExceeded,
                "runtime selector nesting limit exceeded",
                None,
            ))
        } else {
            Ok(())
        }
    }
}

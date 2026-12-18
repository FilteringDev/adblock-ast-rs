use super::evaluator::Budget;
use super::{ExtendedCssDomAdapter, ExtendedCssRuntimeError};

pub(super) fn evaluate_ubo_others<A: ExtendedCssDomAdapter>(
    adapter: &A,
    candidates: Vec<A::Node>,
    budget: &mut Budget<'_>,
) -> Result<Vec<A::Node>, ExtendedCssRuntimeError> {
    let mut retained = Vec::<(A::Node, Vec<A::Node>)>::new();
    for candidate in candidates {
        budget.operation()?;
        let ancestors = adapter.ancestors(candidate)?;
        budget.candidates(ancestors.len())?;
        if retained
            .iter()
            .any(|(selected, _)| *selected == candidate || ancestors.contains(selected))
        {
            continue;
        }
        retained.retain(|(selected, selected_ancestors)| {
            *selected != candidate && !selected_ancestors.contains(&candidate)
        });
        retained.push((candidate, ancestors));
    }

    let mut kept: Vec<_> = retained.iter().map(|(candidate, _)| *candidate).collect();
    let mut output = Vec::new();
    for (candidate, ancestors) in retained {
        for current in std::iter::once(candidate).chain(ancestors) {
            budget.operation()?;
            if adapter.is_others_traversal_boundary(current)? {
                break;
            }
            if !kept.contains(&current) {
                kept.push(current);
                budget.candidates(kept.len())?;
            }
            if let Some(index) = output.iter().position(|node| *node == current) {
                output.remove(index);
            }
            let siblings = adapter.sibling_nodes(current)?;
            budget.candidates(siblings.len())?;
            for sibling in siblings {
                budget.operation()?;
                if !kept.contains(&sibling) && !output.contains(&sibling) {
                    output.push(sibling);
                    budget.candidates(output.len())?;
                }
            }
        }
    }
    Ok(output)
}

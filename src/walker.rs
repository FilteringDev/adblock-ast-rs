//! Read-only traversal utilities for the public AST.

use std::collections::HashSet;

use crate::nodes::{AstNode, NodeType};

/// Controls traversal after an enter or leave callback.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum WalkAction {
    /// Continue to the current node's children.
    #[default]
    Continue,
    /// Skip children while still invoking the leave callback.
    Skip,
    /// Stop the complete traversal without further callbacks.
    Stop,
}

/// Callback used by [`WalkOptions::with_enter`] and
/// [`WalkOptions::with_leave`].
pub type WalkCallback<'a, C> = Box<
    dyn for<'node, 'parent> FnMut(
            &'node dyn AstNode,
            Option<&'parent dyn AstNode>,
            &mut C,
        ) -> WalkAction
        + 'a,
>;

/// Depth-first traversal configuration with caller-owned context.
pub struct WalkOptions<'a, C = ()> {
    context: C,
    enter: Option<WalkCallback<'a, C>>,
    leave: Option<WalkCallback<'a, C>>,
    reverse: bool,
    filter: Option<HashSet<NodeType>>,
}

impl<C> WalkOptions<'_, C> {
    /// Creates walk options around caller-owned mutable state.
    #[must_use]
    pub fn new(context: C) -> Self {
        Self {
            context,
            enter: None,
            leave: None,
            reverse: false,
            filter: None,
        }
    }

    /// Sets reverse child iteration.
    #[must_use]
    pub const fn reverse(mut self, reverse: bool) -> Self {
        self.reverse = reverse;
        self
    }

    /// Restricts callbacks to the selected node types.
    ///
    /// Nonmatching nodes are still traversed so nested matches remain visible.
    #[must_use]
    pub fn with_filter(mut self, node_types: impl IntoIterator<Item = NodeType>) -> Self {
        self.filter = Some(node_types.into_iter().collect());
        self
    }

    /// Returns the final caller-owned context.
    #[must_use]
    pub fn into_context(self) -> C {
        self.context
    }

    /// Returns a shared view of the caller-owned context.
    #[must_use]
    pub const fn context(&self) -> &C {
        &self.context
    }

    /// Returns a mutable view of the caller-owned context.
    #[must_use]
    pub const fn context_mut(&mut self) -> &mut C {
        &mut self.context
    }
}

impl<'a, C> WalkOptions<'a, C> {
    /// Installs an enter callback.
    #[must_use]
    pub fn with_enter<F>(mut self, callback: F) -> Self
    where
        F: for<'node, 'parent> FnMut(
                &'node dyn AstNode,
                Option<&'parent dyn AstNode>,
                &mut C,
            ) -> WalkAction
            + 'a,
    {
        self.enter = Some(Box::new(callback));
        self
    }

    /// Installs a leave callback.
    #[must_use]
    pub fn with_leave<F>(mut self, callback: F) -> Self
    where
        F: for<'node, 'parent> FnMut(
                &'node dyn AstNode,
                Option<&'parent dyn AstNode>,
                &mut C,
            ) -> WalkAction
            + 'a,
    {
        self.leave = Some(Box::new(callback));
        self
    }
}

impl Default for WalkOptions<'_, ()> {
    fn default() -> Self {
        Self::new(())
    }
}

/// Walks an AST in depth-first order.
pub fn walk<C>(root: &dyn AstNode, options: &mut WalkOptions<'_, C>) {
    let mut stopped = false;
    visit(root, None, options, &mut stopped);
}

/// Finds the first node matching `predicate` in document order.
#[must_use]
pub fn find<F>(root: &dyn AstNode, predicate: F) -> Option<&dyn AstNode>
where
    F: Fn(&dyn AstNode) -> bool,
{
    find_impl(root, &predicate, false)
}

/// Finds the last node matching `predicate` in document order.
#[must_use]
pub fn find_last<F>(root: &dyn AstNode, predicate: F) -> Option<&dyn AstNode>
where
    F: Fn(&dyn AstNode) -> bool,
{
    find_impl(root, &predicate, true)
}

/// Finds all matching nodes in depth-first document order.
#[must_use]
pub fn find_all<F>(root: &dyn AstNode, predicate: F) -> Vec<&dyn AstNode>
where
    F: Fn(&dyn AstNode) -> bool,
{
    let mut matches = Vec::new();
    collect_matches(root, &predicate, &mut matches);
    matches
}

fn visit<C>(
    node: &dyn AstNode,
    parent: Option<&dyn AstNode>,
    options: &mut WalkOptions<'_, C>,
    stopped: &mut bool,
) {
    if *stopped {
        return;
    }
    let matches_filter = options
        .filter
        .as_ref()
        .is_none_or(|filter| filter.contains(&node.node_type()));
    let mut skip_children = false;
    if matches_filter && let Some(callback) = &mut options.enter {
        match callback(node, parent, &mut options.context) {
            WalkAction::Continue => {}
            WalkAction::Skip => skip_children = true,
            WalkAction::Stop => {
                *stopped = true;
                return;
            }
        }
    }

    if !skip_children {
        let mut children = node.children();
        if options.reverse {
            children.reverse();
        }
        for child in children {
            visit(child, Some(node), options, stopped);
            if *stopped {
                return;
            }
        }
    }

    if matches_filter
        && let Some(callback) = &mut options.leave
        && callback(node, parent, &mut options.context) == WalkAction::Stop
    {
        *stopped = true;
    }
}

fn find_impl<'a>(
    node: &'a dyn AstNode,
    predicate: &dyn Fn(&dyn AstNode) -> bool,
    reverse: bool,
) -> Option<&'a dyn AstNode> {
    if reverse {
        let mut children = node.children();
        children.reverse();
        for child in children {
            if let Some(found) = find_impl(child, predicate, reverse) {
                return Some(found);
            }
        }
        predicate(node).then_some(node)
    } else {
        if predicate(node) {
            return Some(node);
        }
        node.children()
            .into_iter()
            .find_map(|child| find_impl(child, predicate, reverse))
    }
}

fn collect_matches<'a>(
    node: &'a dyn AstNode,
    predicate: &dyn Fn(&dyn AstNode) -> bool,
    matches: &mut Vec<&'a dyn AstNode>,
) {
    if predicate(node) {
        matches.push(node);
    }
    for child in node.children() {
        collect_matches(child, predicate, matches);
    }
}

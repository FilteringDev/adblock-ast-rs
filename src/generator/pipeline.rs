//! AGTree v5-style generation entry-point types.

use crate::errors::GenerationError;
use crate::nodes::{
    CommentRule, CosmeticRule, FilterList, NetworkRule, Rule, ScriptletInjectionRule,
};

/// Generates one rule into canonical filter text.
#[derive(Copy, Clone, Debug, Default)]
pub struct RuleGenerator;

impl RuleGenerator {
    /// Generates one owned AST rule without a line ending.
    ///
    /// # Errors
    ///
    /// Returns a typed generation error when the AST cannot be serialized
    /// without losing its documented meaning.
    pub fn generate(rule: &Rule) -> Result<String, GenerationError> {
        super::generate_rule(rule)
    }
}

/// Generates a complete owned filter-list AST.
#[derive(Copy, Clone, Debug, Default)]
pub struct FilterListGenerator;

impl FilterListGenerator {
    /// Generates all rules in source order using retained line endings.
    ///
    /// # Errors
    ///
    /// Returns the first typed generation error.
    pub fn generate(filter_list: &FilterList) -> Result<String, GenerationError> {
        super::generate_filter_list(filter_list)
    }
}

/// Generates one comment-rule AST.
#[derive(Copy, Clone, Debug, Default)]
pub struct CommentRuleGenerator;

impl CommentRuleGenerator {
    /// Generates one comment rule.
    ///
    /// # Errors
    ///
    /// Returns a typed generation error for an invalid AST shape.
    pub fn generate(rule: &CommentRule) -> Result<String, GenerationError> {
        super::generate_comment_rule(rule)
    }
}

/// Generates one cosmetic-rule AST.
#[derive(Copy, Clone, Debug, Default)]
pub struct CosmeticRuleGenerator;

impl CosmeticRuleGenerator {
    /// Generates one cosmetic rule.
    ///
    /// # Errors
    ///
    /// Returns a typed generation error for an invalid AST shape.
    pub fn generate(rule: &CosmeticRule) -> Result<String, GenerationError> {
        super::generate_cosmetic_rule(rule)
    }
}

/// Generates one network or hosts-rule AST.
#[derive(Copy, Clone, Debug, Default)]
pub struct NetworkRuleGenerator;

impl NetworkRuleGenerator {
    /// Generates one network rule.
    ///
    /// # Errors
    ///
    /// Returns a typed generation error for an invalid AST shape.
    pub fn generate(rule: &NetworkRule) -> Result<String, GenerationError> {
        super::generate_network_rule(rule)
    }
}

/// Generates one scriptlet-injection AST.
#[derive(Copy, Clone, Debug, Default)]
pub struct ScriptletRuleGenerator;

impl ScriptletRuleGenerator {
    /// Generates one scriptlet rule.
    ///
    /// # Errors
    ///
    /// Returns a typed generation error for an invalid scriptlet shape.
    pub fn generate(rule: &ScriptletInjectionRule) -> Result<String, GenerationError> {
        super::generate_scriptlet_rule(rule)
    }
}

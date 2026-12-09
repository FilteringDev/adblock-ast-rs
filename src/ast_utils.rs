//! Internal structural transformations shared by AST consumers.

use crate::nodes::{
    CosmeticRule, DomainList, ModifierList, NetworkRule, Parameter, PseudoClassArgument, Rule,
    SelectorList, SimpleSelector, Value,
};

pub(crate) fn clear_converted_rule_sources(rule: &mut Rule) {
    rule.metadata_mut().span = None;
    rule.metadata_mut().raw = None;
    match rule {
        Rule::Network(network) => match network {
            NetworkRule::Basic(rule) => {
                clear_value(&mut rule.pattern);
                if let Some(list) = &mut rule.modifiers {
                    clear_modifier_sources(list);
                }
            }
            NetworkRule::Host(rule) => {
                clear_value(&mut rule.ip);
                for host in &mut rule.hostnames.children {
                    clear_value(host);
                }
                rule.hostnames.raw = None;
                if let Some(comment) = &mut rule.comment {
                    clear_value(comment);
                }
            }
        },
        Rule::Cosmetic(cosmetic) => clear_cosmetic_sources(cosmetic),
        Rule::Empty(_) | Rule::Raw(_) | Rule::Comment(_) | Rule::Invalid(_) => {}
    }
}

fn clear_cosmetic_sources(rule: &mut CosmeticRule) {
    match rule {
        CosmeticRule::Scriptlet(rule) => {
            clear_modifiers(rule.modifiers.as_mut());
            clear_domain_sources(&mut rule.domains);
            rule.separator.raw = None;
            rule.separator.span = None;
            rule.body.raw = None;
            rule.body.span = None;
            for call in &mut rule.body.children {
                call.raw = None;
                call.span = None;
                for parameter in &mut call.children {
                    match parameter {
                        Parameter::Empty { span, .. } => *span = None,
                        Parameter::Value(argument) => {
                            argument.raw = None;
                            argument.span = None;
                        }
                    }
                }
            }
        }
        CosmeticRule::ElementHiding(rule) => {
            clear_modifiers(rule.modifiers.as_mut());
            clear_domain_sources(&mut rule.domains);
            rule.separator.raw = None;
            rule.separator.span = None;
            clear_value(&mut rule.body.selector);
            rule.body.span = None;
            rule.body.raw = None;
        }
        CosmeticRule::CssInjection(rule) => {
            clear_modifiers(rule.modifiers.as_mut());
            clear_domain_sources(&mut rule.domains);
            rule.separator.raw = None;
            rule.separator.span = None;
            if let Some(media) = &mut rule.body.media_query {
                clear_value(media);
            }
            clear_value(&mut rule.body.selector);
            clear_value(&mut rule.body.declarations);
            rule.body.span = None;
            rule.body.raw = None;
        }
        CosmeticRule::HtmlFiltering(rule) => {
            clear_modifiers(rule.modifiers.as_mut());
            clear_domain_sources(&mut rule.domains);
            rule.separator.raw = None;
            rule.separator.span = None;
            clear_value(&mut rule.body.selector);
            if let Some(selector) = &mut rule.body.parsed_selector {
                clear_selector_sources(selector);
            }
            rule.body.span = None;
            rule.body.raw = None;
        }
        CosmeticRule::JsInjection(rule) => {
            clear_modifiers(rule.modifiers.as_mut());
            clear_domain_sources(&mut rule.domains);
            rule.separator.raw = None;
            rule.separator.span = None;
            clear_value(&mut rule.body);
        }
    }
}

fn clear_modifiers(modifiers: Option<&mut ModifierList>) {
    if let Some(modifiers) = modifiers {
        clear_modifier_sources(modifiers);
    }
}

fn clear_modifier_sources(list: &mut ModifierList) {
    list.raw = None;
    list.span = None;
    for modifier in &mut list.children {
        modifier.raw = None;
        modifier.span = None;
        clear_value(&mut modifier.name);
        if let Some(value) = &mut modifier.value {
            clear_value(value);
        }
    }
}

fn clear_domain_sources(list: &mut DomainList) {
    list.raw = None;
    list.span = None;
    for domain in &mut list.children {
        clear_value(&mut domain.value);
    }
}

fn clear_selector_sources(list: &mut SelectorList) {
    list.span = None;
    list.raw = None;
    for complex in &mut list.children {
        if let Some(combinator) = &mut complex.leading_combinator {
            clear_value(combinator);
        }
        for combinator in &mut complex.combinators {
            clear_value(combinator);
        }
        for compound in &mut complex.compounds {
            compound.span = None;
            compound.raw = None;
            for selector in &mut compound.children {
                match selector {
                    SimpleSelector::Type(value)
                    | SimpleSelector::Id(value)
                    | SimpleSelector::Class(value) => clear_value(value),
                    SimpleSelector::Universal { span, raw } => {
                        *span = None;
                        *raw = None;
                    }
                    SimpleSelector::Attribute(attribute) => {
                        clear_value(&mut attribute.name);
                        if let Some(operator) = &mut attribute.operator {
                            clear_value(operator);
                        }
                        if let Some(attribute_value) = &mut attribute.value {
                            clear_value(&mut attribute_value.value);
                        }
                        if let Some(case) = &mut attribute.case {
                            clear_value(case);
                        }
                        attribute.span = None;
                        attribute.raw = None;
                    }
                    SimpleSelector::PseudoClass(pseudo) => {
                        clear_value(&mut pseudo.name);
                        if let Some(argument) = &mut pseudo.argument {
                            match argument {
                                PseudoClassArgument::SelectorList(selector) => {
                                    clear_selector_sources(selector);
                                }
                                PseudoClassArgument::Raw(value) => clear_value(value),
                            }
                        }
                        pseudo.span = None;
                        pseudo.raw = None;
                    }
                }
            }
        }
        complex.span = None;
        complex.raw = None;
    }
}

fn clear_value<T>(value: &mut Value<T>) {
    value.raw = None;
    value.span = None;
}

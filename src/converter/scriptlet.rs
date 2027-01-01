use crate::compatibility_tables::{
    ArgumentRole, GenericPlatform, JsonPathDialect, ScriptletData, SpecificPlatform, scriptlets,
    wblock_scriptlet_data, wblock_scriptlet_name, wblock_ubo_scriptlet_data,
};
use crate::errors::{ConversionError, ConversionErrorKind};
use crate::nodes::{
    AdblockProduct, AdblockSyntax, CosmeticRule, CosmeticRuleSeparator, DomainList, ModifierList,
    Parameter, ParameterList, QuoteKind, Rule, ScriptletArgument, ScriptletInjectionRule,
    ScriptletInjectionRuleBody, Value,
};
use crate::validator::jsonpath::{
    JsonPathAnalysisState, JsonPathMode, JsonPathOperation, JsonPathSyntax,
    analyze_jsonpath_with_mode,
};

use super::orchestration::ConversionOptions;
use super::shared::{append_modifier_domains, clone_domains, error_at};

pub(super) fn convert_scriptlet(
    rule: &ScriptletInjectionRule,
    options: &ConversionOptions,
) -> Result<Vec<Rule>, ConversionError> {
    if rule.body.children.is_empty() {
        if !rule.exception {
            return Err(error_at(
                ConversionErrorKind::InvalidRule,
                "blocking scriptlet conversion requires a scriptlet call",
                rule.body.span.or(rule.metadata.span),
            ));
        }
        if options.target_output_product() == AdblockProduct::AdblockPlus {
            return Err(error_at(
                ConversionErrorKind::UnsupportedSyntax,
                "Adblock Plus snippets cannot represent an empty exception call",
                rule.body.span.or(rule.metadata.span),
            ));
        }
        let mut output = rule.clone();
        prepare_scriptlet_rule_shell(&mut output, rule, options)?;
        output.body.children.clear();
        return Ok(vec![Rule::Cosmetic(CosmeticRule::Scriptlet(output))]);
    }

    let (domains, modifiers) = convert_scriptlet_modifiers(rule, options)?;
    let mut calls = Vec::with_capacity(rule.body.children.len());
    for call in &rule.body.children {
        calls.push(convert_scriptlet_call(call, rule.metadata.syntax, options)?);
    }

    if rule.metadata.syntax == AdblockSyntax::AdblockPlus
        && options.target_output_product() != AdblockProduct::AdblockPlus
    {
        let mut template = rule.clone();
        template.domains = domains;
        template.modifiers = modifiers;
        prepare_scriptlet_shell_syntax(&mut template, options);
        template.body = ScriptletInjectionRuleBody::new(Vec::new());
        let mut expanded = Vec::with_capacity(calls.len());
        for call in calls {
            let mut output = template.clone();
            output.body = ScriptletInjectionRuleBody::new(vec![call]);
            let mut output = Rule::Cosmetic(CosmeticRule::Scriptlet(output));
            crate::ast_utils::clear_converted_rule_sources(&mut output);
            expanded.push(output);
        }
        return Ok(expanded);
    }

    let mut output = rule.clone();
    output.domains = domains;
    output.modifiers = modifiers;
    prepare_scriptlet_shell_syntax(&mut output, options);
    output.body = ScriptletInjectionRuleBody::new(calls);
    Ok(vec![Rule::Cosmetic(CosmeticRule::Scriptlet(output))])
}

fn prepare_scriptlet_rule_shell(
    output: &mut ScriptletInjectionRule,
    source: &ScriptletInjectionRule,
    options: &ConversionOptions,
) -> Result<(), ConversionError> {
    let (domains, modifiers) = convert_scriptlet_modifiers(source, options)?;
    output.domains = domains;
    output.modifiers = modifiers;
    prepare_scriptlet_shell_syntax(output, options);
    Ok(())
}

fn prepare_scriptlet_shell_syntax(
    output: &mut ScriptletInjectionRule,
    options: &ConversionOptions,
) {
    output.metadata.set_syntax(options.target_syntax());
    output.separator = Value::new(match (options.target_output_product(), output.exception) {
        (AdblockProduct::AdGuard, false) => CosmeticRuleSeparator::AdGuardScriptletInjection,
        (AdblockProduct::AdGuard, true) => {
            CosmeticRuleSeparator::AdGuardScriptletInjectionException
        }
        (
            AdblockProduct::UBlockOrigin
            | AdblockProduct::WBlock
            | AdblockProduct::Brave
            | AdblockProduct::Firefox,
            false,
        ) => CosmeticRuleSeparator::ElementHiding,
        (
            AdblockProduct::UBlockOrigin
            | AdblockProduct::WBlock
            | AdblockProduct::Brave
            | AdblockProduct::Firefox,
            true,
        ) => CosmeticRuleSeparator::ElementHidingException,
        (AdblockProduct::AdblockPlus, false) => CosmeticRuleSeparator::AdblockPlusSnippet,
        (AdblockProduct::AdblockPlus, true) => CosmeticRuleSeparator::AdblockPlusSnippetException,
    });
}

fn convert_scriptlet_modifiers(
    rule: &ScriptletInjectionRule,
    options: &ConversionOptions,
) -> Result<(DomainList, Option<ModifierList>), ConversionError> {
    let mut domains = clone_domains(&rule.domains);
    let Some(modifiers) = &rule.modifiers else {
        return Ok((domains, None));
    };
    if options.target_output_product() != AdblockProduct::UBlockOrigin {
        return Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            "the target scriptlet syntax does not support cosmetic modifiers",
            modifiers.span.or(rule.metadata.span),
        ));
    }
    if modifiers.children.len() != 1
        || modifiers.children[0].name.value != "domain"
        || modifiers.children[0].value.is_none()
    {
        return Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            "uBlock Origin scriptlets support only the single AdGuard domain-modifier bridge",
            modifiers.span.or(rule.metadata.span),
        ));
    }
    let Some(value) = &modifiers.children[0].value else {
        return Err(error_at(
            ConversionErrorKind::IncompatibleModifier,
            "domain modifier bridge requires a value",
            modifiers.children[0].span,
        ));
    };
    append_modifier_domains(&mut domains, &value.value, modifiers.children[0].span)?;
    Ok((domains, None))
}

fn convert_scriptlet_call(
    source: &ParameterList,
    source_syntax: AdblockSyntax,
    options: &ConversionOptions,
) -> Result<ParameterList, ConversionError> {
    let Some(Parameter::Value(name)) = source.children.first() else {
        return Err(error_at(
            ConversionErrorKind::UnsupportedScriptlet,
            "scriptlet call has no name",
            source.span,
        ));
    };
    let source_name = name.value.as_str();
    if source_syntax == AdblockSyntax::AdblockPlus
        && options.target_output_product() == AdblockProduct::AdblockPlus
        && (source_name.starts_with("log-if-") || source_name == "race")
    {
        return Ok(source.clone());
    }
    let row = scriptlets().row(source_name);
    let target = target_scriptlet(source_name, source_syntax, options.target);
    if row.is_none() && target.is_none() {
        return Err(error_at(
            ConversionErrorKind::UnsupportedScriptlet,
            format!("unknown scriptlet name {source_name:?}"),
            name.span.or(source.span),
        ));
    }
    let Some((target_name, target_data)) = target else {
        return Err(error_at(
            ConversionErrorKind::UnsupportedScriptlet,
            format!(
                "scriptlet {source_name:?} is not supported on {}",
                options.target.as_str()
            ),
            name.span.or(source.span),
        ));
    };
    let source_data = row.and_then(|row| data_for_product(row.entries, source_syntax.product()));
    if target_data.metadata.removed {
        return Err(error_at(
            ConversionErrorKind::UnsupportedScriptlet,
            format!(
                "scriptlet {:?} is removed on {}",
                target_data.metadata.name,
                options.target.as_str()
            ),
            name.span.or(source.span),
        ));
    }

    let mut output = source.clone();
    output.children[0] = Parameter::Value(ScriptletArgument::new(
        target_name,
        quote_for_target_name(options.target_output_product()),
    ));
    if row.is_some_and(|row| {
        matches!(
            row.identity,
            "scriptlets/json-prune-fetch-response" | "scriptlets/json-prune-xhr-response"
        )
    }) && source_syntax == AdblockSyntax::UBlockOrigin
        && options.target_output_product() == AdblockProduct::AdGuard
    {
        remap_ubo_prune_response(&mut output, source.span)?;
    }
    apply_target_quotes(&mut output, options.target_output_product())?;
    if let Some(source_data) = source_data {
        convert_scriptlet_jsonpath(
            &mut output,
            source_data,
            target_data,
            source_syntax,
            options,
        )?;
    }

    match row.map_or("", |row| row.identity) {
        "scriptlets/set-constant" => {
            convert_set_constant(&mut output, source_syntax, options.target_output_product())?;
        }
        "scriptlets/prevent-fetch" => {
            convert_prevent_fetch(&mut output, source_syntax, options.target_output_product());
        }
        "scriptlets/remove-attr" | "scriptlets/remove-class" => {
            if source_syntax == AdblockSyntax::UBlockOrigin
                && options.target_output_product() == AdblockProduct::AdGuard
            {
                compact_ubo_remove_args(&mut output);
            }
        }
        "scriptlets/json-prune-fetch-response" | "scriptlets/json-prune-xhr-response"
            if source_syntax == AdblockSyntax::AdGuard
                && options.target_output_product() == AdblockProduct::UBlockOrigin =>
        {
            remap_adg_prune_response(&mut output);
        }
        _ => {}
    }
    apply_target_quotes(&mut output, options.target_output_product())?;
    ensure_target_delimiters_reversible(&output, options.target_output_product())?;
    output.span = None;
    output.raw = None;
    Ok(output)
}

fn data_for_product(
    entries: &'static [crate::compatibility_tables::PlatformData<ScriptletData>],
    product: Option<AdblockProduct>,
) -> Option<&'static ScriptletData> {
    let product = product?;
    let mask = match product {
        AdblockProduct::AdGuard => GenericPlatform::AdgAny.mask(),
        AdblockProduct::UBlockOrigin
        | AdblockProduct::WBlock
        | AdblockProduct::Brave
        | AdblockProduct::Firefox => GenericPlatform::UboAny.mask(),
        AdblockProduct::AdblockPlus => GenericPlatform::AbpAny.mask(),
    };
    entries
        .iter()
        .find(|entry| entry.platforms.overlaps(mask))
        .map(|entry| &entry.data)
}

/// Resolves the spelling and parameter contract to emit for `target`.
fn target_scriptlet(
    source_name: &str,
    source_syntax: AdblockSyntax,
    target: SpecificPlatform,
) -> Option<(&'static str, &'static ScriptletData)> {
    if target.product() != AdblockProduct::WBlock {
        if let Some(data) = scriptlets().row_for_platform(source_name, target) {
            return Some((data.metadata.name, data));
        }
        if target.product() != AdblockProduct::UBlockOrigin {
            return None;
        }
        let row = scriptlets().row(source_name)?;
        let logical = row
            .entries
            .iter()
            .find(|entry| {
                entry
                    .platforms
                    .contains(SpecificPlatform::UboExtChrome.mask())
            })?
            .data
            .metadata
            .name;
        let data = scriptlets().row_for_platform(logical, target)?;
        return Some((data.metadata.name, data));
    }
    // wBlock admits uBO spellings by name only. Emit the uBO spelling of the
    // same logical scriptlet, but only when the wBlock catalog accepts it.
    if let Some(data) = wblock_ubo_scriptlet_data(source_name) {
        return std::iter::once(data.metadata.name)
            .chain(data.metadata.aliases.iter().copied())
            .find(|name| wblock_scriptlet_name(name).is_some())
            .map(|name| (name, data));
    }
    if source_syntax != AdblockSyntax::UBlockOrigin {
        return None;
    }
    let data = wblock_scriptlet_data(source_name)?;
    Some((data.metadata.name, data))
}

const fn quote_for_target_name(product: AdblockProduct) -> QuoteKind {
    match product {
        AdblockProduct::AdGuard => QuoteKind::Single,
        AdblockProduct::UBlockOrigin
        | AdblockProduct::AdblockPlus
        | AdblockProduct::WBlock
        | AdblockProduct::Brave
        | AdblockProduct::Firefox => QuoteKind::Unquoted,
    }
}

fn apply_target_quotes(
    call: &mut ParameterList,
    product: AdblockProduct,
) -> Result<(), ConversionError> {
    let parameter_count = call.children.len();
    let call_span = call.span;
    for (index, parameter) in call.children.iter_mut().enumerate() {
        if matches!(parameter, Parameter::Empty { .. })
            && matches!(
                product,
                AdblockProduct::AdGuard | AdblockProduct::AdblockPlus
            )
        {
            *parameter = Parameter::Value(ScriptletArgument::new("", QuoteKind::Single));
        }
        if let Parameter::Value(argument) = parameter {
            let quote = target_quote_style(&argument.value, product).ok_or_else(|| {
                error_at(
                    ConversionErrorKind::UnsupportedScriptlet,
                    "scriptlet argument quote cannot be represented safely in the target syntax",
                    argument.span,
                )
            })?;
            let trailing_backslash = has_odd_trailing_backslashes(&argument.value);
            let safe_abp_tail = product == AdblockProduct::AdblockPlus
                && quote == QuoteKind::Unquoted
                && index + 1 == parameter_count;
            if trailing_backslash && !safe_abp_tail {
                return Err(error_at(
                    ConversionErrorKind::UnsupportedScriptlet,
                    "an odd trailing backslash cannot precede the target scriptlet delimiter",
                    argument.span.or(call_span),
                ));
            }
            argument.quote = quote;
        }
    }
    Ok(())
}

fn target_quote_style(value: &str, product: AdblockProduct) -> Option<QuoteKind> {
    if value.bytes().any(|byte| matches!(byte, 0 | b'\r' | b'\n')) {
        return None;
    }
    if value.is_empty() {
        return Some(QuoteKind::Single);
    }
    let requires_quote = value.chars().any(|character| {
        matches!(character, '\'' | '"' | '`')
            || (product == AdblockProduct::AdblockPlus
                && (character == ';' || (character.is_ascii_whitespace() && character != ' ')))
    });
    if matches!(
        product,
        AdblockProduct::UBlockOrigin
            | AdblockProduct::AdblockPlus
            | AdblockProduct::Brave
            | AdblockProduct::Firefox
    ) && !requires_quote
    {
        return Some(QuoteKind::Unquoted);
    }

    [
        (QuoteKind::Single, '\''),
        (QuoteKind::Double, '"'),
        (QuoteKind::Backtick, '`'),
    ]
    .into_iter()
    .find_map(|(kind, quote)| {
        (kind != QuoteKind::Backtick || product != AdblockProduct::AdGuard)
            .then(|| quote_representable(value, quote).then_some(kind))
            .flatten()
    })
}

fn quote_representable(value: &str, quote: char) -> bool {
    let bytes = value.as_bytes();
    let quote = quote as u8;
    bytes.iter().enumerate().all(|(index, byte)| {
        if *byte != quote {
            return true;
        }
        bytes[..index]
            .iter()
            .rev()
            .take_while(|byte| **byte == b'\\')
            .count()
            % 2
            == 0
    })
}

fn has_odd_trailing_backslashes(value: &str) -> bool {
    value
        .as_bytes()
        .iter()
        .rev()
        .take_while(|byte| **byte == b'\\')
        .count()
        % 2
        == 1
}

fn ensure_target_delimiters_reversible(
    call: &ParameterList,
    product: AdblockProduct,
) -> Result<(), ConversionError> {
    let delimiter = match product {
        AdblockProduct::AdGuard => return Ok(()),
        AdblockProduct::UBlockOrigin
        | AdblockProduct::WBlock
        | AdblockProduct::Brave
        | AdblockProduct::Firefox => ',',
        AdblockProduct::AdblockPlus => ' ',
    };
    for parameter in &call.children {
        let Parameter::Value(argument) = parameter else {
            continue;
        };
        if has_odd_backslash_before(&argument.value, delimiter) {
            return Err(error_at(
                ConversionErrorKind::UnsupportedScriptlet,
                format!(
                    "argument value cannot preserve a backslash before target delimiter {delimiter:?}"
                ),
                argument.span.or(call.span),
            ));
        }
    }
    Ok(())
}

fn has_odd_backslash_before(value: &str, delimiter: char) -> bool {
    let bytes = value.as_bytes();
    let delimiter = delimiter as u8;
    bytes.iter().enumerate().any(|(index, byte)| {
        if *byte != delimiter {
            return false;
        }
        let mut slashes = 0;
        for previous in bytes[..index].iter().rev() {
            if *previous != b'\\' {
                break;
            }
            slashes += 1;
        }
        slashes % 2 == 1
    })
}

fn convert_set_constant(
    call: &mut ParameterList,
    source: AdblockSyntax,
    target: AdblockProduct,
) -> Result<(), ConversionError> {
    let Some(Parameter::Value(argument)) = call.children.get_mut(2) else {
        return Ok(());
    };
    match (source, target, argument.value.as_str()) {
        (AdblockSyntax::AdGuard, AdblockProduct::UBlockOrigin, "") => {
            argument.quote = QuoteKind::Single;
        }
        (AdblockSyntax::AdGuard, AdblockProduct::UBlockOrigin, "emptyArr") => {
            argument.value = "[]".to_owned();
            argument.quote = QuoteKind::Unquoted;
        }
        (AdblockSyntax::AdGuard, AdblockProduct::UBlockOrigin, "emptyObj") => {
            argument.value = "{}".to_owned();
            argument.quote = QuoteKind::Unquoted;
        }
        (AdblockSyntax::UBlockOrigin, AdblockProduct::AdGuard, "[]") => {
            argument.value = "emptyArr".to_owned();
        }
        (AdblockSyntax::UBlockOrigin, AdblockProduct::AdGuard, "{}") => {
            argument.value = "emptyObj".to_owned();
        }
        _ => {}
    }
    Ok(())
}

fn convert_prevent_fetch(call: &mut ParameterList, source: AdblockSyntax, target: AdblockProduct) {
    let Some(Parameter::Value(argument)) = call.children.get_mut(1) else {
        if source == AdblockSyntax::AdGuard && target == AdblockProduct::UBlockOrigin {
            call.children.push(Parameter::Value(ScriptletArgument::new(
                "/^/",
                QuoteKind::Unquoted,
            )));
        }
        return;
    };
    if source == AdblockSyntax::AdGuard && target == AdblockProduct::UBlockOrigin {
        if matches!(argument.value.as_str(), "" | "*") {
            argument.value = "/^/".to_owned();
        }
    } else if source == AdblockSyntax::UBlockOrigin
        && target == AdblockProduct::AdGuard
        && argument.value == "/^/"
    {
        argument.value = "*".to_owned();
    }
}

fn compact_ubo_remove_args(call: &mut ParameterList) {
    if call.children.len() <= 3 {
        return;
    }
    let mut selectors = Vec::new();
    let mut applying = None;
    for parameter in call.children.drain(2..) {
        let Some(value) = parameter_value(&parameter) else {
            selectors.push(String::new());
            continue;
        };
        if matches!(value, "asap" | "stay" | "complete") {
            applying = Some(value.to_owned());
        } else {
            selectors.push(value.trim().to_owned());
        }
    }
    if !selectors.is_empty() {
        call.children.push(Parameter::Value(ScriptletArgument::new(
            selectors.join(", "),
            QuoteKind::Single,
        )));
    } else if applying.is_some() {
        call.children.push(Parameter::Value(ScriptletArgument::new(
            "",
            QuoteKind::Single,
        )));
    }
    if let Some(applying) = applying {
        call.children.push(Parameter::Value(ScriptletArgument::new(
            applying,
            QuoteKind::Single,
        )));
    }
}

fn remap_ubo_prune_response(
    call: &mut ParameterList,
    span: Option<crate::nodes::SourceSpan>,
) -> Result<(), ConversionError> {
    let first = call
        .children
        .get(1)
        .cloned()
        .unwrap_or_else(empty_value_parameter);
    let had_second = call.children.len() > 2;
    let second = call
        .children
        .get(2)
        .cloned()
        .unwrap_or_else(empty_value_parameter);
    let mut props = None;
    let mut stack = None;
    let mut index = 3;
    while index < call.children.len() {
        let key = parameter_value(&call.children[index]).unwrap_or("");
        let value = call
            .children
            .get(index + 1)
            .cloned()
            .unwrap_or_else(empty_value_parameter);
        match key {
            "propsToMatch" => props = Some(value),
            "stackToMatch" => stack = Some(value),
            "" => {}
            _ => {
                return Err(error_at(
                    ConversionErrorKind::UnsupportedScriptlet,
                    format!("prune-response key {key:?} has no AdGuard positional mapping"),
                    parameter_span(&call.children[index]).or(span),
                ));
            }
        }
        index += 2;
    }
    let name = call.children[0].clone();
    call.children = vec![name, first];
    if had_second || props.is_some() || stack.is_some() {
        call.children.push(second);
    }
    if props.is_some() || stack.is_some() {
        call.children
            .push(props.unwrap_or_else(empty_value_parameter));
    }
    if let Some(stack) = stack {
        call.children.push(stack);
    }
    Ok(())
}

fn remap_adg_prune_response(call: &mut ParameterList) {
    let props = call.children.get(3).cloned();
    let stack = call.children.get(4).cloned();
    call.children.truncate(3);
    if let Some(props) = props.filter(parameter_is_nonempty) {
        call.children.push(Parameter::Value(ScriptletArgument::new(
            "propsToMatch",
            QuoteKind::Unquoted,
        )));
        call.children.push(props);
    }
    if let Some(stack) = stack.filter(parameter_is_nonempty) {
        call.children.push(Parameter::Value(ScriptletArgument::new(
            "stackToMatch",
            QuoteKind::Unquoted,
        )));
        call.children.push(stack);
    }
}

fn parameter_is_nonempty(parameter: &Parameter) -> bool {
    parameter_value(parameter).is_some_and(|value| !value.is_empty())
}

fn parameter_value(parameter: &Parameter) -> Option<&str> {
    match parameter {
        Parameter::Value(argument) => Some(&argument.value),
        Parameter::Empty { .. } => None,
    }
}

fn parameter_span(parameter: &Parameter) -> Option<crate::nodes::SourceSpan> {
    match parameter {
        Parameter::Value(argument) => argument.span,
        Parameter::Empty { span, .. } => *span,
    }
}

fn empty_value_parameter() -> Parameter {
    Parameter::Value(ScriptletArgument::new("", QuoteKind::Single))
}

fn convert_scriptlet_jsonpath(
    call: &mut ParameterList,
    source_data: &ScriptletData,
    target_data: &ScriptletData,
    source_syntax: AdblockSyntax,
    options: &ConversionOptions,
) -> Result<(), ConversionError> {
    let supplied = &mut call.children[1..];
    let source_mode_index = source_data.parameters.len();
    let mode = supplied
        .get(source_mode_index)
        .and_then(parameter_value)
        .and_then(JsonPathMode::from_token);
    for (index, source_contract) in source_data.parameters.iter().enumerate() {
        if !matches!(
            source_contract.role,
            ArgumentRole::JsonPath | ArgumentRole::JsonPathNeedle
        ) {
            continue;
        }
        let Some(Parameter::Value(argument)) = supplied.get_mut(index) else {
            continue;
        };
        if argument.value.is_empty() {
            continue;
        }
        let Some(source_dialect) = source_contract.json_path_dialect else {
            return Err(error_at(
                ConversionErrorKind::UnsupportedJsonPath,
                "JSONPath argument lacks source dialect metadata",
                argument.span,
            ));
        };
        let target_contract = target_data.parameters.get(index).ok_or_else(|| {
            error_at(
                ConversionErrorKind::UnsupportedJsonPath,
                "target scriptlet has no corresponding JSONPath argument",
                argument.span,
            )
        })?;
        let Some(target_dialect) = target_contract.json_path_dialect else {
            return Err(error_at(
                ConversionErrorKind::UnsupportedJsonPath,
                "target argument has no JSONPath dialect",
                argument.span,
            ));
        };
        let analysis = analyze_jsonpath_with_mode(
            &argument.value,
            argument.span,
            source_dialect,
            source_contract.role,
            mode.unwrap_or(JsonPathMode::Auto),
        );
        if analysis.state() != JsonPathAnalysisState::Supported {
            return Err(error_at(
                ConversionErrorKind::UnsupportedJsonPath,
                analysis
                    .diagnostic()
                    .unwrap_or("source JSONPath is not in the supported subset"),
                analysis.span(),
            ));
        }
        if analysis.operation() != JsonPathOperation::Prune {
            return Err(error_at(
                ConversionErrorKind::UnsupportedJsonPath,
                "cross-syntax JSONPath assignment and append operations are not converted",
                analysis.span(),
            ));
        }
        if source_contract.role == ArgumentRole::JsonPathNeedle
            && (argument.value.starts_with('/') || argument.value.starts_with("url:"))
        {
            continue;
        }
        convert_jsonpath_expression(
            argument,
            source_dialect,
            target_dialect,
            analysis.syntax(),
            options,
        )?;
    }

    if let Some(mode) = mode {
        if source_syntax == AdblockSyntax::AdGuard
            && options.target_output_product() != AdblockProduct::AdGuard
        {
            if call.children.len() > source_data.parameters.len() + 1 {
                call.children.remove(source_data.parameters.len() + 1);
            }
        } else if mode == JsonPathMode::JsonPath {
            let _ = mode;
        }
    }
    if source_syntax == AdblockSyntax::UBlockOrigin
        && options.target_output_product() == AdblockProduct::AdGuard
        && call.children[1..]
            .iter()
            .enumerate()
            .any(|(index, parameter)| {
                source_data.parameters.get(index).is_some_and(|contract| {
                    matches!(
                        contract.role,
                        ArgumentRole::JsonPath | ArgumentRole::JsonPathNeedle
                    )
                }) && parameter_value(parameter).is_some_and(|value| value.starts_with("$"))
            })
        && call
            .children
            .get(source_data.parameters.len() + 1)
            .and_then(parameter_value)
            .is_none_or(|value| JsonPathMode::from_token(value).is_none())
    {
        while call.children.len() < target_data.parameters.len() + 1 {
            call.children.push(empty_value_parameter());
        }
        call.children.push(Parameter::Value(ScriptletArgument::new(
            "jsonpath",
            QuoteKind::Single,
        )));
    }
    Ok(())
}

fn convert_jsonpath_expression(
    argument: &mut ScriptletArgument,
    source_dialect: JsonPathDialect,
    target_dialect: JsonPathDialect,
    source_syntax: Option<JsonPathSyntax>,
    options: &ConversionOptions,
) -> Result<(), ConversionError> {
    if source_dialect == JsonPathDialect::AdblockPlus
        || target_dialect == JsonPathDialect::AdblockPlus
    {
        return Err(error_at(
            ConversionErrorKind::UnsupportedJsonPath,
            "Adblock Plus raw prune paths are not crossed into another JSONPath dialect",
            argument.span,
        ));
    }
    let source_v2 = source_syntax == Some(JsonPathSyntax::UBlockOriginV2);
    let source_adg_json = source_syntax == Some(JsonPathSyntax::AdGuardJsonPath);
    let target_v2 = source_adg_json || source_v2;
    let value = argument
        .value
        .strip_prefix("v2:")
        .unwrap_or(&argument.value);
    if (source_v2 || source_adg_json)
        && !(options.filter_list_trusted
            && options.trusted_resource_eligible
            && options.jsonpath_assignment_allowed)
    {
        return Err(error_at(
            ConversionErrorKind::UnsupportedJsonPath,
            "v2/jsonpath dialect conversion requires explicit trusted JSONPath permission",
            argument.span,
        ));
    }

    let Some(simple) = simple_path(value) else {
        return Err(error_at(
            ConversionErrorKind::UnsupportedJsonPath,
            "JSONPath is outside the documented dotted-path/index subset",
            argument.span,
        ));
    };
    argument.value = match target_dialect {
        JsonPathDialect::AdGuard => {
            if target_v2 {
                format!("$.{simple}")
            } else {
                simple.clone()
            }
        }
        JsonPathDialect::UBlockOrigin => {
            if target_v2 {
                format!("v2:$.{simple}")
            } else {
                simple.clone()
            }
        }
        JsonPathDialect::AdblockPlus => {
            return Err(error_at(
                ConversionErrorKind::UnsupportedJsonPath,
                "Adblock Plus raw paths cannot be crossed",
                argument.span,
            ));
        }
    };
    Ok(())
}

fn simple_path(value: &str) -> Option<String> {
    let value = value.strip_prefix("v2:").unwrap_or(value).trim();
    let value = value
        .strip_prefix("$.")
        .or_else(|| value.strip_prefix('$'))
        .unwrap_or(value);
    if value.starts_with('[') || value.is_empty() {
        return None;
    }
    if value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'[' | b']' | b'-')
    }) && !value.contains("..")
        && !value.starts_with('.')
        && !value.ends_with('.')
    {
        Some(value.to_owned())
    } else {
        None
    }
}

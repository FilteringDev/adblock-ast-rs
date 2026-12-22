use super::{ScriptletValueContract, generated::SCRIPTLET_VALUE_CONTRACTS};
use crate::nodes::AdblockSyntax;

/// Independently modeled value constraint for a known AdGuard scriptlet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScriptletValueConstraint {
    Cookie,
    Storage,
    WBlockCookie,
    WBlockStorage,
}

impl ScriptletValueConstraint {
    /// Returns whether `value` is admitted by the exact scriptlet constraint.
    #[must_use]
    pub fn accepts(self, value: &str) -> bool {
        let Some(contract) = self.contract() else {
            return false;
        };
        let storage = matches!(self, Self::Storage | Self::WBlockStorage);
        let is_alias =
            value == contract.empty_array_keyword || value == contract.empty_object_keyword;
        if is_alias {
            return self != Self::WBlockCookie;
        }
        if value == contract.remove_keyword {
            return storage;
        }

        let unquoted = if contract.double_quoted_values {
            unquote_once(value).unwrap_or(value)
        } else {
            value
        };
        if keyword_value(
            contract.shared_keywords,
            unquoted,
            contract.ascii_case_folding,
        ) {
            return true;
        }
        if storage
            && keyword_value(
                contract.storage_keywords,
                unquoted,
                contract.ascii_case_folding,
            )
        {
            return true;
        }
        limited_integer(unquoted, contract.minimum_integer, contract.maximum_integer)
    }

    /// Returns a stable diagnostic label for this exact constraint.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cookie => "limited AdGuard cookie value",
            Self::Storage => "limited AdGuard storage value",
            Self::WBlockCookie => "limited wBlock cookie value",
            Self::WBlockStorage => "limited wBlock storage value",
        }
    }

    fn contract(self) -> Option<&'static ScriptletValueContract> {
        match self {
            Self::Cookie | Self::Storage => {
                generated_contract("scriptlet-values/adguard-limited-values", "AdGuard")
            }
            Self::WBlockCookie | Self::WBlockStorage => {
                generated_contract("scriptlet-values/wblock-limited-values", "UBlockOrigin")
            }
        }
    }
}

fn generated_contract(identity: &str, syntax: &str) -> Option<&'static ScriptletValueContract> {
    SCRIPTLET_VALUE_CONTRACTS
        .iter()
        .find(|contract| contract.identity == identity && contract.syntax == syntax)
}

fn unquote_once(value: &str) -> Option<&str> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    (!inner.is_empty()).then_some(inner)
}

fn keyword_value(values: &[&str], value: &str, ascii: bool) -> bool {
    if ascii {
        values
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(value))
    } else {
        let lowercase = value.to_lowercase();
        values.iter().any(|allowed| *allowed == lowercase)
    }
}

fn limited_integer(value: &str, minimum: i32, maximum: i32) -> bool {
    let (negative, digits) = value
        .strip_prefix('-')
        .map_or((false, value), |digits| (true, digits));
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let magnitude = digits.bytes().fold(0_i64, |number, digit| {
        number
            .saturating_mul(10)
            .saturating_add(i64::from(digit - b'0'))
    });
    let parsed = if negative {
        magnitude.saturating_neg()
    } else {
        magnitude
    };
    parsed >= i64::from(minimum) && parsed <= i64::from(maximum)
}

/// Resolves one exact independently authored value contract.
///
/// This is intentionally AdGuard-specific. A matching spelling in another
/// product does not inherit this behavior.
#[must_use]
pub fn scriptlet_value_constraint(
    syntax: AdblockSyntax,
    scriptlet: &str,
    parameter: &str,
) -> Option<ScriptletValueConstraint> {
    if syntax != AdblockSyntax::AdGuard {
        return None;
    }
    let contract = generated_contract("scriptlet-values/adguard-limited-values", "AdGuard")?;
    if parameter != contract.parameter {
        return None;
    }
    if contract.cookie_scriptlets.contains(&scriptlet) {
        Some(ScriptletValueConstraint::Cookie)
    } else if contract.storage_scriptlets.contains(&scriptlet) {
        Some(ScriptletValueConstraint::Storage)
    } else {
        None
    }
}

/// Resolves the exact independently authored wBlock limited-value contract.
///
/// The admitted wBlock source applies these bounds to uBlock-style cookie and
/// storage scriptlets in its extension runtime. AdGuard-style calls remain a
/// separate execution path.
#[must_use]
pub fn wblock_scriptlet_value_constraint(
    syntax: AdblockSyntax,
    scriptlet: &str,
    parameter: &str,
) -> Option<ScriptletValueConstraint> {
    if syntax != AdblockSyntax::UBlockOrigin {
        return None;
    }
    let contract = generated_contract("scriptlet-values/wblock-limited-values", "UBlockOrigin")?;
    if parameter != contract.parameter {
        return None;
    }
    if contract.cookie_scriptlets.contains(&scriptlet) {
        Some(ScriptletValueConstraint::WBlockCookie)
    } else if contract.storage_scriptlets.contains(&scriptlet) {
        Some(ScriptletValueConstraint::WBlockStorage)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ScriptletValueConstraint, scriptlet_value_constraint, wblock_scriptlet_value_constraint,
    };
    use crate::nodes::AdblockSyntax;

    #[test]
    fn cookie_constraint_matches_shared_keywords_aliases_quotes_and_signed_range() {
        let constraint = ScriptletValueConstraint::Cookie;
        for value in [
            "true",
            "NECESSARY",
            "oK",
            "checKed",
            "agree",
            "APPROVED",
            "dismissed",
            "functional",
            "unset",
            "emptyArr",
            "emptyObj",
            "-32767",
            "-1",
            "-0",
            "0",
            "0010000",
            "32767",
            "\"no\"",
            "\"-1\"",
            "\"32767\"",
        ] {
            assert!(constraint.accepts(value), "{value}");
        }
        for value in [
            "",
            "\"\"",
            "[]",
            "{}",
            "$remove$",
            "\"emptyArr\"",
            "\"$remove$\"",
            "+1",
            "-32768",
            "32768",
            "\"\"no\"\"",
            "custom",
            "EmptyArr",
        ] {
            assert!(!constraint.accepts(value), "{value}");
        }
    }

    #[test]
    fn storage_constraint_adds_only_current_storage_values() {
        let constraint = ScriptletValueConstraint::Storage;
        for value in [
            "",
            "\"\"",
            "\"\"\"\"",
            "[]",
            "{}",
            "NULL",
            "undefined",
            "\"UNDEFINED\"",
            "\"[]\"",
            "\"{}\"",
            "$remove$",
            "emptyArr",
            "emptyObj",
            "-32767",
            "32767",
        ] {
            assert!(constraint.accepts(value), "{value}");
        }
        for value in [
            "+1",
            "-32768",
            "32768",
            "custom",
            "EmptyObj",
            "$REMOVE$",
            "\"$remove$\"",
        ] {
            assert!(!constraint.accepts(value), "{value}");
        }
    }

    #[test]
    fn generated_constraints_do_not_leak_to_other_products_or_trusted_names() {
        assert_eq!(
            scriptlet_value_constraint(AdblockSyntax::AdGuard, "set-cookie", "value"),
            Some(ScriptletValueConstraint::Cookie)
        );
        assert_eq!(
            scriptlet_value_constraint(
                AdblockSyntax::AdGuard,
                "ubo-set-local-storage-item.js",
                "value"
            ),
            Some(ScriptletValueConstraint::Storage)
        );
        for (syntax, scriptlet) in [
            (AdblockSyntax::UBlockOrigin, "set-cookie.js"),
            (AdblockSyntax::AdGuard, "trusted-set-cookie"),
            (AdblockSyntax::AdGuard, "trusted-set-local-storage-item"),
        ] {
            assert_eq!(
                scriptlet_value_constraint(syntax, scriptlet, "value"),
                None,
                "{syntax:?} {scriptlet}"
            );
        }
    }

    #[test]
    fn wblock_values_are_ascii_folded_and_ubo_scoped() {
        let cookie = wblock_scriptlet_value_constraint(
            AdblockSyntax::UBlockOrigin,
            "set-cookie.js",
            "value",
        )
        .expect("wBlock cookie value");
        assert!(cookie.accepts("NECESSARY"));
        assert!(!cookie.accepts("oK"));
        assert!(!cookie.accepts("emptyArr"));

        let storage = wblock_scriptlet_value_constraint(
            AdblockSyntax::UBlockOrigin,
            "set-local-storage-item.js",
            "value",
        )
        .expect("wBlock storage value");
        assert!(storage.accepts("emptyArr"));
        assert!(storage.accepts("$remove$"));
        assert!(!storage.accepts("custom"));
        assert_eq!(
            wblock_scriptlet_value_constraint(AdblockSyntax::AdGuard, "set-cookie", "value"),
            None
        );
    }
}

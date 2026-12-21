use crate::nodes::AdblockSyntax;

const COOKIE_VALUES: &[&str] = &[
    "true",
    "t",
    "false",
    "f",
    "yes",
    "y",
    "no",
    "n",
    "ok",
    "on",
    "off",
    "accept",
    "accepted",
    "notaccepted",
    "reject",
    "rejected",
    "allow",
    "allowed",
    "disallow",
    "deny",
    "denied",
    "enable",
    "enabled",
    "disable",
    "disabled",
    "necessary",
    "required",
    "hide",
    "hidden",
    "essential",
    "nonessential",
    "checked",
    "unchecked",
    "forbidden",
    "forever",
    "declined",
    "mandatory",
    "all",
];

const STORAGE_VALUES: &[&str] = &[
    "undefined",
    "false",
    "true",
    "null",
    "",
    "yes",
    "no",
    "on",
    "off",
    "accept",
    "accepted",
    "reject",
    "rejected",
    "allowed",
    "denied",
    "forbidden",
    "forever",
];

/// Independently modeled value constraint for a known AdGuard scriptlet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScriptletValueConstraint {
    Cookie,
    Storage,
}

impl ScriptletValueConstraint {
    /// Returns whether `value` is admitted by the exact scriptlet constraint.
    #[must_use]
    pub fn accepts(self, value: &str) -> bool {
        match self {
            Self::Cookie => {
                keyword_value(COOKIE_VALUES, value)
                    || matches!(value, "emptyArr" | "emptyObj")
                    || unsigned_integer(value)
            }
            Self::Storage => {
                keyword_value(STORAGE_VALUES, value)
                    || matches!(value, "emptyArr" | "emptyObj" | "$remove$")
                    || unsigned_integer(value)
            }
        }
    }

    /// Returns a stable diagnostic label for this exact constraint.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cookie => "limited AdGuard cookie value",
            Self::Storage => "limited AdGuard storage value",
        }
    }
}

fn keyword_value(values: &[&str], value: &str) -> bool {
    let lowercase = value.to_lowercase();
    values.iter().any(|allowed| *allowed == lowercase)
}

fn unsigned_integer(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.bytes().fold(0_u32, |number, digit| {
            number
                .saturating_mul(10)
                .saturating_add(u32::from(digit - b'0'))
        }) <= 32_767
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
    if syntax != AdblockSyntax::AdGuard || parameter != "value" {
        return None;
    }
    match scriptlet {
        "set-cookie"
        | "set-cookie.js"
        | "ubo-set-cookie"
        | "ubo-set-cookie.js"
        | "set-cookie-reload"
        | "set-cookie-reload.js"
        | "ubo-set-cookie-reload"
        | "ubo-set-cookie-reload.js" => Some(ScriptletValueConstraint::Cookie),
        "set-local-storage-item"
        | "set-local-storage-item.js"
        | "ubo-set-local-storage-item"
        | "ubo-set-local-storage-item.js"
        | "set-session-storage-item"
        | "set-session-storage-item.js"
        | "ubo-set-session-storage-item"
        | "ubo-set-session-storage-item.js" => Some(ScriptletValueConstraint::Storage),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{ScriptletValueConstraint, scriptlet_value_constraint};
    use crate::nodes::AdblockSyntax;

    #[test]
    fn cookie_constraint_matches_the_pinned_adguard_helper() {
        let constraint = ScriptletValueConstraint::Cookie;
        for value in [
            "true",
            "NECESSARY",
            "oK",
            "checKed",
            "emptyArr",
            "emptyObj",
            "0",
            "32767",
        ] {
            assert!(constraint.accepts(value), "{value}");
        }
        for value in ["", "-1", "32768", "custom", "EmptyArr", "$remove$"] {
            assert!(!constraint.accepts(value), "{value}");
        }
    }

    #[test]
    fn storage_constraint_matches_the_pinned_adguard_helper() {
        let constraint = ScriptletValueConstraint::Storage;
        for value in ["", "NULL", "emptyArr", "$remove$", "32767"] {
            assert!(constraint.accepts(value), "{value}");
        }
        for value in ["-1", "32768", "custom", "EmptyObj", "$REMOVE$"] {
            assert!(!constraint.accepts(value), "{value}");
        }
    }

    #[test]
    fn constraints_do_not_leak_to_other_syntax_or_trusted_names() {
        assert_eq!(
            scriptlet_value_constraint(AdblockSyntax::AdGuard, "set-cookie", "value"),
            Some(ScriptletValueConstraint::Cookie)
        );
        assert_eq!(
            scriptlet_value_constraint(AdblockSyntax::UBlockOrigin, "set-cookie.js", "value"),
            None
        );
        assert_eq!(
            scriptlet_value_constraint(
                AdblockSyntax::AdGuard,
                "ubo-set-local-storage-item.js",
                "value"
            ),
            Some(ScriptletValueConstraint::Storage)
        );
        assert_eq!(
            scriptlet_value_constraint(AdblockSyntax::AdGuard, "trusted-set-cookie", "value"),
            None
        );
    }
}

"""Strict translated and ordinary observation validation."""

from __future__ import annotations

from typing import Any, Callable


ErrorFactory = Callable[[str], Exception]
TextValidator = Callable[..., str]
MAX_TRANSLATED_RULES = 1
MAX_TRANSLATED_VALUES = 32


def validate_observation(
    value: object,
    stage: str,
    subject_count: int,
    context: str,
    *,
    error: ErrorFactory,
    require_text: TextValidator,
    max_case_length: int,
    max_string_bytes: int,
) -> dict[str, Any]:
    """Validate and normalize an oracle observation."""

    if not isinstance(value, dict):
        raise error(f"{context}: observation must be an object")
    if stage == "match":
        if set(value) != {"matches"}:
            raise error(
                f"{context}: match observation must contain only 'matches'"
            )
        matches = value["matches"]
        if (
            not isinstance(matches, list)
            or len(matches) != subject_count
            or any(type(match) is not bool for match in matches)
        ):
            raise error(
                f"{context}: matches must align with subjects and contain booleans"
            )
        return {"matches": list(matches)}

    fields = set(value)
    if fields not in (
        {"accepted"},
        {"accepted", "reason"},
        {"accepted", "rules"},
    ):
        raise error(f"{context}: observation contains unexpected fields")
    accepted = value["accepted"]
    if type(accepted) is not bool:
        raise error(f"{context}: accepted must be a boolean")
    reason = value.get("reason")
    if accepted:
        if reason is not None:
            raise error(
                f"{context}: an accepted observation must not include reason"
            )
        if "rules" in value:
            if stage != "translate":
                raise error(
                    f"{context}: translated rules require the translate stage"
                )
            return {
                "accepted": True,
                "rules": _translated_rules(
                    value["rules"],
                    context,
                    error=error,
                    require_text=require_text,
                    max_string_bytes=max_string_bytes,
                ),
            }
        return {"accepted": True}
    if "rules" in value:
        raise error(
            f"{context}: a rejected observation must not include rules"
        )
    if reason is None:
        raise error(f"{context}: a rejected observation must include reason")
    return {
        "accepted": False,
        "reason": require_text(
            reason,
            "reason",
            context,
            maximum=max_case_length,
        ),
    }


def _translated_rules(
    value: object,
    context: str,
    *,
    error: ErrorFactory,
    require_text: TextValidator,
    max_string_bytes: int,
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) != MAX_TRANSLATED_RULES:
        raise error(
            f"{context}: translated rules must contain exactly one rule"
        )
    rule = value[0]
    expected_fields = {
        "action",
        "url_filter",
        "load_type",
        "resource_type",
    }
    if not isinstance(rule, dict) or set(rule) != expected_fields:
        raise error(f"{context}: translated rule contains unexpected fields")
    action = require_text(rule["action"], "action", context, maximum=64)
    url_filter = require_text(
        rule["url_filter"],
        "url_filter",
        context,
        maximum=max_string_bytes,
        allow_empty=True,
    )
    load_type = _translated_values(
        rule["load_type"],
        "load_type",
        context,
        error=error,
        require_text=require_text,
    )
    resource_type = _translated_values(
        rule["resource_type"],
        "resource_type",
        context,
        error=error,
        require_text=require_text,
    )
    return [
        {
            "action": action,
            "url_filter": url_filter,
            "load_type": load_type,
            "resource_type": resource_type,
        }
    ]


def _translated_values(
    value: object,
    field: str,
    context: str,
    *,
    error: ErrorFactory,
    require_text: TextValidator,
) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_TRANSLATED_VALUES:
        raise error(f"{context}: {field} must be a bounded array")
    result = [
        require_text(item, field, context, maximum=64, allow_empty=False)
        for item in value
    ]
    if result != sorted(result) or len(result) != len(set(result)):
        raise error(f"{context}: {field} values must be sorted and unique")
    return result

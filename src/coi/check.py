"""Validation helpers for cross-origin isolation response headers."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

COOP = "cross-origin-opener-policy"
COEP = "cross-origin-embedder-policy"
ISOLATION_HEADERS = (COOP, COEP)

# Values that always relax cross-origin isolation. A response carrying one
# of these can never be treated as isolated, even if a policy lists it.
RELAXED_VALUES = frozenset({"unsafe-none", "none", "*"})

# Opener value that lets popups keep access to their opener. It relaxes the
# opener boundary and therefore conflicts with a strict same-origin policy.
ALLOW_POPUPS_VALUE = "same-origin-allow-popups"

DEFAULT_ALLOWED = {
    COOP: ("same-origin",),
    COEP: ("require-corp", "credentialless"),
}

DEFAULT_POLICY = {
    "allowed": {
        COOP: ("same-origin",),
        COEP: ("require-corp", "credentialless"),
    },
    "defaults": {
        COOP: "same-origin",
        COEP: "require-corp",
    },
    "combine": True,
    "same_origin": True,
}


def parse_headers(resp: Mapping[str, Any] | None) -> dict[str, str]:
    """Return the two isolation headers under their canonical names.

    Header names are matched case-insensitively and returned as lowercase
    canonical names. Values are converted to text and stripped of
    surrounding whitespace. Headers that are absent or valueless are
    omitted from the result.
    """
    if not resp:
        return {}
    found: dict[str, str] = {}
    for name, value in resp.items():
        if not isinstance(name, str):
            continue
        canonical = name.lower()
        if canonical not in ISOLATION_HEADERS or value is None:
            continue
        text = str(value).strip()
        if text:
            found[canonical] = text
    return found


def check_presence(headers: Mapping[str, Any] | None) -> list[str]:
    """Return the isolation header names that are absent from headers."""
    present = {
        name.lower()
        for name in (headers or {})
        if isinstance(name, str)
    }
    return [name for name in ISOLATION_HEADERS if name not in present]


def check_value(name: str, value: Any, allowed: Iterable[str]) -> bool:
    """Return whether value is an allowed value for the named header.

    The match must be exact: a value that merely shares a prefix with an
    allowed entry is rejected. Relaxed values are never accepted and an
    empty allowed set fails closed instead of accepting everything.
    """
    if value is None:
        return False
    candidates = list(allowed or ())
    if not candidates:
        return False
    text = str(value).strip()
    if text.lower() in RELAXED_VALUES:
        return False
    for candidate in candidates:
        if text == str(candidate).strip():
            return True
    return False


def check_pair(a: Any, b: Any, allowed: Mapping[str, Iterable[str]]) -> bool:
    """Return whether the opener and embedder values form a valid pair.

    Both values must be present and each must exactly match its own
    header's allowed value set; checking only one side is not enough.
    """
    if not isinstance(allowed, Mapping):
        return False
    if a is None or b is None:
        return False
    return check_value(COOP, a, allowed.get(COOP, ())) and check_value(
        COEP, b, allowed.get(COEP, ())
    )


def is_isolated(headers: Mapping[str, Any] | None) -> bool:
    """Return whether headers describe a cross-origin isolated response.

    Isolation requires both headers to be present, both values to be
    exact members of their allowed sets, and the pair to validate as a
    combination. Anything short of that is treated as not isolated.
    """
    parsed = parse_headers(headers)
    if check_presence(parsed):
        return False
    return check_pair(parsed.get(COOP), parsed.get(COEP), DEFAULT_ALLOWED)


def apply_defaults(
    headers: Mapping[str, Any] | None,
    policy: Mapping[str, Any] | None,
) -> dict[str, str]:
    """Return a copy of headers with missing isolation headers filled.

    Only missing isolation headers are filled; existing values are
    preserved verbatim. A default is applied only when it is itself a
    member of the corresponding allowed set, so filling can never
    introduce a value more relaxed than the policy. When no usable
    default exists the header is left missing rather than weakened.
    """
    policy = policy or {}
    defaults = policy.get("defaults")
    if not isinstance(defaults, Mapping):
        defaults = {}
    allowed = policy.get("allowed")
    if not isinstance(allowed, Mapping):
        allowed = {}

    result: dict[str, Any] = {}
    for name, value in (headers or {}).items():
        if isinstance(name, str) and name.lower() in ISOLATION_HEADERS:
            continue
        result[name] = value
    parsed = parse_headers(headers)
    result.update(parsed)

    for name in ISOLATION_HEADERS:
        if name in parsed:
            continue
        default = defaults.get(name)
        if default is None:
            continue
        text = str(default).strip()
        if check_value(name, text, allowed.get(name, ())):
            result[name] = text
    return result


def validate_policy(policy: Mapping[str, Any] | None) -> list[str]:
    """Return the problems that make an isolation policy unusable."""
    if not isinstance(policy, Mapping):
        return ["policy must be a mapping"]
    issues: list[str] = []
    allowed = policy.get("allowed")
    if not isinstance(allowed, Mapping):
        return ["policy is missing the allowed value sets"]
    same_origin = bool(policy.get("same_origin"))
    for name in ISOLATION_HEADERS:
        if name not in allowed:
            issues.append("policy is missing an allowed value set for " + name)
            continue
        values = list(allowed.get(name) or ())
        if not values:
            issues.append("policy allowed value set is empty for " + name)
        for value in values:
            text = str(value).strip()
            if text.lower() in RELAXED_VALUES:
                issues.append(
                    "policy allows a relaxed value for " + name + ": " + text
                )
            elif same_origin and name == COOP and text == ALLOW_POPUPS_VALUE:
                issues.append(
                    "policy conflicts with the same-origin policy: "
                    + name
                    + " allows "
                    + text
                )
    if not policy.get("combine"):
        issues.append("policy does not enable pair validation")
    defaults = policy.get("defaults")
    if isinstance(defaults, Mapping):
        for name, value in defaults.items():
            if name in ISOLATION_HEADERS and name in allowed:
                if not check_value(name, value, allowed.get(name, ())):
                    issues.append(
                        "default value for " + name + " is not allowed: " + str(value)
                    )
    return issues


def response_batch(
    responses: Iterable[Mapping[str, Any] | None] | None,
    policy: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Validate a batch of responses and report each isolation state.

    Every response is parsed and judged on its own headers; no response
    inherits headers or an isolation conclusion from any other response.
    """
    policy = policy or {}
    allowed = policy.get("allowed")
    if not isinstance(allowed, Mapping):
        allowed = {}
    results: list[dict[str, Any]] = []
    for index, resp in enumerate(responses or ()):
        parsed = parse_headers(resp)
        missing = check_presence(parsed)
        invalid = [
            name
            for name in ISOLATION_HEADERS
            if name in parsed
            and not check_value(name, parsed[name], allowed.get(name, ()))
        ]
        isolated = (
            not missing
            and not invalid
            and check_pair(parsed.get(COOP), parsed.get(COEP), allowed)
        )
        results.append(
            {
                "index": index,
                "isolated": isolated,
                "missing": missing,
                "invalid": invalid,
            }
        )
    return {
        "policy_issues": validate_policy(policy),
        "results": results,
        "isolated_count": sum(1 for item in results if item["isolated"]),
    }

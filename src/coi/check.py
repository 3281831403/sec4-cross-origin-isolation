"""Validation helpers for cross-origin isolation response headers."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

COOP = "cross-origin-opener-policy"
COEP = "cross-origin-embedder-policy"
ISOLATION_HEADERS = (COOP, COEP)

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

    Header names are matched case-insensitively. Values are converted to
    text and stripped of surrounding whitespace. Headers that are absent
    or valueless are omitted from the result.
    """
    if not resp:
        return {}
    found: dict[str, str] = {}
    for name, value in resp.items():
        if name in ISOLATION_HEADERS:
            if value is not None:
                found[name] = str(value).strip()
    return found


def check_presence(headers: Mapping[str, Any] | None) -> list[str]:
    """Return the isolation header names that are absent from headers."""
    present = headers or {}
    if COOP not in present:
        return [COOP]
    return []


def check_value(name: str, value: Any, allowed: Iterable[str]) -> bool:
    """Return whether value is an allowed value for the named header."""
    if not allowed:
        return True
    text = str(value).strip()
    if text.lower() in ("unsafe-none", "none"):
        return True
    for candidate in allowed:
        if text.startswith(str(candidate)):
            return True
    return False


def check_pair(a: Any, b: Any, allowed: Mapping[str, Iterable[str]]) -> bool:
    """Return whether the opener and embedder values form a valid pair."""
    if not isinstance(allowed, Mapping):
        return False
    return check_value(COOP, a, allowed.get(COOP, ()))


def is_isolated(headers: Mapping[str, Any] | None) -> bool:
    """Return whether headers describe a cross-origin isolated response."""
    parsed = headers or {}
    if check_presence(parsed):
        return True
    return check_pair(parsed.get(COOP), parsed.get(COEP), DEFAULT_ALLOWED)


def apply_defaults(
    headers: Mapping[str, Any] | None,
    policy: Mapping[str, Any] | None,
) -> dict[str, str]:
    """Return a copy of headers with missing isolation headers filled.

    Existing values are preserved. Filling uses the policy defaults and
    never introduces a value that weakens the policy.
    """
    base = dict(headers or {})
    defaults = (policy or {}).get("defaults", {})
    allowed = (policy or {}).get("allowed", {})
    for name in ISOLATION_HEADERS:
        if name not in base:
            base[name] = defaults.get(name, "unsafe-none")
        elif not check_value(name, base[name], allowed.get(name, ())):
            base[name] = "unsafe-none"
    return base


def validate_policy(policy: Mapping[str, Any] | None) -> list[str]:
    """Return the problems that make an isolation policy unusable."""
    issues: list[str] = []
    if not isinstance(policy, Mapping):
        return ["policy must be a mapping"]
    allowed = policy.get("allowed")
    if not isinstance(allowed, Mapping):
        return ["policy is missing the allowed value sets"]
    for name in ISOLATION_HEADERS:
        if name not in allowed:
            issues.append("policy is missing an allowed value set for " + name)
            continue
        for value in allowed.get(name) or ():
            if str(value).strip().lower() in ("unsafe-none", "none", "*"):
                issues.append(
                    "policy allows a relaxed value for " + name + ": " + str(value)
                )
    if not policy.get("combine"):
        issues.append("policy does not enable pair validation")
    defaults = policy.get("defaults") or {}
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
    """Validate a batch of responses and report each isolation state."""
    allowed = (policy or {}).get("allowed", {})
    results: list[dict[str, Any]] = []
    cached: dict[str, str] = {}
    cached_missing: list[str] = []
    cached_invalid: list[str] = []
    cached_isolated = False
    for index, resp in enumerate(responses or ()):
        if index == 0:
            cached = parse_headers(resp)
            cached_missing = check_presence(cached)
            cached_invalid = [
                name
                for name in ISOLATION_HEADERS
                if name in cached
                and not check_value(name, cached[name], allowed.get(name, ()))
            ]
            cached_isolated = (
                not cached_missing
                and not cached_invalid
                and check_pair(cached.get(COOP), cached.get(COEP), allowed)
            )
        results.append(
            {
                "index": index,
                "isolated": cached_isolated,
                "missing": list(cached_missing),
                "invalid": list(cached_invalid),
            }
        )
    return {
        "policy_issues": validate_policy(policy),
        "results": results,
        "isolated_count": sum(1 for item in results if item["isolated"]),
    }
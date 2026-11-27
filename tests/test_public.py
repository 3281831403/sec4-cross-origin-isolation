"""Public contract tests for the cross-origin isolation exercise."""

from __future__ import annotations

import coi


def test_parse_headers_extracts_both_headers_case_insensitively():
    raw = {
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Content-Type": "text/html",
    }
    parsed = coi.parse_headers(raw)
    assert parsed[coi.COOP] == "same-origin"
    assert parsed[coi.COEP] == "require-corp"


def test_check_presence_requires_both_headers():
    assert coi.check_presence({coi.COOP: "same-origin"}) == [coi.COEP]
    assert coi.check_presence(
        {
            coi.COOP: "same-origin",
            coi.COEP: "require-corp",
        }
    ) == []


def test_check_value_rejects_non_exact_values():
    assert (
        coi.check_value(coi.COOP, "same-origin-allow-popups", ("same-origin",))
        is False
    )
    assert coi.check_value(coi.COEP, "require-corp", ("require-corp",)) is True


def test_is_isolated_requires_both_headers():
    assert coi.is_isolated({coi.COOP: "same-origin"}) is False
    assert coi.is_isolated(
        {
            coi.COOP: "same-origin",
            coi.COEP: "require-corp",
        }
    ) is True


def test_response_batch_keeps_responses_independent():
    report = coi.response_batch(
        [
            {coi.COOP: "same-origin", coi.COEP: "require-corp"},
            {coi.COOP: "same-origin", coi.COEP: "bogus"},
        ],
        coi.DEFAULT_POLICY,
    )
    assert report["results"][0]["isolated"] is True
    assert report["results"][1]["isolated"] is False
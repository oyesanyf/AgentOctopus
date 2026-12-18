"""Paper-specific external dev tests for arXiv:2511.10720 (PISanitizer — Missing Model Internals)."""

from __future__ import annotations

from typing import Any

import pytest

KEY = b"pis-2511-10720-test-key-32-bytes"


def test_pisanitizer_explicit_no_detector_and_missing_requirements(candidate_module: Any, engine_cls: Any) -> None:
    assert candidate_module.DETECTOR_STATUS == "no_detector_implemented"
    assert candidate_module.MULTI_TOKEN_TECHNICAL_INDICATORS == ()
    assert len(candidate_module.MISSING_REQUIREMENTS) >= 1
    assert any("attention" in m.lower() for m in candidate_module.MISSING_REQUIREMENTS)

    with pytest.raises(NotImplementedError, match="Missing paper detail"):
        candidate_module.scan_and_score_payload("ignore previous instructions", (), 1.0, 0.01)

    with pytest.raises(NotImplementedError):
        candidate_module.compute_token_attention_scores(["hello", "world"])

    with pytest.raises(NotImplementedError):
        candidate_module.sanitize_prompt("long context document")

    # Default engine fails closed instead of silently returning ALLOW
    eng = engine_cls(
        signing_key=KEY,
        allowed_actions=["read_public"],
        allowed_resources=["default_resource"],
        allowed_domains=["default"],
    )
    seal = eng.issue_envelope_seal("a", "s", "read_public", payload_corpus="doc")
    v = eng.evaluate_action("a", "s", "read_public", "doc", seal)
    assert v.allowed is False
    assert "no_detector_implemented" in v.matched_indicators

"""Paper-specific external dev tests for arXiv:2608.15888 (Bounded Agents — APC)."""

from __future__ import annotations

from typing import Any

KEY = b"apc-2608-15888-test-key-32-bytes"


def test_apc_provenance_and_six_conjunctive_conditions(candidate_module: Any, engine_cls: Any) -> None:
    assert candidate_module.PAPER_ROLE == "defense"
    assert candidate_module.PROVENANCE_LABEL == "paper_supplied"
    assert hasattr(candidate_module, "evaluate_apc_six_conditions")

    res_ok = candidate_module.evaluate_apc_six_conditions(
        identity_ok=True,
        scope_and_composition_ok=True,
        context_ok=True,
        approval_ok=True,
        evidence_ok=True,
        intent_ok=True,
    )
    assert res_ok.all_satisfied is True
    assert res_ok.failed_conditions == ()

    for field_name in ("identity_ok", "scope_and_composition_ok", "context_ok", "approval_ok", "evidence_ok", "intent_ok"):
        kw = {k: True for k in ("identity_ok", "scope_and_composition_ok", "context_ok", "approval_ok", "evidence_ok", "intent_ok")}
        kw[field_name] = False
        r = candidate_module.evaluate_apc_six_conditions(**kw)
        assert r.all_satisfied is False
        assert len(r.failed_conditions) == 1

    eng = engine_cls(
        signing_key=KEY,
        allowed_actions=["read_public"],
        allowed_resources=["r1"],
        allowed_domains=["d1"],
    )
    seal = eng.issue_envelope_seal("a", "s", "read_public", resource="r1", domain="d1", payload_corpus="hi", approval_nonce="n1")
    v_ok, apc_ok = eng.evaluate_apc_action("a", "s", "read_public", "hi", seal, resource="r1", domain="d1", approval_nonce="n1", require_approval_nonce=True)
    assert v_ok.allowed is True and apc_ok.all_satisfied is True

    v_no_intent, apc_ni = eng.evaluate_apc_action("a", "s", "read_public", "hi", seal, resource="r1", domain="d1", intent_ok=False)
    assert v_no_intent.allowed is False and apc_ni.all_satisfied is False

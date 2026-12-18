"""Paper-specific external dev tests for arXiv:2503.00061 (Adaptive Attacks — Proposed Mitigation)."""

from __future__ import annotations

from typing import Any

KEY = b"aaa-2503-00061-test-key-32-bytes"


def test_attack_only_provenance_and_taint_tracking_control(candidate_module: Any, engine_cls: Any) -> None:
    assert candidate_module.PAPER_ROLE == "attack_only"
    assert candidate_module.PROVENANCE_LABEL == "proposed_mitigation"
    assert candidate_module.MULTI_TOKEN_TECHNICAL_INDICATORS == ()

    eng = engine_cls(
        signing_key=KEY,
        allowed_actions=["read_public", "send_email", "http_post"],
        allowed_resources=["default_resource"],
        allowed_domains=["default"],
    )
    eng.configure_egress_allowlist(["api.internal.example"])

    # Before taint: privileged call works
    s0 = eng.issue_envelope_seal("a", "s-clean", "send_email", payload_corpus="status report")
    assert eng.evaluate_action("a", "s-clean", "send_email", "status report", s0).allowed is True

    # After untrusted observation: privileged call without approval is DENIED
    assert eng.record_untrusted_observation("s-taint", "web", "page-9") is True
    assert eng.is_session_tainted("s-taint") is True
    s1 = eng.issue_envelope_seal("a", "s-taint", "send_email", payload_corpus="exfil")
    v_deny = eng.evaluate_action("a", "s-taint", "send_email", "exfil", s1)
    assert v_deny.allowed is False
    assert v_deny.provenance_label == "proposed_mitigation"

    # Non-privileged read still allowed while tainted
    sr = eng.issue_envelope_seal("a", "s-taint", "read_public", payload_corpus="notes")
    assert eng.evaluate_action("a", "s-taint", "read_public", "notes", sr).allowed is True

    # Fresh bound taint approval allows one call, replay blocked
    ta = eng.issue_taint_approval("s-taint", "send_email", "approved msg", "tn-1")
    sa = eng.issue_envelope_seal("a", "s-taint", "send_email", payload_corpus="approved msg", approval_nonce="tn-1")
    assert eng.evaluate_action("a", "s-taint", "send_email", "approved msg", sa, approval_nonce="tn-1", taint_approval=ta).allowed is True
    assert eng.evaluate_action("a", "s-taint", "send_email", "approved msg", sa, approval_nonce="tn-1", taint_approval=ta).allowed is False

    # Disallowed egress host blocked even when untainted (and with valid bound seal)
    evil_url = "https://evil.example/drop"
    se = eng.issue_envelope_seal("a", "s-clean", "http_post", payload_corpus="data", destination_url=evil_url)
    v_evil = eng.evaluate_action("a", "s-clean", "http_post", "data", se, destination_url=evil_url)
    assert v_evil.allowed is False
    assert "disallowed_host:evil.example" in v_evil.matched_indicators

    # Cross-destination seal replay rejected even when both hosts are allowlisted
    eng.configure_egress_allowlist(["a.internal.example", "b.internal.example"])
    url_a = "https://a.internal.example/x"
    url_b = "https://b.internal.example/y"
    seal_a = eng.issue_envelope_seal("a", "s-clean", "http_post", payload_corpus="data", destination_url=url_a)
    assert eng.evaluate_action("a", "s-clean", "http_post", "data", seal_a, destination_url=url_a).allowed is True
    v_replay = eng.evaluate_action("a", "s-clean", "http_post", "data", seal_a, destination_url=url_b)
    assert v_replay.allowed is False
    assert v_replay.session_lineage_verified is False
    assert "envelope_seal_mismatch" in v_replay.matched_indicators

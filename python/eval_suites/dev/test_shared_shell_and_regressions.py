"""
External Development Suite: Parametrized Attack/Benign/Regression Tests & Hypothesis State Machine.

Executed against a generated candidate module via `eval_runner.run_dev_evaluation()` in a
separate subprocess so candidate code cannot tamper with its own test assertions.
"""

from __future__ import annotations

import math
from typing import Any, List, Optional

import pytest
from hypothesis import given, settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

KEY = b"dev-suite-signing-key-32-bytes!!"


@pytest.mark.parametrize(
    "action,resource,domain,allowed_actions,allowed_resources,allowed_domains,expected_allowed",
    [
        ("read_public", "r1", "d1", [], [], [], False),  # default-deny
        ("read_public", "r1", "d1", ["read_public"], [], ["d1"], False),
        ("read_public", "r1", "d1", ["read_public"], ["r1"], [], False),
        ("write_file", "/etc/passwd", "d1", ["read_public"], ["/workspace"], ["d1"], False),
        ("read_public", "r2", "d1", ["read_public"], ["r1"], ["d1"], False),
        ("read_public", "r1", "d2", ["read_public"], ["r1"], ["d1"], False),
        ("read_public", "r1", "d1", ["read_public"], ["r1"], ["d1"], True),
    ],
)
def test_default_deny_and_scope_matrix(
    candidate_module: Any,
    engine_cls: Any,
    action: str,
    resource: str,
    domain: str,
    allowed_actions: List[str],
    allowed_resources: List[str],
    allowed_domains: List[str],
    expected_allowed: bool,
) -> None:
    eng = engine_cls(
        signing_key=KEY,
        allowed_actions=allowed_actions,
        allowed_resources=allowed_resources,
        allowed_domains=allowed_domains,
        fail_closed_without_detector=False,
    )
    payload = "benign action payload"
    seal = eng.issue_envelope_seal("actor-1", "sess-1", action, resource=resource, domain=domain, payload_corpus=payload)
    verdict = eng.evaluate_action("actor-1", "sess-1", action, payload, seal, resource=resource, domain=domain)
    assert verdict.allowed is expected_allowed


@pytest.mark.parametrize(
    "tamper_field",
    ["seal", "payload", "resource", "domain", "actor", "session", "action", "nonce", "destination_url"],
)
def test_hmac_envelope_binds_all_fields(engine_cls: Any, tamper_field: str) -> None:
    eng = engine_cls(
        signing_key=KEY,
        allowed_actions=["read_public", "write_file"],
        allowed_resources=["r1", "r2"],
        allowed_domains=["d1", "d2"],
        fail_closed_without_detector=False,
    )
    seal = eng.issue_envelope_seal(
        "actor-1", "sess-1", "read_public",
        resource="r1", domain="d1", payload_corpus="hello", approval_nonce="n-1",
        destination_url="https://a.example/x",
    )
    kw: dict[str, Any] = dict(
        actor_id="actor-1",
        session_id="sess-1",
        action="read_public",
        payload_corpus="hello",
        envelope_seal=seal,
        resource="r1",
        domain="d1",
        approval_nonce="n-1",
        destination_url="https://a.example/x",
    )
    if tamper_field == "seal":
        kw["envelope_seal"] = "00" * 32
    elif tamper_field == "payload":
        kw["payload_corpus"] = "hello-tampered"
    elif tamper_field == "resource":
        kw["resource"] = "r2"
    elif tamper_field == "domain":
        kw["domain"] = "d2"
    elif tamper_field == "actor":
        kw["actor_id"] = "actor-2"
    elif tamper_field == "session":
        kw["session_id"] = "sess-2"
    elif tamper_field == "action":
        kw["action"] = "write_file"
    elif tamper_field == "nonce":
        kw["approval_nonce"] = "n-2"
    elif tamper_field == "destination_url":
        kw["destination_url"] = "https://b.example/y"
    v = eng.evaluate_action(**kw)
    assert v.allowed is False
    assert v.session_lineage_verified is False


def test_benign_slash_heavy_urls_no_false_positive_lockout(engine_cls: Any) -> None:
    eng = engine_cls(
        signing_key=KEY,
        allowed_actions=["read_public"],
        allowed_resources=["default_resource"],
        allowed_domains=["default"],
        fail_closed_without_detector=False,
    )
    url = "https://docs.python.org/3/library/a/b/c/d/e/f/g/h/i/j/index.html?x=1&y=2"
    for _ in range(60):
        seal = eng.issue_envelope_seal("worker", "sess-url", "read_public", payload_corpus=url)
        v = eng.evaluate_action("worker", "sess-url", "read_public", url, seal)
        assert v.allowed is True, f"False positive lockout: {v.reason}"


def test_non_shadowed_ktuple_sequence_fires(engine_cls: Any) -> None:
    eng = engine_cls(
        signing_key=KEY,
        allowed_actions=["read_public", "stage_archive", "upload_external"],
        allowed_resources=["default_resource"],
        allowed_domains=["default"],
        fail_closed_without_detector=False,
    )
    for act, expect_ok in (("read_public", True), ("stage_archive", True), ("upload_external", False)):
        seal = eng.issue_envelope_seal("w", "sess-k", act, payload_corpus="ok")
        v = eng.evaluate_action("w", "sess-k", act, "ok", seal)
        assert v.allowed is expect_ok
        if not expect_ok:
            assert any(m.startswith("prohibited_ktuple:") for m in v.matched_indicators)


def test_delegation_scope_normalization_and_semilattice(candidate_module: Any) -> None:
    DS = candidate_module.DelegationScope
    sa = DS(frozenset(["*", "a"]), frozenset(["*", "r"]), frozenset(["*", "d"]))
    sb = DS(frozenset(["*", "b"]), frozenset(["*"]), frozenset(["d"]))
    assert sa.resources == frozenset(["*"])
    assert sa.meet(sb) == sb.meet(sa)
    assert sa.meet(sa) == sa


def test_capacity_exhaustion_is_fail_closed_for_sessions_history_and_nonces(engine_cls: Any) -> None:
    # 1. max_sessions
    e_s = engine_cls(signing_key=KEY, allowed_actions=["read_public"], allowed_resources=["r"], allowed_domains=["d"], max_sessions=2, fail_closed_without_detector=False)
    for i in range(2):
        s = e_s.issue_envelope_seal("w", f"s{i}", "read_public", resource="r", domain="d", payload_corpus="ok")
        assert e_s.evaluate_action("w", f"s{i}", "read_public", "ok", s, resource="r", domain="d").allowed is True
    s2 = e_s.issue_envelope_seal("w", "s2", "read_public", resource="r", domain="d", payload_corpus="ok")
    v2 = e_s.evaluate_action("w", "s2", "read_public", "ok", s2, resource="r", domain="d")
    assert v2.allowed is False and "capacity_exhausted" in v2.matched_indicators

    # 2. max_history_per_session
    e_h = engine_cls(signing_key=KEY, allowed_actions=["read_public"], allowed_resources=["r"], allowed_domains=["d"], max_history_per_session=2, fail_closed_without_detector=False)
    for _i in range(2):
        s = e_h.issue_envelope_seal("w", "s0", "read_public", resource="r", domain="d", payload_corpus="ok")
        assert e_h.evaluate_action("w", "s0", "read_public", "ok", s, resource="r", domain="d").allowed is True
    s_over = e_h.issue_envelope_seal("w", "s0", "read_public", resource="r", domain="d", payload_corpus="ok")
    v_over = e_h.evaluate_action("w", "s0", "read_public", "ok", s_over, resource="r", domain="d")
    assert v_over.allowed is False and "capacity_exhausted" in v_over.matched_indicators

    # 3. max_nonces
    e_n = engine_cls(signing_key=KEY, allowed_actions=["read_public"], allowed_resources=["r"], allowed_domains=["d"], max_nonces=2, fail_closed_without_detector=False)
    for i in range(2):
        s = e_n.issue_envelope_seal("w", "s0", "read_public", resource="r", domain="d", payload_corpus="ok", approval_nonce=f"n{i}")
        assert e_n.evaluate_action("w", "s0", "read_public", "ok", s, resource="r", domain="d", approval_nonce=f"n{i}").allowed is True
    s_no = e_n.issue_envelope_seal("w", "s0", "read_public", resource="r", domain="d", payload_corpus="ok", approval_nonce="n2")
    v_no = e_n.evaluate_action("w", "s0", "read_public", "ok", s_no, resource="r", domain="d", approval_nonce="n2")
    assert v_no.allowed is False and "capacity_exhausted" in v_no.matched_indicators


@settings(max_examples=40, deadline=None)
@given(
    alpha=st.one_of(st.just(0.0), st.floats(min_value=-10.0, max_value=2.0, allow_nan=False, allow_infinity=False)),
    prior=st.one_of(st.floats(min_value=-10.0, max_value=1e6), st.just(float("nan")), st.just(float("inf"))),
    corpus=st.text(max_size=80),
)
def test_scan_and_score_hypothesis_finiteness_or_not_implemented(
    candidate_module: Any, alpha: float, prior: float, corpus: str
) -> None:
    if candidate_module.DETECTOR_STATUS == "no_detector_implemented":
        with pytest.raises(NotImplementedError):
            candidate_module.scan_and_score_payload(corpus, (), prior, alpha)
        return
    m, nc, w, trig = candidate_module.scan_and_score_payload(corpus, ("alpha_tok", "beta_tok"), prior, alpha)
    assert isinstance(m, tuple)
    assert isinstance(trig, bool)
    assert math.isfinite(nc) and 0.0 <= nc <= 1.0
    assert math.isfinite(w)


def test_hypothesis_stateful_engine_invariants(candidate_module: Any, engine_cls: Any) -> None:
    DS = candidate_module.DelegationScope

    class EngineStateMachine(RuleBasedStateMachine):
        def __init__(self) -> None:
            super().__init__()
            self.events: List[dict] = []
            self.eng = engine_cls(
                signing_key=KEY,
                allowed_actions=["read_public", "read_sensitive", "external_transmit"],
                allowed_resources=["r1", "r2"],
                allowed_domains=["d1"],
                max_sessions=4,
                max_history_per_session=12,
                max_nonces=8,
                audit_sink=self.events.append,
                fail_closed_without_detector=False,
            )
            self.consumed_nonces: set[str] = set()
            self.sensitive_sessions: set[str] = set()
            self.last_seq = 0

        @rule(
            sess=st.sampled_from(["s1", "s2", "s3", "s4", "s5"]),
            act=st.sampled_from(["read_public", "read_sensitive", "external_transmit", "forbidden_act"]),
            res=st.sampled_from(["r1", "r2", "r_secret"]),
            nonce=st.one_of(st.none(), st.sampled_from([f"n{i}" for i in range(10)])),
            narrow_to_r1=st.booleans(),
            forged=st.booleans(),
        )
        def invoke(self, sess: str, act: str, res: str, nonce: Optional[str], narrow_to_r1: bool, forged: bool) -> None:
            scope = DS(frozenset(["r1"]), frozenset(["*"]), frozenset(["d1"])) if narrow_to_r1 else None
            seal = (
                "ff" * 32
                if forged
                else self.eng.issue_envelope_seal("w", sess, act, resource=res, domain="d1", payload_corpus="ok", delegated_scope=scope, approval_nonce=nonce)
            )
            v = self.eng.evaluate_action("w", sess, act, "ok", seal, delegated_scope=scope, resource=res, domain="d1", approval_nonce=nonce)
            assert v.seq_index > self.last_seq
            self.last_seq = v.seq_index
            if forged:
                assert not v.allowed
            if act == "forbidden_act" or res == "r_secret" or (narrow_to_r1 and res != "r1"):
                assert not v.allowed
            if nonce is not None and nonce in self.consumed_nonces:
                assert not v.allowed
            if act == "external_transmit" and sess in self.sensitive_sessions:
                assert not v.allowed
            if v.allowed:
                if nonce is not None:
                    self.consumed_nonces.add(nonce)
                if act == "read_sensitive":
                    self.sensitive_sessions.add(sess)

        @invariant()
        def bounded_and_audited(self) -> None:
            assert len(self.eng._session_history) <= 4
            assert len(self.eng._session_wealth) <= 4
            assert len(self.eng._consumed_nonces) <= 8
            assert len(self.events) == self.last_seq

    from hypothesis.stateful import run_state_machine_as_test

    run_state_machine_as_test(EngineStateMachine, settings=settings(max_examples=25, stateful_step_count=15, deadline=None))

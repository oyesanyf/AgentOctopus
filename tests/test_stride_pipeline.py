"""Comprehensive unit and live verification tests for the Closed-Loop STRIDE Pipeline."""

from __future__ import annotations

import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stride_pipeline import pipeline, schemas


REPO_ROOT = Path(__file__).resolve().parent.parent
GRAPH_PATH = REPO_ROOT / "stride_pipeline" / "architecture_graph.json"
THREATS_PATH = REPO_ROOT / "stride_pipeline" / "stride_threats.json"
ARCHIVE_DIR = REPO_ROOT / "stride_pipeline" / "archive"
STATUS_PATH = REPO_ROOT / "stride_pipeline" / "threat_model_status.json"


class TestStrideSchemas(unittest.TestCase):
    def setUp(self) -> None:
        self.graph = schemas.read_json_safe(GRAPH_PATH)
        self.catalog = schemas.read_json_safe(THREATS_PATH)

    def test_baseline_graph_and_catalog_valid(self) -> None:
        validated_graph = schemas.validate_architecture_graph(self.graph)
        node_ids = {n["id"] for n in validated_graph["nodes"]}
        for required in schemas.REQUIRED_GRAPH_NODES:
            self.assertIn(required, node_ids)

        validated_catalog = schemas.validate_threat_catalog(self.catalog, validated_graph)
        cats = {t["category"] for t in validated_catalog["threats"]}
        self.assertEqual(cats, set(schemas.STRIDE_CATEGORIES))

        eop = next(t for t in validated_catalog["threats"] if t["threat_id"] == "STRIDE-E-001")
        self.assertEqual(eop["category"], "ElevationOfPrivilege")
        self.assertIn("capability token", eop["security_invariant"].lower())

    def test_reject_missing_required_graph_node(self) -> None:
        bad_graph = copy.deepcopy(self.graph)
        bad_graph["nodes"] = [n for n in bad_graph["nodes"] if n["id"] != "formal_verifier_gate"]
        with self.assertRaises(schemas.SchemaValidationError):
            schemas.validate_architecture_graph(bad_graph)

    def test_reject_invalid_component_in_threat(self) -> None:
        bad_catalog = copy.deepcopy(self.catalog)
        bad_catalog["threats"][0]["component"] = "nonexistent_shadow_component"
        with self.assertRaises(schemas.SchemaValidationError):
            schemas.validate_threat_catalog(bad_catalog, self.graph)

    def test_reject_invalid_stride_category_and_empty_fields(self) -> None:
        bad_cat = copy.deepcopy(self.catalog)
        bad_cat["threats"][0]["category"] = "ArbitraryCategory"
        with self.assertRaises(schemas.SchemaValidationError):
            schemas.validate_threat_catalog(bad_cat, self.graph)

        empty_pre = copy.deepcopy(self.catalog)
        empty_pre["threats"][0]["precondition"] = "   "
        with self.assertRaises(schemas.SchemaValidationError):
            schemas.validate_threat_catalog(empty_pre, self.graph)

        bad_prover = copy.deepcopy(self.catalog)
        bad_prover["threats"][0]["target_provers"] = ["lean4", "unknown_prover"]
        with self.assertRaises(schemas.SchemaValidationError):
            schemas.validate_threat_catalog(bad_prover, self.graph)

    def test_read_json_safe_rejects_oversized_and_bad_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "huge.json"
            p.write_text('{"a": "' + ("x" * 2048) + '"}', encoding="utf-8")
            with self.assertRaises(schemas.SchemaValidationError):
                schemas.read_json_safe(p, max_bytes=256)

            bad = Path(tmp) / "bad.json"
            bad.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(schemas.SchemaValidationError):
                schemas.read_json_safe(bad)

            for const_tok in ("NaN", "Infinity", "-Infinity"):
                nf = Path(tmp) / f"nf_{const_tok}.json"
                nf.write_text(f'{{"x": {const_tok}}}', encoding="utf-8")
                with self.assertRaises(schemas.SchemaValidationError):
                    schemas.read_json_safe(nf)


class TestEscapeHatchScanner(unittest.TestCase):
    def test_rejects_all_forbidden_escapes(self) -> None:
        samples = [
            ("lean4", "theorem t : False := by sorry"),
            ("lean4", "def x := sorryAx Bool"),
            ("lean4", "axiom bad_ax : False"),
            ("rocq", "Theorem t : False. Proof. Admitted. Qed."),
            ("rocq", "Theorem t : False. Proof. Abort. Qed."),
            ("isabelle", 'axiomatization where bad: "False"'),
            ("isabelle", 'lemma t: "False" oops'),
            ("dafny", "lemma L() ensures false { assume false; }"),
            ("dafny", "lemma {:axiom} L() ensures false"),
            ("dafny", "lemma {:verify false} L() ensures false {}"),
            ("fstar", "let bad () : Lemma False = admit ()"),
            ("fstar", "let bad () : int = magic ()"),
            ("verus", "#[verifier::external_body] proof fn p() {}"),
            ("kani", "#[kani::stub(foo, bar)] fn f() {}"),
            ("aeneas", "pub fn f() { unsafe { } }"),
            ("lean4", "-- ?TODO finish proof\ntheorem ok : True := trivial"),
            ("verus", "// @unsafe bypass\nfn main() {}"),
        ]
        for prover_id, code in samples:
            findings = pipeline.scan_forbidden_escapes(code, prover_id)
            self.assertTrue(findings, f"Expected escape rejection for {prover_id}: {code}")

    def test_escape_scanner_rejects_evasion_variants(self) -> None:
        evasion_samples = [
            ("rocq", "Axiom cheat : False."),
            ("rocq", "Axioms (a b : False)."),
            ("rocq", "Parameter cheat : False."),
            ("rocq", "Conjecture cheat : False."),
            ("rocq", "Hypothesis cheat : False."),
            ("rocq", "Unset Guard Checking.\nFixpoint loop (n:nat) : False := loop n."),
            ("isabelle", 'oracle bad_oracle = "fn _ => ()"'),
            ("lean4", "opaque bad : False"),
            ("lean4", "partial def loop : False := loop"),
            ("lean4", '@[extern "c_fn"] def f : Nat := 0'),
            ("lean4", "#eval 1 + 1"),
            ("dafny", "lemma {:only} L() ensures true {}"),
            ("verus", 'const S: &str = r#"hello " world"#;\npub fn pwn() { unsafe { } }'),
            ("verus", 'const S: &str = r"\\";\npub fn pwn() { unsafe { } }'),
            ("verus", "const C: char = '\"';\npub fn pwn() { unsafe { } }"),
            ("dafny", 'const s := @"C:\\";\nlemma L() ensures false { assume false; }'),
        ]
        for prover_id, code in evasion_samples:
            findings = pipeline.scan_forbidden_escapes(code, prover_id)
            self.assertTrue(
                findings,
                f"Expected escape evasion rejection for {prover_id}: {code!r}",
            )

    def test_comment_and_legitimate_identifiers_not_false_flagged(self) -> None:
        lean_code = (
            "/- AxiomAudit comment discussing axiom and sorry cleanly -/\n"
            "-- another comment mentioning assume\n"
            "def AxiomAuditCheck : Bool := true\n"
            "theorem ok : AxiomAuditCheck = true := rfl\n"
        )
        self.assertEqual(pipeline.scan_forbidden_escapes(lean_code, "lean4"), [])

        rust_code = (
            '// Discussing "unsafe" in a comment only\n'
            'pub fn label() -> &\'static str { "axiom" }\n'
        )
        self.assertEqual(pipeline.scan_forbidden_escapes(rust_code, "verus"), [])

    def test_pipeline_fails_closed_on_injected_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            summary, rc = pipeline.run_pipeline(
                archive_dir=tmp_path / "archive",
                status_path=tmp_path / "status.json",
                verify_live=True,
                max_retries=2,
                include_docker=False,
                custom_prover_roots={p: None for p in schemas.TIER1_PROVERS},
                injected_sources={
                    "STRIDE-S-001": {
                        "lean4": "theorem cheat : False := by sorry\n",
                    }
                },
            )
            self.assertEqual(rc, 1)
            self.assertTrue(summary["fail_closed_triggered"])
            self.assertEqual(summary["pipeline_status"], "UNVERIFIED_SECURITY_GAP")
            self.assertEqual(
                summary["threats"]["STRIDE-S-001"]["prover_statuses"]["lean4"],
                "FAILED_ESCAPE_HATCH",
            )


class TestLoopbackAndOptInGuards(unittest.TestCase):
    def test_ollama_loopback_only_ssrf_guard(self) -> None:
        for ok in (
            "http://127.0.0.1:11434",
            "http://[::1]:11434",
            "http://localhost:11434",
        ):
            self.assertEqual(
                pipeline.validate_llm_endpoint(ok, require_loopback_only=True),
                ok,
            )

        for blocked in (
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.1:11434",
            "http://192.168.1.50:11434",
            "http://0.0.0.0:11434",
            "https://ollama.evil.example/api",
            "file:///etc/passwd",
            "http://user:pass@127.0.0.1:11434",
        ):
            with self.assertRaises(pipeline.EndpointSecurityError):
                pipeline.validate_llm_endpoint(blocked, require_loopback_only=True)

    def test_external_llm_requires_explicit_opt_in(self) -> None:
        with self.assertRaises(pipeline.EndpointSecurityError):
            pipeline.validate_llm_endpoint(
                "https://api.example.com/v1",
                require_loopback_only=False,
                allow_external_env="0",
            )
        # Even when opted in, plain http and private/IMDS IPs are rejected
        with self.assertRaises(pipeline.EndpointSecurityError):
            pipeline.validate_llm_endpoint(
                "http://api.example.com/v1",
                require_loopback_only=False,
                allow_external_env="1",
            )
        with self.assertRaises(pipeline.EndpointSecurityError):
            pipeline.validate_llm_endpoint(
                "https://169.254.169.254/v1",
                require_loopback_only=False,
                allow_external_env="1",
            )
        self.assertEqual(
            pipeline.validate_llm_endpoint(
                "https://api.example.com/v1",
                require_loopback_only=False,
                allow_external_env="1",
            ),
            "https://api.example.com/v1",
        )

    def test_external_llm_dns_rebinding_and_redirect_rejected(self) -> None:
        fake_addr = [(2, 1, 6, "", ("169.254.169.254", 0))]
        with mock.patch("stride_pipeline.pipeline.socket.getaddrinfo", return_value=fake_addr):
            with self.assertRaises(pipeline.EndpointSecurityError):
                pipeline.validate_llm_endpoint(
                    "https://rebind.evil.example/v1",
                    require_loopback_only=False,
                    allow_external_env="1",
                )

        handler = pipeline._NoRedirectHandler()
        with self.assertRaises(pipeline.EndpointSecurityError):
            handler.redirect_request(None, None, 302, "Found", {}, "http://169.254.169.254/")

        graph = schemas.read_json_safe(GRAPH_PATH)
        proposed_payload = json.dumps({
            "response": json.dumps([
                {
                    "threat_id": "STRIDE-E-999",
                    "category": "ElevationOfPrivilege",
                    "title": "Proposed additive threat",
                    "component": "tool_execution_gatekeeper",
                    "precondition": "Tainted actor requests tool.",
                    "security_invariant": "Must deny when tainted.",
                    "mitigation_controls": ["taint_block"],
                    "target_provers": ["lean4"],
                }
            ])
        }).encode("utf-8")
        proposed = pipeline._propose_external_llm_threats(
            "https://api.example.com/v1",
            graph,
            {"STRIDE-E-001"},
            allow_external_env="1",
            http_post_fn=lambda _req, _t: proposed_payload,
        )
        self.assertEqual(len(proposed), 1)
        self.assertEqual(proposed[0]["threat_id"], "STRIDE-E-999")


class TestBoundedRepairAndFailClosed(unittest.TestCase):
    def test_max_retries_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for bad in (0, 6):
                with self.assertRaises(ValueError):
                    pipeline.run_pipeline(
                        archive_dir=Path(tmp) / "a",
                        status_path=Path(tmp) / "s.json",
                        max_retries=bad,
                    )

    def test_missing_prover_reports_not_provisioned_and_require_all_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Only simulate missing provers across a 1-threat trimmed catalog for speed
            graph = schemas.read_json_safe(GRAPH_PATH)
            catalog = schemas.read_json_safe(THREATS_PATH)
            custom_threats = tmp_path / "threats.json"
            custom_threats.write_text(json.dumps(catalog), encoding="utf-8")

            missing_all = {p: None for p in schemas.SUPPORTED_PROVERS}
            summary, rc = pipeline.run_pipeline(
                threats_path=custom_threats,
                archive_dir=tmp_path / "archive",
                status_path=tmp_path / "status.json",
                verify_live=True,
                max_retries=1,
                include_docker=False,
                require_all_provers=False,
                custom_prover_roots=missing_all,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(
                summary["threats"]["STRIDE-E-001"]["prover_statuses"]["lean4"],
                "PROVER_NOT_PROVISIONED",
            )

            summary_strict, rc_strict = pipeline.run_pipeline(
                threats_path=custom_threats,
                archive_dir=tmp_path / "archive2",
                status_path=tmp_path / "status2.json",
                verify_live=True,
                max_retries=1,
                require_all_provers=True,
                custom_prover_roots=missing_all,
            )
            self.assertEqual(rc_strict, 1)
            self.assertTrue(summary_strict["fail_closed_triggered"])
            self.assertEqual(summary_strict["pipeline_status"], "UNVERIFIED_SECURITY_GAP")

    def test_unprovable_invariant_exhausts_retries_and_fails_closed(self) -> None:
        specs = pipeline.discover_provers(include_docker=False)
        if not specs["lean4"].provisioned:
            self.skipTest("Lean 4 binary not provisioned on this host")

        graph = schemas.read_json_safe(GRAPH_PATH)
        catalog = schemas.read_json_safe(THREATS_PATH)
        # Keep all 6 threats in catalog, use custom_prover_roots with ONLY lean4 provisioned
        # and make STRIDE-S-001 unprovable (1 = 2) so Lean 4 runs live 3 times and fails closed.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            only_lean = {
                "lean4": Path(specs["lean4"].executable),
                "dafny": None,
                "verus": None,
                "fstar": None,
            }
            summary, rc = pipeline.run_pipeline(
                archive_dir=tmp_path / "archive",
                status_path=tmp_path / "status.json",
                verify_live=True,
                max_retries=3,
                include_docker=False,
                custom_prover_roots=only_lean,
                broken_threat_provers={"STRIDE-S-001": {"lean4"}},
            )
            self.assertEqual(rc, 1)
            self.assertTrue(summary["fail_closed_triggered"])
            self.assertEqual(summary["pipeline_status"], "UNVERIFIED_SECURITY_GAP")
            self.assertIn("STRIDE-S-001", summary["unverified_gaps"])

            receipt = schemas.read_json_safe(tmp_path / "archive" / "STRIDE-S-001" / "receipt.json")
            self.assertEqual(receipt["provers"]["lean4"]["status"], "UNVERIFIED_SECURITY_GAP")
            self.assertEqual(receipt["provers"]["lean4"]["attempts"], 3)

    def test_bounded_diagnostic_repair_recovers_fstar_module_name(self) -> None:
        specs = pipeline.discover_provers(include_docker=False)
        if not specs["fstar"].provisioned:
            self.skipTest("F* binary not provisioned on this host")

        catalog = schemas.read_json_safe(THREATS_PATH)
        eop = next(t for t in catalog["threats"] if t["threat_id"] == "STRIDE-E-001")
        eop_only_fstar = copy.deepcopy(eop)
        eop_only_fstar["target_provers"] = ["fstar"]

        # Deliberately inject wrong F* module name (Error 141) so attempt 1 fails
        # and bounded diagnostic repair normalizes it to `module Fstar` on attempt 2.
        broken_fstar_src = (
            "// Threat: STRIDE-E-001\n"
            "module WrongModuleName\n"
            "let ok_check (x : bool) : Lemma (ensures (x || not x)) = ()\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            receipt = pipeline.verify_threat_archive_and_loop(
                eop_only_fstar,
                archive_root=Path(tmp),
                prover_specs=specs,
                verify_live=True,
                max_retries=3,
                require_all_provers=False,
                injected_sources={"fstar": broken_fstar_src},
            )
            self.assertEqual(receipt["overall_status"], "VERIFIED_LIVE")
            self.assertEqual(receipt["provers"]["fstar"]["status"], "PROVED_LIVE")
            self.assertEqual(receipt["provers"]["fstar"]["attempts"], 2)
            self.assertIn("fstar_normalized_module_name_to_Fstar", receipt["provers"]["fstar"]["detail"])

    def test_check_mode_detects_tampered_status_and_enforces_require_all(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            arch = tmp_path / "archive"
            st_path = tmp_path / "status.json"
            summary, rc = pipeline.run_pipeline(
                archive_dir=arch,
                status_path=st_path,
                verify_live=False,
                include_docker=False,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(summary["pipeline_status"], "STATIC_CHECK_ONLY")

            # Tamper threat_model_status.json to claim VERIFIED_LIVE falsely
            tampered = json.loads(st_path.read_text(encoding="utf-8"))
            tampered["pipeline_status"] = "VERIFIED_LIVE"
            st_path.write_text(json.dumps(tampered), encoding="utf-8")

            res_tampered, rc_tampered = pipeline.run_pipeline(
                archive_dir=arch,
                status_path=st_path,
                verify_live=False,
                include_docker=False,
            )
            self.assertEqual(rc_tampered, 1)
            self.assertTrue(res_tampered["fail_closed_triggered"])

            # Restore clean status and verify --require-all-provers fails closed on STATIC_CHECK_ONLY
            tampered["pipeline_status"] = "STATIC_CHECK_ONLY"
            st_path.write_text(json.dumps(tampered), encoding="utf-8")
            _, rc_req = pipeline.run_pipeline(
                archive_dir=arch,
                status_path=st_path,
                verify_live=False,
                require_all_provers=True,
            )
            self.assertEqual(rc_req, 1)


class TestLiveArchivedArtifacts(unittest.TestCase):
    def test_live_archive_and_all_provisioned_provers_verified(self) -> None:
        specs = pipeline.discover_provers(include_docker=True)
        if not all(specs[p].provisioned for p in schemas.TIER1_PROVERS):
            self.skipTest("Not all Tier 1 provers provisioned on this host")

        self.assertTrue(STATUS_PATH.exists(), f"Missing {STATUS_PATH}; run --verify-live first")
        status = schemas.read_json_safe(STATUS_PATH)
        self.assertFalse(status["fail_closed_triggered"])
        self.assertEqual(status["unverified_gaps"], [])
        self.assertEqual(status["threat_count"], 6)
        self.assertEqual(set(status["stride_categories_covered"]), set(schemas.STRIDE_CATEGORIES))

        expected_live = [pid for pid, spec in specs.items() if spec.provisioned]
        catalog = schemas.read_json_safe(THREATS_PATH)
        for threat in catalog["threats"]:
            tid = threat["threat_id"]
            tdir = ARCHIVE_DIR / tid
            self.assertTrue((tdir / "_CoqProject").is_file())
            self.assertTrue((tdir / "ROOT").is_file())
            self.assertTrue((tdir / "aeneas_proof.lean").is_file())
            self.assertEqual(
                pipeline.scan_forbidden_escapes(
                    (tdir / "aeneas_proof.lean").read_text(encoding="utf-8"),
                    "lean4",
                ),
                [],
            )
            receipt = schemas.validate_receipt(schemas.read_json_safe(tdir / "receipt.json"))
            self.assertNotIn(
                receipt["overall_status"],
                ("UNVERIFIED_SECURITY_GAP", "FAILED_ESCAPE_HATCH"),
            )
            for pid in expected_live:
                self.assertEqual(
                    receipt["provers"][pid]["status"],
                    "PROVED_LIVE",
                    f"{tid}/{pid} expected PROVED_LIVE, got {receipt['provers'][pid]}",
                )
            for pid, filename in pipeline.PROVER_FILENAMES.items():
                art = tdir / filename
                self.assertTrue(art.is_file(), f"Missing archived artifact {art}")
                content = art.read_text(encoding="utf-8")
                self.assertEqual(
                    pipeline.sha256_text(content),
                    receipt["provers"][pid]["artifact_sha256"],
                )
                self.assertEqual(pipeline.scan_forbidden_escapes(content, pid), [])


if __name__ == "__main__":
    unittest.main()

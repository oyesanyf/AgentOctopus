"""Tests for GitHub Actions Workflow Security & Kernel-Breakout Protection Ensemble Auditor."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


def _locate_auditor_path() -> Path:
    here = Path(__file__).resolve()
    candidates = [
        here.parent.parent / "scripts" / "gha_workflow_auditor.py",
        Path("scripts/gha_workflow_auditor.py").resolve(),
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(f"Could not locate scripts/gha_workflow_auditor.py from {here}")


AUDITOR_PATH = _locate_auditor_path()
_SPEC = importlib.util.spec_from_file_location("gha_workflow_auditor", AUDITOR_PATH)
assert _SPEC is not None and _SPEC.loader is not None
auditor = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = auditor
_SPEC.loader.exec_module(auditor)


HARDENED_WORKFLOW = """\
name: Hardened Verification
on:
  push:
    branches: [main]
permissions: read-all
jobs:
  verify:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: Safe step
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          echo "Auditing safely"
"""

HOSTILE_KERNEL_AND_INJECTION_WORKFLOW = """\
name: Vulnerable Workflow
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  bad:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: true
      - name: Kernel escape and trigger injection
        run: |
          echo "${{ github.event.issue.title }}"
          docker run --privileged --pid=host -v /var/run/docker.sock:/var/run/docker.sock alpine
          insmod evil_rootkit.ko
          curl -s http://169.254.169.254/latest/meta-data/
          setx PATH "C:\\evil"
          gh pr merge 1 --squash
"""


class TestGhaWorkflowKernelSecurityAuditor(unittest.TestCase):
    def test_positive_control_hardened_workflow_passes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "hardened.yml").write_text(HARDENED_WORKFLOW, encoding="utf-8")

            report = auditor.audit_workflows_dir(wf_dir, repo_root=root, embedded_only=True)
            self.assertEqual(report["overall_status"], "PASS")
            self.assertEqual(report["error_count"], 0)
            self.assertEqual(report["warning_count"], 0)
            self.assertEqual(report["kernel_breakout_findings"], 0)

    def test_negative_control_detects_kernel_breakouts_and_gha_attacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "hostile.yml").write_text(
                HOSTILE_KERNEL_AND_INJECTION_WORKFLOW, encoding="utf-8"
            )

            report = auditor.audit_workflows_dir(wf_dir, repo_root=root, embedded_only=True)
            self.assertEqual(report["overall_status"], "FAIL_CLOSED")
            self.assertGreaterEqual(report["kernel_breakout_findings"], 4)

            all_rules = {
                rid
                for f in report["findings"]
                for rid in f["rule_ids"]
            }
            for expected in (
                "GHA-PERMS-001",
                "GHA-PERMS-004",
                "GHA-PIN-001",
                "GHA-PRT-PWN-001",
                "GHA-TRIGGER-INJECT-001",
                "GHA-KERNEL-BREAKOUT-001",
                "GHA-KERNEL-BREAKOUT-002",
                "GHA-KERNEL-BREAKOUT-003",
                "GHA-KERNEL-BREAKOUT-004",
                "GHA-KERNEL-BREAKOUT-005",
                "GHA-AGENT-BOT-002",
            ):
                self.assertIn(expected, all_rules, f"Expected {expected} in {sorted(all_rules)}")

            # Verify SARIF 2.1.0 export
            sarif_path = root / "out" / "workflow_audit.sarif"
            rc = auditor.main(
                [
                    "--workflows-dir",
                    str(wf_dir),
                    "--repo-root",
                    str(root),
                    "--embedded",
                    "--strict",
                    "--sarif",
                    str(sarif_path),
                ]
            )
            self.assertEqual(rc, 2)
            sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif_doc["runs"][0]["results"]), 5)
            self.assertIn("AML.T0054", report["mitre_atlas_summary"])
            self.assertIn("AML.T0051", report["mitre_atlas_summary"])

    def test_raptor_sarif_z3_ensemble_and_lean4_override_immunity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "hostile.yml").write_text(
                HOSTILE_KERNEL_AND_INJECTION_WORKFLOW, encoding="utf-8"
            )

            raptor_sarif = root / "raptor.sarif"
            raptor_sarif.write_text(
                json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {"driver": {"name": "semgrep-raptor"}},
                                "results": [
                                    {
                                        "ruleId": "RAPTOR-GHA-UNPINNED",
                                        "level": "warning",
                                        "message": {"text": "Unpinned checkout ref detected by RAPTOR SAST"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": ".github/workflows/hostile.yml"},
                                                    "region": {"startLine": 10},
                                                }
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            z3_report = root / "z3_report.json"
            z3_report.write_text(
                json.dumps(
                    {
                        "overall_status": "POLICY_MISCONFIGURATION",
                        "audits": [
                            {
                                "audit": "tenant-isolation",
                                "overall_status": "POLICY_MISCONFIGURATION",
                                "checks": [
                                    {
                                        "invariant": "cross_tenant_non_admin_denied",
                                        "status": "POLICY_MISCONFIGURATION",
                                        "description": "override header bypass",
                                        "remediation": "Disable override header",
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # Even a hostile/confused LLM triage evaluator that tries to mark every finding as false_positive
            # MUST NOT suppress or downgrade any `override_immune: true` finding!
            report = auditor.audit_workflows_dir(
                wf_dir,
                repo_root=root,
                embedded_only=True,
                raptor_sarif=raptor_sarif,
                z3_report=z3_report,
                llm_evaluator_fn=lambda _cluster: "false_positive",
            )
            self.assertEqual(report["overall_status"], "FAIL_CLOSED")
            self.assertIn("ingested (1 findings)", report["engine_status"]["raptor-sarif"])
            self.assertIn("ingested (1 findings)", report["engine_status"]["z3-smt-verifier"])

            immune_clusters = [c for c in report["findings"] if c["override_immune"]]
            self.assertGreaterEqual(len(immune_clusters), 5)
            for cl in immune_clusters:
                self.assertEqual(cl["triage_status"], "override_immune_preserved")
                self.assertEqual(cl["severity"], "error")

            all_rules = {rid for f in report["findings"] for rid in f["rule_ids"]}
            self.assertIn("Z3-POLICY-CROSS_TENANT_NON_ADMIN_DENIED", all_rules)
            self.assertIn("RAPTOR-GHA-UNPINNED", all_rules)

            # Proximity clustering verified: RAPTOR line 10 clusters with actions/checkout line 10 (AML.T0048)
            multi_vote = [c for c in report["findings"] if c["vote_count"] >= 2]
            self.assertGreaterEqual(len(multi_vote), 1)


if __name__ == "__main__":
    unittest.main()

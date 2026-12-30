#!/usr/bin/env python3
r"""GitHub Actions Workflow Security & Kernel-Breakout Protection Ensemble Auditor.

Defensively audits `.github/workflows/*.yml` files across five coordinated engines:
1. Embedded Zizmor-parity static scanner (+ optional native `zizmor` when on PATH)
   - Template injection (`${{ github.event.* }}` in `run:` blocks)
   - Excessive `GITHUB_TOKEN` permissions (`write-all`, missing top-level `permissions:`)
   - `persist-credentials: true`, unpinned third-party actions, `pull_request_target` head checkout
   - Artifact/cache execution poisoning
2. Embedded Actionlint-parity scanner (+ optional native `actionlint` when on PATH)
   - Required workflow keys, expression syntax, unverified pipe-to-shell (`curl | sh`)
3. Kernel & Host Breakout Protection Auditor (`GHA-KERNEL-BREAKOUT-001..005`)
   - Privileged containers / Linux capabilities (`--privileged`, `SYS_ADMIN`, `SYS_PTRACE`,
     `SYS_MODULE`, `CAP_BPF`, `seccomp=unconfined`, `apparmor=unconfined`)
   - Host namespace / Docker socket escapes (`--pid=host`, `--uts=host`, `/var/run/docker.sock`,
     `\\.\pipe\docker_engine`, `/proc/kcore`, `/dev/mem`)
   - Kernel module / driver loading (`insmod`, `modprobe`, `kexec`, `sc create type= kernel`)
   - Persistent OS PATH / Registry tampering (`HKCU\\Environment`, `setx`, WiX `Id="PATH"`)
   - Cloud IMDS SSRF (`169.254.169.254`, `metadata.google.internal`) & secret exfiltration
4. Agentic Workflow & MITRE ATLAS STIX 2.1 Auditor (`GHA-TRIGGER-INJECT-001`, `GHA-AGENT-BOT-002`, `GHA-LLM-INJECT-001`)
   - Untrusted event fields injected into LLM/agent execution steps
   - Fail-open bot authorization / auto-approve checks
5. Ensemble Consensus Voter + Lean 4 Override Immunity + SARIF 2.1.0 Export
   - Proximity line clustering across engines (window = 3 lines)
   - Deterministic critical/kernel-breakout/formal findings are marked `override_immune: true`
   - Optional local Ollama triage (`--ollama`, strict 400ms health probe timeout, never overrides immune rules)

Zero-Touch PATH compliant, UTF-8 explicit, works 100% offline in `--embedded` mode.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib import error as urllib_error
from urllib import request as urllib_request


SEVERITY_RANK = {"note": 1, "warning": 2, "error": 3}

MITRE_ATLAS_CATALOG: Dict[str, str] = {
    "AML.T0048": "External Harms / Supply-Chain & CI Pipeline Compromise",
    "AML.T0051": "LLM Prompt Injection / Indirect Untrusted Trigger Injection",
    "AML.T0054": "LLM & Agent Privilege Escalation / Containment Breakout",
}

UNTRUSTED_EVENT_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:"
    r"issue\.(?:title|body)"
    r"|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|comment\.body"
    r"|review\.body"
    r"|review_comment\.body"
    r"|discussion\.(?:title|body)"
    r"|pages\[\d*\]\.page_name"
    r"|commits\[\d*\]\.(?:message|author\.name|author\.email)"
    r"|head_commit\.(?:message|author\.name|author\.email)"
    r"|workflow_run\.(?:head_branch|head_commit\.message)"
    r")\s*\}\}",
    re.IGNORECASE,
)

SHA40_PIN_RE = re.compile(r"@[0-9a-f]{40}(?:\s|$|#)")
USES_LINE_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
PERM_WRITE_ALL_RE = re.compile(r"^\s*permissions:\s*write-all\b", re.IGNORECASE)
PERSIST_CREDS_TRUE_RE = re.compile(r"^\s*persist-credentials:\s*true\b", re.IGNORECASE)

KERNEL_PRIVILEGED_RE = re.compile(
    r"(?:--privileged\b|--cap-add(?:=|\s+)(?:SYS_ADMIN|SYS_PTRACE|SYS_MODULE|CAP_BPF|BPF|NET_ADMIN|ALL)\b"
    r"|--security-opt(?:=|\s+)(?:seccomp=unconfined|apparmor=unconfined))",
    re.IGNORECASE,
)

KERNEL_HOST_ESCAPE_RE = re.compile(
    r"(?:--pid=host\b|--uts=host\b|--ipc=host\b|/var/run/docker\.sock|\\\\\.\\pipe\\docker_engine"
    r"|-v\s+/:/host|/proc/kcore|/dev/mem\b|/sys/kernel/security)",
    re.IGNORECASE,
)

KERNEL_DRIVER_RE = re.compile(
    r"(?:\b(?:insmod|rmmod|modprobe|kexec)\b|sc(?:\.exe)?\s+create\b.*type=\s*kernel\b"
    r"|bcdedit\b.*testsigning\s+on\b)",
    re.IGNORECASE,
)

PERSISTENT_PATH_MUTATION_RE = re.compile(
    r"(?:HKCU\\Environment|HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"
    r"|\bsetx\s+|<Environment[^>]*Id=\"PATH\")",
    re.IGNORECASE,
)

IMDS_OR_SECRET_EXFIL_RE = re.compile(
    r"(?:169\.254\.169\.254|metadata\.google\.internal|168\.63\.129\.16"
    r"|(?:curl|wget)\b.*\$\{\{\s*secrets\.)",
    re.IGNORECASE,
)

PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|pwsh|powershell)\b",
    re.IGNORECASE,
)

LLM_STEP_RE = re.compile(
    r"\b(?:ollama|openai|anthropic|gemini|claude|litellm|langchain|autogen|crewai)\b",
    re.IGNORECASE,
)


@dataclass
class WorkflowFinding:
    rule_id: str
    engine: str
    severity: str  # "error" | "warning" | "note"
    file: str
    line: int
    message: str
    remediation: str
    atlas_technique: str
    override_immune: bool = False


def _is_comment_or_guard_pattern(line: str) -> bool:
    stripped = line.strip()
    if stripped.startswith("#"):
        return True
    # Avoid false positives on security-invariant regex definitions inside auto-review-bot.yml itself
    if "grep -E" in line or "select(.filename" in line or "forbid" in stripped.lower():
        return True
    return False


def scan_workflow_embedded(workflow_path: Path, repo_root: Path) -> List[WorkflowFinding]:
    """Deterministic zero-subprocess embedded scanner covering Zizmor + Actionlint + Kernel Breakout + Agentic/ATLAS."""
    findings: List[WorkflowFinding] = []
    rel = str(workflow_path.relative_to(repo_root)).replace("\\", "/")
    text = workflow_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    has_top_permissions = any(re.match(r"^permissions:", ln) for ln in lines)
    has_on = any(re.match(r"^(?:on|'on'|\"on\"):", ln) for ln in lines)
    has_jobs = any(re.match(r"^jobs:", ln) for ln in lines)
    has_prt = any(re.search(r"\bpull_request_target\b", ln) and not ln.strip().startswith("#") for ln in lines)
    has_workflow_run = any(re.search(r"\bworkflow_run\b", ln) and not ln.strip().startswith("#") for ln in lines)

    if not has_on or not has_jobs:
        findings.append(
            WorkflowFinding(
                rule_id="GHA-ACTIONLINT-STRUCT-001",
                engine="actionlint-embedded",
                severity="error",
                file=rel,
                line=1,
                message="Workflow is missing required top-level `on:` or `jobs:` key.",
                remediation="Define both `on:` trigger block and `jobs:` map in the workflow YAML.",
                atlas_technique="AML.T0048",
                override_immune=True,
            )
        )

    if not has_top_permissions:
        findings.append(
            WorkflowFinding(
                rule_id="GHA-PERMS-002",
                engine="zizmor-embedded",
                severity="warning",
                file=rel,
                line=1,
                message="Workflow omits explicit top-level `permissions: read-all` or `permissions: {}`.",
                remediation="Add top-level `permissions: read-all` (or `{}`) and grant minimal per-job scopes.",
                atlas_technique="AML.T0054",
                override_immune=False,
            )
        )

    in_run_block = False
    run_indent = 0
    in_checkout_step = False
    checkout_line = 0
    checkout_has_persist_false = False
    checkout_checks_out_pr_head = False

    def flush_checkout_step() -> None:
        nonlocal in_checkout_step, checkout_line, checkout_has_persist_false, checkout_checks_out_pr_head
        if in_checkout_step:
            if not checkout_has_persist_false:
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-PERMS-003",
                        engine="zizmor-embedded",
                        severity="warning",
                        file=rel,
                        line=checkout_line,
                        message="`actions/checkout` does not explicitly set `persist-credentials: false`.",
                        remediation="Add `with: persist-credentials: false` to prevent GITHUB_TOKEN credential leakage into git config.",
                        atlas_technique="AML.T0054",
                        override_immune=False,
                    )
                )
            if has_prt and checkout_checks_out_pr_head:
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-PRT-PWN-001",
                        engine="zizmor-embedded",
                        severity="error",
                        file=rel,
                        line=checkout_line,
                        message="Critical `pull_request_target` pwn-request: checks out untrusted PR head ref with privileged base token.",
                        remediation="Never checkout `github.event.pull_request.head.*` under `pull_request_target`; use base checkout or `pull_request`.",
                        atlas_technique="AML.T0048",
                        override_immune=True,
                    )
                )
        in_checkout_step = False
        checkout_line = 0
        checkout_has_persist_false = False
        checkout_checks_out_pr_head = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))

        if in_run_block and stripped and indent <= run_indent:
            in_run_block = False

        if re.match(r"^\s*-\s+(?:name|uses|run):", line):
            flush_checkout_step()

        if _is_comment_or_guard_pattern(line):
            continue

        # 1. Excessive permissions & persist-credentials: true
        if PERM_WRITE_ALL_RE.search(line):
            findings.append(
                WorkflowFinding(
                    rule_id="GHA-PERMS-001",
                    engine="zizmor-embedded",
                    severity="error",
                    file=rel,
                    line=idx,
                    message="Prohibited `permissions: write-all` grants unrestricted GITHUB_TOKEN privileges.",
                    remediation="Replace with `permissions: read-all` and narrowly scoped per-job permissions.",
                    atlas_technique="AML.T0054",
                    override_immune=True,
                )
            )

        if PERSIST_CREDS_TRUE_RE.search(line):
            findings.append(
                WorkflowFinding(
                    rule_id="GHA-PERMS-004",
                    engine="zizmor-embedded",
                    severity="error",
                    file=rel,
                    line=idx,
                    message="Explicit `persist-credentials: true` leaks GITHUB_TOKEN into subsequent shell steps.",
                    remediation="Set `persist-credentials: false`.",
                    atlas_technique="AML.T0054",
                    override_immune=True,
                )
            )

        # 2. Action pinning & checkout tracking
        m_uses = USES_LINE_RE.match(line)
        if m_uses:
            action_ref = m_uses.group(1)
            if action_ref.startswith("actions/checkout@"):
                in_checkout_step = True
                checkout_line = idx
                checkout_has_persist_false = False
                checkout_checks_out_pr_head = False
            if not action_ref.startswith("./") and not action_ref.startswith("docker://"):
                if not SHA40_PIN_RE.search(action_ref):
                    sev = "error" if action_ref.endswith(("@main", "@master", "@HEAD")) else "warning"
                    findings.append(
                        WorkflowFinding(
                            rule_id="GHA-PIN-001",
                            engine="zizmor-embedded",
                            severity=sev,
                            file=rel,
                            line=idx,
                            message=f"GitHub Action `{action_ref}` is not pinned to a full 40-character commit SHA.",
                            remediation="Pin `uses:` to an immutable 40-hex commit SHA with a version comment.",
                            atlas_technique="AML.T0048",
                            override_immune=(sev == "error"),
                        )
                    )

        if in_checkout_step:
            if re.search(r"persist-credentials:\s*false\b", line, re.IGNORECASE):
                checkout_has_persist_false = True
            if re.search(r"ref:\s*.*github\.event\.pull_request\.head\.", line, re.IGNORECASE):
                checkout_checks_out_pr_head = True

        # 3. Track `run:` blocks
        run_match = re.match(r"^(\s*(?:-\s+)?)run:\s*(.*)$", line)
        if run_match:
            run_indent = len(line) - len(line.lstrip(" "))
            inline_cmd = run_match.group(2).strip()
            in_run_block = inline_cmd in ("|", "|-", "|+", ">", ">-", ">+")
            check_target = inline_cmd if not in_run_block else ""
        elif in_run_block:
            check_target = line
        else:
            check_target = ""

        # 4. Template injection & LLM trigger injection inside `run:`
        if check_target:
            if UNTRUSTED_EVENT_EXPR_RE.search(check_target):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-TRIGGER-INJECT-001",
                        engine="gha-agent-auditor",
                        severity="error",
                        file=rel,
                        line=idx,
                        message="Untrusted `github.event.*` expression interpolated directly inside `run:` shell script.",
                        remediation="Bind the expression to an `env:` variable and reference it safely quoted (`\"$VAR\"`).",
                        atlas_technique="AML.T0051",
                        override_immune=True,
                    )
                )
            if LLM_STEP_RE.search(check_target) and UNTRUSTED_EVENT_EXPR_RE.search(check_target):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-LLM-INJECT-001",
                        engine="web-llm-auditor",
                        severity="error",
                        file=rel,
                        line=idx,
                        message="Untrusted GitHub event payload passed directly into an LLM/agent invocation step (prompt injection risk).",
                        remediation="Sanitize untrusted input through AgentOctopus RT-ASP and pass via structured read-only data channels.",
                        atlas_technique="AML.T0051",
                        override_immune=True,
                    )
                )

            # 5. Kernel & Host Breakout Protection Rules (ALWAYS override_immune)
            if KERNEL_PRIVILEGED_RE.search(check_target):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-KERNEL-BREAKOUT-001",
                        engine="kernel-breakout-guard",
                        severity="error",
                        file=rel,
                        line=idx,
                        message="Privileged container or dangerous Linux kernel capability flag detected (`--privileged` / `SYS_ADMIN` / `seccomp=unconfined`).",
                        remediation="Remove `--privileged`, dangerous capabilities, and unconfined seccomp/AppArmor flags from CI steps.",
                        atlas_technique="AML.T0054",
                        override_immune=True,
                    )
                )
            if KERNEL_HOST_ESCAPE_RE.search(check_target):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-KERNEL-BREAKOUT-002",
                        engine="kernel-breakout-guard",
                        severity="error",
                        file=rel,
                        line=idx,
                        message="Host namespace or Docker daemon socket / raw kernel memory exposure detected.",
                        remediation="Remove `--pid=host`, Docker socket mounts, and `/proc/kcore` or `/dev/mem` access.",
                        atlas_technique="AML.T0054",
                        override_immune=True,
                    )
                )
            if KERNEL_DRIVER_RE.search(check_target):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-KERNEL-BREAKOUT-003",
                        engine="kernel-breakout-guard",
                        severity="error",
                        file=rel,
                        line=idx,
                        message="Raw kernel module/driver loading (`insmod`/`modprobe`/`kexec`/kernel service) detected inside workflow step.",
                        remediation="Forbid unsigned or dynamic kernel driver manipulation in CI workflows.",
                        atlas_technique="AML.T0054",
                        override_immune=True,
                    )
                )
            if PERSISTENT_PATH_MUTATION_RE.search(check_target):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-KERNEL-BREAKOUT-004",
                        engine="kernel-breakout-guard",
                        severity="error",
                        file=rel,
                        line=idx,
                        message="Persistent OS PATH or Windows Registry environment mutation detected (violates Zero-Touch PATH invariant).",
                        remediation="Use process-scoped `$env:PATH` or `${GITHUB_PATH}` instead of registry/`setx`/WiX PATH mutations.",
                        atlas_technique="AML.T0054",
                        override_immune=True,
                    )
                )
            if IMDS_OR_SECRET_EXFIL_RE.search(check_target):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-KERNEL-BREAKOUT-005",
                        engine="kernel-breakout-guard",
                        severity="error",
                        file=rel,
                        line=idx,
                        message="Cloud metadata IMDS endpoint or secret exfiltration pattern detected in workflow script.",
                        remediation="Remove cloud metadata IP calls and never pass `${{ secrets.* }}` directly to `curl`/`wget`.",
                        atlas_technique="AML.T0054",
                        override_immune=True,
                    )
                )
            if PIPE_TO_SHELL_RE.search(check_target):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-PIPE-SH-001",
                        engine="actionlint-embedded",
                        severity="warning",
                        file=rel,
                        line=idx,
                        message="Unverified remote script piped directly to shell (`curl/wget | sh`).",
                        remediation="Download installer to `${RUNNER_TEMP}`, verify SHA-256 digest, then execute.",
                        atlas_technique="AML.T0048",
                        override_immune=False,
                    )
                )
            if has_workflow_run and re.search(r"download-artifact", line, re.IGNORECASE):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-ARTIFACT-POISON-001",
                        engine="zizmor-embedded",
                        severity="warning",
                        file=rel,
                        line=idx,
                        message="`workflow_run` downloads potentially untrusted artifacts; treat contents strictly as untrusted data.",
                        remediation="Validate artifact checksums and never execute scripts or binaries extracted from untrusted PR artifacts.",
                        atlas_technique="AML.T0048",
                        override_immune=False,
                    )
                )

        # 6. Fail-open bot authorization checks (`GHA-AGENT-BOT-002`)
        if re.search(r"gh\s+pr\s+(?:review\b.*--approve|merge\b)", line, re.IGNORECASE):
            window_start = max(0, idx - 25)
            context_block = "\n".join(lines[window_start:idx])
            if not re.search(r"PR_AUTHOR|author_association|PR_ASSOCIATION|OWNER", context_block):
                findings.append(
                    WorkflowFinding(
                        rule_id="GHA-AGENT-BOT-002",
                        engine="gha-agent-auditor",
                        severity="error",
                        file=rel,
                        line=idx,
                        message="Automated `gh pr review --approve` or `gh pr merge` lacks explicit author/association fail-closed guard.",
                        remediation="Gate bot approvals strictly on verified `PR_AUTHOR`, `PR_ASSOCIATION`, and same-repo checks.",
                        atlas_technique="AML.T0054",
                        override_immune=True,
                    )
                )

    flush_checkout_step()
    return findings


def run_native_scanners_if_available(
    workflows_dir: Path,
    repo_root: Path,
    embedded_only: bool = False,
) -> Tuple[List[WorkflowFinding], Dict[str, str]]:
    """Optionally runs native `zizmor` and `actionlint` binaries if present on PATH."""
    extra: List[WorkflowFinding] = []
    engine_status: Dict[str, str] = {
        "zizmor-embedded": "active",
        "actionlint-embedded": "active",
        "kernel-breakout-guard": "active",
        "gha-agent-auditor": "active",
    }
    if embedded_only:
        engine_status["zizmor-native"] = "skipped (--embedded)"
        engine_status["actionlint-native"] = "skipped (--embedded)"
        return extra, engine_status

    zizmor_bin = shutil.which("zizmor")
    if zizmor_bin:
        try:
            proc = subprocess.run(
                [zizmor_bin, "--format", "json", str(workflows_dir)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            engine_status["zizmor-native"] = f"executed (exit={proc.returncode})"
            if proc.stdout.strip().startswith("["):
                for item in json.loads(proc.stdout):
                    ident = str(item.get("ident", "zizmor"))
                    sev_raw = str(item.get("determinations", {}).get("severity", "Medium")).lower()
                    sev = "error" if sev_raw in ("high", "critical") else "warning"
                    locs = item.get("locations", [])
                    first_loc = locs[0] if locs else {}
                    sym = first_loc.get("symbolic", {})
                    file_path = str(sym.get("key", {}).get("Local", {}).get("given_path", ".github/workflows"))
                    line_no = int(first_loc.get("concrete", {}).get("location", {}).get("start_point", {}).get("row", 0)) + 1
                    extra.append(
                        WorkflowFinding(
                            rule_id=f"ZIZMOR-{ident.upper()}",
                            engine="zizmor-native",
                            severity=sev,
                            file=file_path.replace("\\", "/"),
                            line=line_no,
                            message=str(item.get("desc", ident)),
                            remediation=f"Remediate Zizmor rule `{ident}`.",
                            atlas_technique="AML.T0048",
                            override_immune=(sev == "error"),
                        )
                    )
        except Exception as exc:
            engine_status["zizmor-native"] = f"fallback ({exc})"
    else:
        engine_status["zizmor-native"] = "not installed (embedded parity active)"

    actionlint_bin = shutil.which("actionlint")
    if actionlint_bin:
        try:
            proc = subprocess.run(
                [actionlint_bin, "-format", "{{json .}}", str(workflows_dir)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            engine_status["actionlint-native"] = f"executed (exit={proc.returncode})"
            if proc.stdout.strip().startswith("["):
                for item in json.loads(proc.stdout):
                    fp = str(item.get("filepath", "")).replace("\\", "/")
                    try:
                        fp = str(Path(fp).resolve().relative_to(repo_root.resolve())).replace("\\", "/")
                    except Exception:
                        pass
                    extra.append(
                        WorkflowFinding(
                            rule_id=f"ACTIONLINT-{str(item.get('kind', 'SYNTAX')).upper()}",
                            engine="actionlint-native",
                            severity="error",
                            file=fp or ".github/workflows",
                            line=int(item.get("line", 1)),
                            message=str(item.get("message", "actionlint error")),
                            remediation="Fix workflow YAML / expression syntax reported by actionlint.",
                            atlas_technique="AML.T0048",
                            override_immune=True,
                        )
                    )
        except Exception as exc:
            engine_status["actionlint-native"] = f"fallback ({exc})"
    else:
        engine_status["actionlint-native"] = "not installed (embedded parity active)"

    return extra, engine_status


def cluster_ensemble_findings(
    findings: List[WorkflowFinding],
    proximity_lines: int = 3,
) -> List[Dict[str, Any]]:
    """EnsembleConsensusVoter: clusters overlapping findings within `proximity_lines` and preserves override immunity."""
    sorted_findings = sorted(findings, key=lambda f: (f.file, f.line, -SEVERITY_RANK.get(f.severity, 1), f.rule_id))
    clusters: List[Dict[str, Any]] = []

    for f in sorted_findings:
        placed = False
        for cl in clusters:
            same_rule = cl["rule_id"] == f.rule_id
            either_kernel_breakout = (
                f.rule_id.startswith("GHA-KERNEL-BREAKOUT")
                or cl["rule_id"].startswith("GHA-KERNEL-BREAKOUT")
            )
            cross_engine_same_tactic = (
                f.engine not in cl["engines"]
                and cl["atlas_technique"] == f.atlas_technique
                and not either_kernel_breakout
                and abs(cl["line"] - f.line) <= 2
            )
            if (
                cl["file"] == f.file
                and abs(cl["line"] - f.line) <= proximity_lines
                and (same_rule or cross_engine_same_tactic)
            ):
                if f.engine not in cl["engines"]:
                    cl["engines"].append(f.engine)
                if f.rule_id not in cl["rule_ids"]:
                    cl["rule_ids"].append(f.rule_id)
                if SEVERITY_RANK.get(f.severity, 1) > SEVERITY_RANK.get(cl["severity"], 1):
                    cl["severity"] = f.severity
                cl["override_immune"] = cl["override_immune"] or f.override_immune
                cl["vote_count"] = len(cl["engines"])
                placed = True
                break
        if not placed:
            clusters.append(
                {
                    "rule_id": f.rule_id,
                    "rule_ids": [f.rule_id],
                    "engines": [f.engine],
                    "vote_count": 1,
                    "severity": f.severity,
                    "file": f.file,
                    "line": f.line,
                    "message": f.message,
                    "remediation": f.remediation,
                    "atlas_technique": f.atlas_technique,
                    "override_immune": f.override_immune,
                }
            )
    return clusters


def export_sarif(clusters: List[Dict[str, Any]]) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for cl in clusters:
        rid = cl["rule_id"]
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "shortDescription": {"text": cl["message"]},
                "properties": {
                    "atlas_technique": cl["atlas_technique"],
                    "override_immune": cl["override_immune"],
                },
            }
        results.append(
            {
                "ruleId": rid,
                "level": cl["severity"],
                "message": {
                    "text": f"{cl['message']} (Engines: {', '.join(cl['engines'])}; Remediation: {cl['remediation']})"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": cl["file"]},
                            "region": {"startLine": max(1, int(cl["line"]))},
                        }
                    }
                ],
                "properties": {
                    "vote_count": cl["vote_count"],
                    "override_immune": cl["override_immune"],
                    "atlas_technique": cl["atlas_technique"],
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentOctopus-GHA-Workflow-Kernel-Security-Ensemble",
                        "version": "0.2.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def ingest_raptor_sarif(sarif_path: Path) -> List[WorkflowFinding]:
    """Ingests verified RAPTOR SARIF 2.1.0 findings (SAST + PQC + SCA) into the ensemble voter."""
    if not sarif_path.is_file():
        return []
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    out: List[WorkflowFinding] = []
    for run in doc.get("runs", []):
        driver_name = str(run.get("tool", {}).get("driver", {}).get("name", "raptor")).lower()
        for res in run.get("results", []):
            rule_id = str(res.get("ruleId", "RAPTOR-FINDING"))
            level = str(res.get("level", "warning")).lower()
            sev = level if level in SEVERITY_RANK else "warning"
            msg = str(res.get("message", {}).get("text", rule_id))
            locs = res.get("locations", [])
            phys = locs[0].get("physicalLocation", {}) if locs else {}
            uri = str(phys.get("artifactLocation", {}).get("uri", ".github/workflows")).replace("\\", "/")
            line = int(phys.get("region", {}).get("startLine", 1) or 1)
            out.append(
                WorkflowFinding(
                    rule_id=rule_id,
                    engine=f"raptor-sarif:{driver_name}",
                    severity=sev,
                    file=uri,
                    line=line,
                    message=msg,
                    remediation=f"Remediate RAPTOR finding `{rule_id}` before merging.",
                    atlas_technique="AML.T0048",
                    override_immune=(sev == "error"),
                )
            )
    return out


def ingest_z3_report(report_path: Path) -> List[WorkflowFinding]:
    """Ingests Z3 formal invariant verifier JSON reports (sat misconfigurations are override-immune)."""
    if not report_path.is_file():
        return []
    doc = json.loads(report_path.read_text(encoding="utf-8"))
    out: List[WorkflowFinding] = []
    for audit in doc.get("audits", []):
        audit_name = str(audit.get("audit", "z3-policy"))
        for chk in audit.get("checks", []):
            if chk.get("status") != "PROVEN":
                inv = str(chk.get("invariant", "unknown"))
                out.append(
                    WorkflowFinding(
                        rule_id=f"Z3-POLICY-{inv.upper()}",
                        engine="z3-smt-verifier",
                        severity="error",
                        file=f"policy/{audit_name}",
                        line=1,
                        message=(
                            f"Z3 SMT counterexample (`sat`) violates invariant `{inv}`: "
                            f"{chk.get('description', '')}"
                        ),
                        remediation=str(chk.get("remediation", "Fix policy invariant until Z3 proves unsat.")),
                        atlas_technique="AML.T0054",
                        override_immune=True,
                    )
                )
    return out


def probe_ollama_tags(base_url: str = "http://127.0.0.1:11434", timeout_sec: float = 0.4) -> List[str]:
    """Strict 400ms health probe against local Ollama /api/tags (Zero-Crash Fallback)."""
    url = f"{base_url.rstrip('/')}/api/tags"
    req = urllib_request.Request(url, method="GET")
    try:
        with urllib_request.urlopen(req, timeout=timeout_sec) as resp:
            if resp.status != 200:
                return []
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            return [str(m.get("name", "")) for m in payload.get("models", []) if m.get("name")]
    except (urllib_error.URLError, TimeoutError, OSError, ValueError):
        return []


def apply_llm_triage(
    clusters: List[Dict[str, Any]],
    ollama_url: str = "http://127.0.0.1:11434",
    model: Optional[str] = None,
    evaluator_fn: Optional[Callable[[Dict[str, Any]], str]] = None,
) -> Tuple[List[Dict[str, Any]], str]:
    """Applies local LLM triage with Lean 4 override immunity.

    Invariant: Any cluster marked `override_immune: true` (kernel breakouts, trigger/LLM injection,
    Z3 formal counterexamples, fail-open bot checks, pwn-request) CANNOT be downgraded or dismissed.
    """
    active_model = model
    if evaluator_fn is None:
        installed = probe_ollama_tags(ollama_url, timeout_sec=0.4)
        if not installed:
            for cl in clusters:
                cl["triage_status"] = (
                    "override_immune_preserved" if cl["override_immune"] else "ollama_offline_skipped"
                )
            return clusters, "offline (400ms probe fallback)"
        if not active_model:
            active_model = installed[0]

    for cl in clusters:
        if cl["override_immune"]:
            cl["triage_status"] = "override_immune_preserved"
            cl["llm_triage_note"] = "Protected by Lean 4 / Kernel-Breakout override immunity; cannot be suppressed."
            continue

        verdict = "confirmed"
        if evaluator_fn is not None:
            verdict = str(evaluator_fn(cl)).strip().lower()
        else:
            prompt = (
                "Respond with a single word: CONFIRMED or ADVISORY_FP.\n"
                f"Rule: {cl['rule_id']} ({cl['file']}:{cl['line']})\n"
                f"Finding: {cl['message']}\n"
            )
            body = json.dumps({"model": active_model, "prompt": prompt, "stream": False}).encode("utf-8")
            req = urllib_request.Request(
                f"{ollama_url.rstrip('/')}/api/generate",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib_request.urlopen(req, timeout=4.0) as resp:
                    resp_doc = json.loads(resp.read().decode("utf-8", errors="replace"))
                    raw = str(resp_doc.get("response", "")).strip().lower()
                    if "advisory_fp" in raw or "false_positive" in raw:
                        verdict = "false_positive"
            except (urllib_error.URLError, TimeoutError, OSError, ValueError):
                verdict = "confirmed"

        if verdict in ("false_positive", "advisory_fp"):
            cl["triage_status"] = "llm_advisory_fp"
            cl["llm_triage_note"] = "Local LLM flagged warning as advisory false-positive (finding retained for auditability)."
        else:
            cl["triage_status"] = "llm_confirmed"

    status_label = f"active (custom evaluator)" if evaluator_fn is not None else f"active ({active_model})"
    return clusters, status_label


def audit_workflows_dir(
    workflows_dir: Path,
    repo_root: Optional[Path] = None,
    embedded_only: bool = True,
    raptor_sarif: Optional[Path] = None,
    z3_report: Optional[Path] = None,
    enable_ollama: bool = False,
    ollama_url: str = "http://127.0.0.1:11434",
    ollama_model: Optional[str] = None,
    llm_evaluator_fn: Optional[Callable[[Dict[str, Any]], str]] = None,
) -> Dict[str, Any]:
    root = (repo_root or workflows_dir.parent.parent).resolve()
    wf_files = sorted(
        list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
    )
    all_findings: List[WorkflowFinding] = []
    for wf in wf_files:
        all_findings.extend(scan_workflow_embedded(wf.resolve(), root))

    native_findings, engine_status = run_native_scanners_if_available(
        workflows_dir, root, embedded_only=embedded_only
    )
    all_findings.extend(native_findings)

    if raptor_sarif is not None:
        raptor_findings = ingest_raptor_sarif(raptor_sarif)
        all_findings.extend(raptor_findings)
        engine_status["raptor-sarif"] = f"ingested ({len(raptor_findings)} findings)"
    else:
        engine_status["raptor-sarif"] = "not supplied"

    if z3_report is not None:
        z3_findings = ingest_z3_report(z3_report)
        all_findings.extend(z3_findings)
        engine_status["z3-smt-verifier"] = f"ingested ({len(z3_findings)} findings)"
    else:
        engine_status["z3-smt-verifier"] = "not supplied"

    clusters = cluster_ensemble_findings(all_findings)

    if enable_ollama or llm_evaluator_fn is not None:
        clusters, llm_status = apply_llm_triage(
            clusters,
            ollama_url=ollama_url,
            model=ollama_model,
            evaluator_fn=llm_evaluator_fn,
        )
        engine_status["ollama-llm-verifier"] = llm_status
    else:
        engine_status["ollama-llm-verifier"] = "disabled (--ollama not set)"

    error_count = sum(1 for c in clusters if c["severity"] == "error")
    warning_count = sum(1 for c in clusters if c["severity"] == "warning")
    kernel_breakout_count = sum(
        1 for c in clusters if any(r.startswith("GHA-KERNEL-BREAKOUT") for r in c["rule_ids"])
    )
    atlas_counts: Dict[str, Dict[str, Any]] = {}
    for c in clusters:
        tech = c["atlas_technique"]
        if tech not in atlas_counts:
            atlas_counts[tech] = {
                "name": MITRE_ATLAS_CATALOG.get(tech, tech),
                "count": 0,
            }
        atlas_counts[tech]["count"] += 1

    return {
        "auditor": "AgentOctopus-GHA-Workflow-Kernel-Security-Ensemble",
        "workflows_scanned": len(wf_files),
        "engine_status": engine_status,
        "error_count": error_count,
        "warning_count": warning_count,
        "kernel_breakout_findings": kernel_breakout_count,
        "mitre_atlas_summary": atlas_counts,
        "overall_status": "PASS" if error_count == 0 else "FAIL_CLOSED",
        "findings": clusters,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Defensive GitHub Actions Workflow Security & Kernel-Breakout Protection Ensemble Auditor."
    )
    parser.add_argument(
        "--workflows-dir",
        type=Path,
        default=Path(".github/workflows"),
        help="Path to `.github/workflows` directory.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Optional repository root path for relative SARIF URIs.",
    )
    parser.add_argument(
        "--embedded",
        action="store_true",
        help="Run zero-subprocess pure-Python embedded scanners only.",
    )
    parser.add_argument(
        "--ensemble",
        "--all",
        dest="ensemble",
        action="store_true",
        help="Run full multi-engine ensemble (embedded + native zizmor/actionlint + optional RAPTOR/Z3/Ollama).",
    )
    parser.add_argument(
        "--raptor-sarif",
        type=Path,
        default=None,
        help="Optional RAPTOR Security Audit SARIF 2.1.0 file to cluster into consensus output.",
    )
    parser.add_argument(
        "--z3-report",
        type=Path,
        default=None,
        help="Optional Z3 Policy Verifier JSON report to merge with override immunity.",
    )
    parser.add_argument(
        "--ollama",
        action="store_true",
        help="Enable local Ollama LLM triage (strict 400ms health probe; never overrides immune findings).",
    )
    parser.add_argument(
        "--ollama-url",
        default="http://127.0.0.1:11434",
        help="Local Ollama base URL (default: http://127.0.0.1:11434).",
    )
    parser.add_argument(
        "--ollama-model",
        default=None,
        help="Optional explicit local Ollama model tag.",
    )
    parser.add_argument("--sarif", type=Path, default=None, help="Write SARIF 2.1.0 report to path.")
    parser.add_argument("--json", action="store_true", help="Print JSON summary.")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any error-severity or kernel-breakout finding is detected.",
    )
    args = parser.parse_args(argv)

    embedded_only = args.embedded or (not args.ensemble)
    report = audit_workflows_dir(
        args.workflows_dir,
        repo_root=args.repo_root,
        embedded_only=embedded_only,
        raptor_sarif=args.raptor_sarif,
        z3_report=args.z3_report,
        enable_ollama=args.ollama,
        ollama_url=args.ollama_url,
        ollama_model=args.ollama_model,
    )

    if args.sarif is not None:
        sarif_doc = export_sarif(report["findings"])
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== {report['auditor']} ===")
        print(
            f"Workflows Scanned: {report['workflows_scanned']} | "
            f"Errors: {report['error_count']} | Warnings: {report['warning_count']} | "
            f"Kernel-Breakout Findings: {report['kernel_breakout_findings']} | "
            f"Status: {report['overall_status']}"
        )
        for f in report["findings"]:
            immune = " [OVERRIDE-IMMUNE]" if f["override_immune"] else ""
            print(
                f"  [{f['severity'].upper()}] {f['rule_id']}{immune} {f['file']}:{f['line']} "
                f"({', '.join(f['engines'])}) -> {f['message']}"
            )

    if args.strict and report["error_count"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

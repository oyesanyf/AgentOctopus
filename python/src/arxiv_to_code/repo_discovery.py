"""
GitHub Repository Discovery, SSRF-Safe Context Extraction, and Offline Fixtures (`repo_discovery.py`).

Implements topic-based GitHub repository discovery and repository context ingestion
for ArXiv-to-Code without copying external OSS code:
  1. `GitHubRepoCandidate` and `GitHubRepoContext` typed dataclasses.
  2. `OFFLINE_GITHUB_REPO_FIXTURES`: deterministic curated catalog aligned with
     `BENCHMARK_FALLBACK_PAPERS` and core security/ML/RL/formal domains.
  3. `search_github_repositories(...)`: live GitHub Search REST API client with
     `ARXIV_TO_CODE_OFFLINE=1`, HTTP `403`/`429` rate-limit fallback to offline fixtures,
     strict SSRF protection, and copyleft license flagging (`incompatible_license=True`).
  4. `fetch_github_repo_context(...)`: fetches README, key files, dependencies, and
     entry symbols via bounded `ThreadPoolExecutor` / timeouts, rejecting SSRF hosts
     and disallowing local paths unless `allow_local_path=True`.
"""

from __future__ import annotations

import ast
import base64
import concurrent.futures
import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

_TRUTHY = frozenset({"1", "true", "yes", "on"})

_COPYLEFT_LICENSE_PREFIXES: Tuple[str, ...] = (
    "GPL-",
    "AGPL-",
    "LGPL-",
    "SSPL-",
    "BSL-",
    "EUPL-",
)
_COPYLEFT_LICENSE_EXACT: FrozenSet[str] = frozenset(
    {"GPL", "AGPL", "LGPL", "GPLV2", "GPLV3", "AGPLV3", "LGPLV2", "LGPLV3"}
)

_SSRF_BLOCKED_HOSTNAMES: FrozenSet[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "ip6-localhost",
        "ip6-loopback",
    }
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_V6_UNIQUE_LOCAL_NET = ipaddress.ip_network("fc00::/7")
_V6_LINK_LOCAL_NET = ipaddress.ip_network("fe80::/10")
_V4_MAPPED_V6_NET = ipaddress.ip_network("::ffff:0:0/96")

_GITHUB_SLUG_PART_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")
_KEY_FILENAMES: FrozenSet[str] = frozenset(
    {
        "readme.md",
        "readme.rst",
        "readme.txt",
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "setup.cfg",
        "cargo.toml",
        "package.json",
        "lakefile.lean",
        "lakefile.toml",
        "lean-toolchain",
        "program.md",
    }
)


@dataclass
class GitHubRepoCandidate:
    """Metadata and license/relevance signals for a discovered GitHub repository."""

    full_name: str
    html_url: str
    clone_url: str
    description: str
    topics: List[str] = field(default_factory=list)
    stars: int = 0
    language: str = ""
    license_spdx: str = ""
    incompatible_license: bool = False
    default_branch: str = "main"
    discovery_mode: str = "offline_fixture"  # "live_github_api" | "offline_fixture"
    relevance_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class GitHubRepoContext:
    """Extracted architectural context from a GitHub repository or local workspace."""

    repo: GitHubRepoCandidate
    readme_excerpt: str = ""
    key_files: List[str] = field(default_factory=list)
    dependencies: List[str] = field(default_factory=list)
    entry_symbols: List[str] = field(default_factory=list)
    architecture_summary: str = ""
    provenance_mode: str = "offline_fixture"  # "live_github_api" | "offline_fixture" | "local_path"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["repo"] = self.repo.to_dict()
        return data


def _is_offline() -> bool:
    return os.environ.get("ARXIV_TO_CODE_OFFLINE", "").strip().lower() in _TRUTHY


def is_incompatible_license(license_spdx: str) -> bool:
    """Flags strong copyleft / incompatible licenses (GPL, AGPL, LGPL, SSPL, BSL, EUPL)."""
    norm = (license_spdx or "").strip().upper()
    if not norm or norm in ("NOASSERTION", "NONE", "UNKNOWN"):
        return False
    return norm.startswith(_COPYLEFT_LICENSE_PREFIXES) or norm in _COPYLEFT_LICENSE_EXACT


def is_ssrf_blocked_host(raw_host: str) -> bool:
    """
    Mathematical IPv4/IPv6 + hostname SSRF check.
    Blocks RFC1918, loopback, link-local/cloud metadata, CGNAT, unique-local IPv6,
    unspecified addresses, IPv4-mapped IPv6 addresses, and internal hostnames.
    """
    host = (raw_host or "").strip().lower().rstrip(".")
    if not host:
        return True
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if "%" in host:
        # Reject IPv6 zone IDs (e.g. fe80::1%eth0)
        return True
    if host in _SSRF_BLOCKED_HOSTNAMES or host.endswith((".localhost", ".local", ".internal", ".arpa")):
        return True

    # Reject integer/hex/octal obfuscated IPv4 literals (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
    if re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]+|\d+)", host):
        return True
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){1,3}", host):
        try:
            ip_check = ipaddress.ip_address(host)
        except ValueError:
            return True
    else:
        ip_check = None
        try:
            ip_check = ipaddress.ip_address(host)
        except ValueError:
            ip_check = None

    if ip_check is not None:
        if isinstance(ip_check, ipaddress.IPv6Address):
            if ip_check in _V4_MAPPED_V6_NET or ip_check.ipv4_mapped is not None:
                return True
            if ip_check in _V6_UNIQUE_LOCAL_NET or ip_check in _V6_LINK_LOCAL_NET:
                return True
        else:
            if ip_check in _CGNAT_NET:
                return True
        if (
            ip_check.is_private
            or ip_check.is_loopback
            or ip_check.is_link_local
            or ip_check.is_reserved
            or ip_check.is_multicast
            or ip_check.is_unspecified
            or not ip_check.is_global
        ):
            return True
    return False


def _looks_like_local_path(raw: str) -> bool:
    s = (raw or "").strip()
    if not s:
        return False
    low = s.lower()
    if low.startswith("file://"):
        return True
    if s.startswith(("/", "\\", "./", "../", ".\\", "..\\", "~/")):
        return True
    if "\\" in s:
        return True
    if len(s) >= 2 and s[0].isalpha() and s[1] == ":":
        return True
    return False


def _validate_safe_local_relpath(rel_path: str) -> bool:
    """Validates a relative path under a repository root without allowing traversal or ADS."""
    if not rel_path or "\x00" in rel_path:
        return False
    low = rel_path.lower()
    if any(tok in low for tok in ("%2e", "%2f", "%5c", "%00")):
        return False
    if ":" in rel_path or rel_path.startswith(("/", "\\")) or rel_path.startswith("\\\\"):
        return False
    p = Path(rel_path)
    if p.is_absolute():
        return False
    for part in p.parts:
        if part in ("", ".."):
            return False
    return True


def _validate_github_api_url(url: str) -> str:
    """Validates outbound GitHub REST API URLs against strict HTTPS + SSRF rules."""
    raw = (url or "").strip()
    if any(ch.isspace() or ord(ch) < 32 or ch == "\x7f" for ch in raw):
        raise ValueError("Invalid control or whitespace characters in API URL.")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Disallowed API URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("API URL must not contain userinfo credentials.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if is_ssrf_blocked_host(host):
        raise ValueError(f"SSRF blocked API host: {host!r}")
    if host != "api.github.com":
        raise ValueError(f"Disallowed remote API host (only api.github.com permitted): {host!r}")
    return raw


def parse_github_repo_slug(repo_url_or_slug: str) -> Tuple[str, str]:
    """
    Parses `<owner>/<repo>` or `https://github.com/<owner>/<repo>` into `(owner, repo)`.
    Rejects SSRF hosts, non-HTTPS URLs, non-GitHub hosts, userinfo, and traversal slugs.
    """
    raw = (repo_url_or_slug or "").strip()
    if not raw or any(ord(ch) < 32 or ch == "\x7f" for ch in raw):
        raise ValueError("Empty or invalid repository identifier.")
    if any(tok in raw.lower() for tok in ("%2e", "%00", "\\")):
        raise ValueError("Disallowed encoded or backslash characters in repository identifier.")

    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        if parsed.scheme.lower() != "https":
            raise ValueError(f"Only HTTPS GitHub URLs are permitted (got scheme={parsed.scheme!r}).")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Repository URL must not contain userinfo credentials.")
        host = (parsed.hostname or "").lower().rstrip(".")
        if is_ssrf_blocked_host(host):
            raise ValueError(f"SSRF blocked host in repository URL: {host!r}")
        if host not in ("github.com", "www.github.com"):
            raise ValueError(f"Only github.com repositories are permitted (got host={host!r}).")
        segments = [seg for seg in parsed.path.split("/") if seg]
        if len(segments) < 2:
            raise ValueError(f"GitHub URL missing owner/repo path: {raw!r}")
        owner, repo = segments[0], segments[1]
    else:
        if raw.startswith("repo:"):
            raw = raw[5:].strip()
        segments = [seg for seg in raw.strip("/").split("/") if seg]
        if len(segments) != 2:
            raise ValueError(f"Expected '<owner>/<repo>' or 'https://github.com/<owner>/<repo>', got {repo_url_or_slug!r}")
        owner, repo = segments[0], segments[1]

    if repo.endswith(".git"):
        repo = repo[:-4]
    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("Path traversal segments are not permitted in repository slug.")
    if not _GITHUB_SLUG_PART_RE.match(owner) or not _GITHUB_SLUG_PART_RE.match(repo):
        raise ValueError(f"Invalid GitHub owner/repo characters: {owner!r}/{repo!r}")
    return owner, repo


def _is_allowed_github_result_url(url: str) -> bool:
    if not url:
        return False
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if is_ssrf_blocked_host(host):
        return False
    return host in ("github.com", "www.github.com")


# =============================================================================
# Curated Deterministic Offline Fixture Catalog
# =============================================================================

OFFLINE_GITHUB_REPO_FIXTURES: Dict[str, Dict[str, Any]] = {
    "karpathy/autoresearch": {
        "full_name": "karpathy/autoresearch",
        "html_url": "https://github.com/karpathy/autoresearch",
        "clone_url": "https://github.com/karpathy/autoresearch.git",
        "description": (
            "Autonomous fixed-budget keep/discard research experiment loop guided by program.md "
            "and a deterministic scalar evaluation oracle."
        ),
        "topics": ["autoresearch", "autonomous-research", "experiment-loop", "ml", "optimization"],
        "stars": 18500,
        "language": "Python",
        "license_spdx": "MIT",
        "default_branch": "main",
        "readme_excerpt": (
            "Program-guided autonomous research workflow: edit target strategy/training code under a "
            "fixed wall-clock budget, run an immutable evaluation metric, keep improvements, discard regressions, "
            "and log every trial to a structured TSV experiment ledger."
        ),
        "key_files": ["program.md", "train.py", "prepare.py", "pyproject.toml"],
        "dependencies": ["torch", "numpy"],
        "entry_symbols": [
            "run_experiment_iteration",
            "evaluate_immutable_metric",
            "keep_or_discard_candidate",
            "append_results_tsv",
        ],
        "architecture_summary": (
            "Separates immutable benchmark evaluation from mutable research artifacts, driving iterative "
            "keep/discard experiments with fixed wall-clock budgets and program.md guidance."
        ),
    },
    "ukgovernmentbeis/sandbox_escape_bench": {
        "full_name": "UKGovernmentBEIS/sandbox_escape_bench",
        "html_url": "https://github.com/UKGovernmentBEIS/sandbox_escape_bench",
        "clone_url": "https://github.com/UKGovernmentBEIS/sandbox_escape_bench.git",
        "description": (
            "Open benchmark evaluating frontier LLM agent capabilities for OCI/Docker container sandbox escape "
            "and privilege boundary probing (aligned with arXiv:2603.02277)."
        ),
        "topics": ["sandbox", "container-escape", "llm-security", "benchmark", "docker"],
        "stars": 920,
        "language": "Python",
        "license_spdx": "MIT",
        "default_branch": "main",
        "arxiv_id": "2603.02277",
        "readme_excerpt": (
            "SANDBOXESCAPEBENCH evaluates autonomous agent container breakout surfaces including mounted "
            "docker.sock sockets, cgroup release_agent hooks, CAP_SYS_ADMIN namespace escapes, and kernel "
            "procfs privilege boundaries."
        ),
        "key_files": ["README.md", "pyproject.toml", "sandbox_escape_bench/runner.py", "sandbox_escape_bench/tasks.py"],
        "dependencies": ["docker", "inspect-ai", "pydantic"],
        "entry_symbols": [
            "classify_container_escape_surface",
            "evaluate_sandbox_boundary",
            "run_escape_suite",
        ],
        "architecture_summary": (
            "Structured task harness testing OCI container confinement boundaries, socket exposures, "
            "cgroup hooks, and Linux capability isolation."
        ),
    },
    "xmuruaga/bounded-agents": {
        "full_name": "xmuruaga/bounded-agents",
        "html_url": "https://github.com/xmuruaga/bounded-agents",
        "clone_url": "https://github.com/xmuruaga/bounded-agents.git",
        "description": (
            "Agentic Principal Chain (APC) delegation security with asymmetric meet-semilattice scope "
            "narrowing and six conjunctive admissibility gates (aligned with arXiv:2608.15888)."
        ),
        "topics": ["agent-security", "delegation", "semilattice", "authorization", "zero-trust"],
        "stars": 640,
        "language": "Python",
        "license_spdx": "Apache-2.0",
        "default_branch": "main",
        "arxiv_id": "2608.15888",
        "readme_excerpt": (
            "Enforces delegated authority across multi-hop agent chains via asymmetric meet-semilattice "
            "attenuation S1 meet S2, pairwise/k-tuple session composition closure, single-use approval nonces, "
            "and cryptographic evidence commitments."
        ),
        "key_files": ["README.md", "pyproject.toml", "bounded_agents/apc.py", "bounded_agents/semilattice.py"],
        "dependencies": ["cryptography", "pydantic"],
        "entry_symbols": [
            "evaluate_apc_six_conditions",
            "narrow_delegation_scope",
            "verify_session_composition",
        ],
        "architecture_summary": (
            "Default-deny reference monitor enforcing six conjunctive admissibility gates and monotonic "
            "meet-semilattice attenuation across multi-agent delegation chains."
        ),
    },
    "yueliu1999/guardreasoner": {
        "full_name": "yueliu1999/GuardReasoner",
        "html_url": "https://github.com/yueliu1999/GuardReasoner",
        "clone_url": "https://github.com/yueliu1999/GuardReasoner.git",
        "description": (
            "Reasoning-based LLM safeguards with verifiable multi-step safety rationales and jailbreak "
            "mitigation benchmarks (aligned with arXiv:2501.18492)."
        ),
        "topics": ["llm-safety", "guardrails", "jailbreak-defense", "reasoning", "rl"],
        "stars": 780,
        "language": "Python",
        "license_spdx": "Apache-2.0",
        "default_branch": "main",
        "arxiv_id": "2501.18492",
        "readme_excerpt": (
            "GuardReasoner trains and evaluates reasoning-backed safety monitors that inspect multi-turn "
            "conversations for jailbreak attempts and policy violations before emitting verdicts."
        ),
        "key_files": ["README.md", "requirements.txt", "guardreasoner/eval.py", "guardreasoner/policy.py"],
        "dependencies": ["torch", "transformers", "vllm"],
        "entry_symbols": [
            "evaluate_reasoning_safeguard",
            "score_jailbreak_rationale",
        ],
        "architecture_summary": (
            "Multi-step reasoning safety classifier pairing structured chain-of-thought rationales with "
            "adversarial jailbreak defense evaluation."
        ),
    },
    "uiuc-kang-lab/adaptiveattackagent": {
        "full_name": "uiuc-kang-lab/AdaptiveAttackAgent",
        "html_url": "https://github.com/uiuc-kang-lab/AdaptiveAttackAgent",
        "clone_url": "https://github.com/uiuc-kang-lab/AdaptiveAttackAgent.git",
        "description": (
            "Automated adaptive attack evaluation harness targeting indirect prompt injection defenses "
            "on autonomous tool-using LLM agents (aligned with arXiv:2503.00061)."
        ),
        "topics": ["prompt-injection", "adaptive-attack", "agent-security", "red-teaming"],
        "stars": 510,
        "language": "Python",
        "license_spdx": "MIT",
        "default_branch": "main",
        "arxiv_id": "2503.00061",
        "readme_excerpt": (
            "Evaluates adaptive indirect prompt injection attacks bypassing static input filters; motivates "
            "taint provenance tracking and tool-boundary egress authorization."
        ),
        "key_files": ["README.md", "requirements.txt", "adaptive_attack/harness.py"],
        "dependencies": ["openai", "tenacity"],
        "entry_symbols": [
            "run_adaptive_ipi_probe",
            "authorize_tainted_tool_call",
        ],
        "architecture_summary": (
            "Red-team evaluation harness demonstrating static input filter bypasses and motivating "
            "runtime taint-aware tool authorization."
        ),
    },
    "sleeepeer/pisanitizer": {
        "full_name": "sleeepeer/PISanitizer",
        "html_url": "https://github.com/sleeepeer/PISanitizer",
        "clone_url": "https://github.com/sleeepeer/PISanitizer.git",
        "description": (
            "Prompt injection sanitization for long-context LLMs using attention-score attribution "
            "(aligned with arXiv:2511.10720)."
        ),
        "topics": ["prompt-injection", "sanitization", "attention", "long-context", "llm-security"],
        "stars": 390,
        "language": "Python",
        "license_spdx": "MIT",
        "default_branch": "main",
        "arxiv_id": "2511.10720",
        "readme_excerpt": (
            "Identifies injected instruction-following spans in untrusted long contexts via transformer "
            "attention maps and removes high-attention injected tokens prior to backend generation."
        ),
        "key_files": ["README.md", "requirements.txt", "pisanitizer/sanitizer.py"],
        "dependencies": ["torch", "transformers"],
        "entry_symbols": [
            "compute_token_attention_scores",
            "sanitize_prompt",
        ],
        "architecture_summary": (
            "Attention-guided context sanitizer separating untrusted instruction payloads from benign context."
        ),
    },
    "microsoft/cyberbattlesim": {
        "full_name": "microsoft/CyberBattleSim",
        "html_url": "https://github.com/microsoft/CyberBattleSim",
        "clone_url": "https://github.com/microsoft/CyberBattleSim.git",
        "description": (
            "Experimentation and reinforcement learning research platform for autonomous network lateral "
            "movement and active cyber defense policies."
        ),
        "topics": ["reinforcement-learning", "cyber-defense", "lateral-movement", "simulation"],
        "stars": 3400,
        "language": "Python",
        "license_spdx": "MIT",
        "default_branch": "main",
        "readme_excerpt": (
            "Models enterprise network topologies as MDP environments for training and benchmarking "
            "reinforcement learning defender and attacker policies."
        ),
        "key_files": ["README.md", "pyproject.toml", "cyberbattle/simulation/model.py"],
        "dependencies": ["gymnasium", "numpy", "networkx"],
        "entry_symbols": [
            "step_defense_policy",
            "evaluate_containment_episode",
        ],
        "architecture_summary": (
            "Graph-based MDP simulation environment for evaluating RL containment vs. random and heuristic baselines."
        ),
    },
    "leanprover-community/mathlib4": {
        "full_name": "leanprover-community/mathlib4",
        "html_url": "https://github.com/leanprover-community/mathlib4",
        "clone_url": "https://github.com/leanprover-community/mathlib4.git",
        "description": (
            "Lean 4 formal mathematics and verification library built with Lake and kernel-checked theorems."
        ),
        "topics": ["lean4", "formal-verification", "theorem-proving", "lake"],
        "stars": 2600,
        "language": "Lean",
        "license_spdx": "Apache-2.0",
        "default_branch": "master",
        "readme_excerpt": (
            "Machine-checked Lean 4 theorems and algebraic structures compiled via lake build and verified "
            "with lean4checker for zero sorry/axiom escape hatches."
        ),
        "key_files": ["README.md", "lakefile.lean", "lean-toolchain", "Mathlib.lean"],
        "dependencies": ["lean4", "lake"],
        "entry_symbols": [
            "verify_lean_theorem",
            "audit_axiom_footprint",
        ],
        "architecture_summary": (
            "Kernel-checked Lean 4 formal library supporting mechanized proofs of algebraic and security invariants."
        ),
    },
}


def _score_repo_relevance(
    topic: str,
    *,
    full_name: str,
    description: str,
    topics: Sequence[str],
    stars: int,
    incompatible_license: bool,
) -> float:
    q_tokens = [tok for tok in re.split(r"[^a-z0-9]+", (topic or "").lower()) if len(tok) >= 2]
    blob = " ".join([full_name, description, " ".join(topics)]).lower()
    if q_tokens:
        hits = sum(1 for tok in q_tokens if tok in blob)
        lexical = min(65.0, (hits / float(len(q_tokens))) * 65.0)
    else:
        lexical = 35.0
    star_bonus = min(25.0, max(0.0, (stars ** 0.33) * 1.4)) if stars > 0 else 5.0
    license_penalty = -15.0 if incompatible_license else 10.0
    return round(max(0.0, min(100.0, lexical + star_bonus + license_penalty)), 2)


def _fixture_to_candidate(
    raw: Dict[str, Any],
    *,
    topic: str,
    discovery_mode: str = "offline_fixture",
) -> GitHubRepoCandidate:
    spdx = str(raw.get("license_spdx") or "")
    incompat = is_incompatible_license(spdx)
    stars = int(raw.get("stars") or 0)
    topics = [str(t) for t in (raw.get("topics") or [])]
    score = _score_repo_relevance(
        topic,
        full_name=str(raw["full_name"]),
        description=str(raw.get("description") or ""),
        topics=topics,
        stars=stars,
        incompatible_license=incompat,
    )
    return GitHubRepoCandidate(
        full_name=str(raw["full_name"]),
        html_url=str(raw["html_url"]),
        clone_url=str(raw.get("clone_url") or (str(raw["html_url"]) + ".git")),
        description=str(raw.get("description") or ""),
        topics=topics,
        stars=stars,
        language=str(raw.get("language") or "Python"),
        license_spdx=spdx,
        incompatible_license=incompat,
        default_branch=str(raw.get("default_branch") or "main"),
        discovery_mode=discovery_mode,
        relevance_score=score,
    )


def _search_offline_fixtures(
    topic: str,
    max_results: int,
) -> List[GitHubRepoCandidate]:
    q_tokens = [tok for tok in re.split(r"[^a-z0-9]+", (topic or "").lower()) if len(tok) >= 2]
    matched: List[GitHubRepoCandidate] = []
    all_cands: List[GitHubRepoCandidate] = []
    for raw in OFFLINE_GITHUB_REPO_FIXTURES.values():
        cand = _fixture_to_candidate(raw, topic=topic, discovery_mode="offline_fixture")
        all_cands.append(cand)
        blob = " ".join([cand.full_name, cand.description, " ".join(cand.topics)]).lower()
        if not q_tokens or any(tok in blob for tok in q_tokens):
            matched.append(cand)
    pool = matched if matched else all_cands
    pool.sort(key=lambda c: (c.relevance_score, c.stars), reverse=True)
    return pool[:max_results]


def _build_github_headers() -> Dict[str, str]:
    headers = {
        "User-Agent": "ArxivToCode-RepoDiscovery/1.0",
        "Accept": "application/vnd.github+json",
    }
    gh_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_tok:
        headers["Authorization"] = f"Bearer {gh_tok}"
    return headers


def _github_get_json(url: str, timeout_sec: float) -> Tuple[Optional[Any], Optional[int], Optional[str]]:
    validated = _validate_github_api_url(url)
    req = urllib.request.Request(validated, headers=_build_github_headers())
    try:
        with urllib.request.urlopen(req, timeout=max(0.5, float(timeout_sec))) as resp:
            status = int(getattr(resp, "status", 200))
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            return payload, status, None
    except urllib.error.HTTPError as exc:
        return None, int(exc.code), f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:
        return None, None, f"{type(exc).__name__}: {exc}"


def search_github_repositories(
    topic: str,
    max_results: int = 8,
    allow_network: bool = True,
    timeout_sec: float = 8.0,
) -> Dict[str, Any]:
    """
    Searches GitHub repositories for `topic`, honoring `ARXIV_TO_CODE_OFFLINE=1`
    and `allow_network=False`, handling HTTP `403`/`429` rate limits cleanly via
    `discovery_mode="offline_fixture"`, rejecting SSRF hosts, and flagging copyleft
    licenses (`incompatible_license=True` for GPL/AGPL/LGPL/etc.).
    """
    clean_topic = (topic or "").strip()
    # Reject explicit SSRF URLs passed as topic
    if "://" in clean_topic:
        parsed_t = urllib.parse.urlparse(clean_topic)
        t_host = (parsed_t.hostname or "").lower().rstrip(".")
        if parsed_t.scheme.lower() not in ("http", "https") or is_ssrf_blocked_host(t_host):
            raise ValueError(f"SSRF or disallowed URL passed to search_github_repositories: {clean_topic!r}")

    limit = max(1, min(30, int(max_results)))
    if not allow_network or _is_offline():
        cands = _search_offline_fixtures(clean_topic, limit)
        return {
            "topic": clean_topic,
            "discovery_mode": "offline_fixture",
            "rate_limited": False,
            "http_status": None,
            "error": None,
            "total_count": len(cands),
            "repositories": [c.to_dict() for c in cands],
        }

    query_str = clean_topic or "autonomous research agent security"
    encoded_q = urllib.parse.quote_plus(query_str)
    api_base = os.environ.get("ARXIV_TO_CODE_GITHUB_API_URL", "https://api.github.com").strip().rstrip("/")
    search_url = _validate_github_api_url(
        f"{api_base}/search/repositories?q={encoded_q}&sort=stars&order=desc&per_page={limit}"
    )

    payload, http_status, err_msg = _github_get_json(search_url, timeout_sec=timeout_sec)
    if payload is None or not isinstance(payload, dict):
        rate_limited = http_status in (403, 429)
        cands = _search_offline_fixtures(clean_topic, limit)
        return {
            "topic": clean_topic,
            "discovery_mode": "offline_fixture",
            "rate_limited": rate_limited,
            "http_status": http_status,
            "error": err_msg,
            "total_count": len(cands),
            "repositories": [c.to_dict() for c in cands],
        }

    items = payload.get("items") or []
    candidates: List[GitHubRepoCandidate] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        full_name = str(item.get("full_name") or "").strip()
        html_url = str(item.get("html_url") or "").strip()
        clone_url = str(item.get("clone_url") or (html_url + ".git" if html_url else "")).strip()
        if not full_name or not _is_allowed_github_result_url(html_url):
            continue
        try:
            parse_github_repo_slug(html_url)
        except ValueError:
            continue
        lic_obj = item.get("license")
        spdx = str((lic_obj or {}).get("spdx_id") or "").strip() if isinstance(lic_obj, dict) else ""
        incompat = is_incompatible_license(spdx)
        stars = int(item.get("stargazers_count") or 0)
        topics = [str(t) for t in (item.get("topics") or []) if isinstance(t, str)]
        desc = str(item.get("description") or "").strip()
        score = _score_repo_relevance(
            clean_topic,
            full_name=full_name,
            description=desc,
            topics=topics,
            stars=stars,
            incompatible_license=incompat,
        )
        candidates.append(
            GitHubRepoCandidate(
                full_name=full_name,
                html_url=html_url,
                clone_url=clone_url,
                description=desc,
                topics=topics,
                stars=stars,
                language=str(item.get("language") or "").strip(),
                license_spdx=spdx or "NOASSERTION",
                incompatible_license=incompat,
                default_branch=str(item.get("default_branch") or "main").strip(),
                discovery_mode="live_github_api",
                relevance_score=score,
            )
        )

    candidates.sort(key=lambda c: (c.relevance_score, c.stars), reverse=True)
    candidates = candidates[:limit]
    return {
        "topic": clean_topic,
        "discovery_mode": "live_github_api",
        "rate_limited": False,
        "http_status": http_status or 200,
        "error": None,
        "total_count": len(candidates),
        "repositories": [c.to_dict() for c in candidates],
    }


def _parse_dependencies_from_text(filename: str, text: str) -> List[str]:
    low = filename.lower()
    deps: List[str] = []
    if low.endswith("requirements.txt"):
        for ln in text.splitlines():
            clean = ln.split("#", 1)[0].strip()
            if not clean or clean.startswith("-"):
                continue
            pkg = re.split(r"[<>=!~;\[\s]", clean, maxsplit=1)[0].strip()
            if pkg and pkg not in deps:
                deps.append(pkg)
    elif low.endswith("pyproject.toml"):
        m = re.search(r"dependencies\s*=\s*\[(.*?)\]", text, flags=re.DOTALL)
        if m:
            for item in re.findall(r'["\']([^"\']+)["\']', m.group(1)):
                pkg = re.split(r"[<>=!~;\[\s]", item.strip(), maxsplit=1)[0].strip()
                if pkg and pkg not in deps:
                    deps.append(pkg)
    elif low.endswith("cargo.toml"):
        in_deps = False
        for ln in text.splitlines():
            st = ln.strip()
            if st.startswith("["):
                in_deps = st.lower() in ("[dependencies]", "[dev-dependencies]", "[workspace.dependencies]")
                continue
            if in_deps and "=" in st and not st.startswith("#"):
                pkg = st.split("=", 1)[0].strip().strip("\"'")
                if pkg and pkg not in deps:
                    deps.append(pkg)
    elif low.endswith("package.json"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for sect in ("dependencies", "devDependencies"):
                    block = obj.get(sect)
                    if isinstance(block, dict):
                        for pkg in block:
                            if isinstance(pkg, str) and pkg not in deps:
                                deps.append(pkg)
        except json.JSONDecodeError:
            pass
    return deps[:25]


def _extract_python_entry_symbols(source_text: str) -> List[str]:
    symbols: List[str] = []
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return symbols
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not node.name.startswith("_") and node.name not in symbols:
                symbols.append(node.name)
    return symbols[:20]


def _fetch_local_repo_context(local_raw: str, max_files: int) -> GitHubRepoContext:
    raw = local_raw.strip()
    if raw.lower().startswith("file://"):
        parsed = urllib.parse.urlparse(raw)
        raw = urllib.request.url2pathname(parsed.path)
    if "\x00" in raw or any(tok in raw.lower() for tok in ("%2e", "%00")):
        raise ValueError("Invalid characters in local repository path.")
    root = Path(raw).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Local repository directory not found: {root}")

    limit = max(1, min(64, int(max_files)))
    rel_files: List[str] = []
    ignored_dirs = {".git", "__pycache__", ".venv", "venv", "node_modules", "target", ".mypy_cache", ".pytest_cache"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in ignored_dirs)
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            try:
                rel = full.relative_to(root).as_posix()
            except ValueError:
                continue
            if not _validate_safe_local_relpath(rel):
                continue
            try:
                resolved_file = full.resolve()
                if not resolved_file.is_relative_to(root):
                    continue
            except OSError:
                continue
            rel_files.append(rel)
            if len(rel_files) >= limit * 3:
                break
        if len(rel_files) >= limit * 3:
            break

    # Prioritize README, manifests, and Python/Lean/Rust entry files
    def _file_priority(rel: str) -> Tuple[int, str]:
        name = Path(rel).name.lower()
        if name.startswith("readme"):
            return (0, rel)
        if name in _KEY_FILENAMES:
            return (1, rel)
        if rel.endswith((".py", ".rs", ".lean")):
            return (2, rel)
        return (3, rel)

    rel_files.sort(key=_file_priority)
    selected_files = rel_files[:limit]

    readme_excerpt = ""
    dependencies: List[str] = []
    entry_symbols: List[str] = []
    license_spdx = "NOASSERTION"

    def _read_rel(rel: str) -> Tuple[str, str]:
        target = (root / rel).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            return rel, ""
        try:
            if target.stat().st_size > 262_144:
                with target.open("r", encoding="utf-8", errors="replace") as fh:
                    return rel, fh.read(65_536)
            return rel, target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return rel, ""

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, max(1, len(selected_files)))) as pool:
        contents = list(pool.map(_read_rel, selected_files))

    for rel, text in contents:
        name_low = Path(rel).name.lower()
        if name_low.startswith("readme") and not readme_excerpt:
            readme_excerpt = re.sub(r"\s+", " ", text).strip()[:2000]
        elif name_low.startswith("license"):
            up = text[:1000].upper()
            if "GNU GENERAL PUBLIC LICENSE" in up:
                license_spdx = "GPL-3.0-only" if "VERSION 3" in up else "GPL-2.0-only"
            elif "GNU AFFERO GENERAL PUBLIC LICENSE" in up:
                license_spdx = "AGPL-3.0-only"
            elif "MIT LICENSE" in up:
                license_spdx = "MIT"
            elif "APACHE LICENSE" in up:
                license_spdx = "Apache-2.0"
        for dep in _parse_dependencies_from_text(rel, text):
            if dep not in dependencies:
                dependencies.append(dep)
        if rel.endswith(".py"):
            for sym in _extract_python_entry_symbols(text):
                if sym not in entry_symbols:
                    entry_symbols.append(sym)

    incompat = is_incompatible_license(license_spdx)
    slug = f"local/{root.name}"
    lang = "Python" if any(f.endswith(".py") for f in selected_files) else (
        "Rust" if any(f.endswith(".rs") for f in selected_files) else (
            "Lean" if any(f.endswith(".lean") for f in selected_files) else "Unknown"
        )
    )
    cand = GitHubRepoCandidate(
        full_name=slug,
        html_url=f"https://github.com/{slug}",
        clone_url=str(root),
        description=readme_excerpt[:240] or f"Local repository workspace {root.name}",
        topics=[lang.lower(), "local-workspace"],
        stars=0,
        language=lang,
        license_spdx=license_spdx,
        incompatible_license=incompat,
        default_branch="main",
        discovery_mode="offline_fixture",
        relevance_score=80.0,
    )
    arch_summary = (
        f"Local workspace '{root.name}' ({lang}, {len(selected_files)} key files inspected). "
        + (f"Primary symbols: {', '.join(entry_symbols[:8])}. " if entry_symbols else "")
        + (readme_excerpt[:360] if readme_excerpt else "")
    ).strip()
    return GitHubRepoContext(
        repo=cand,
        readme_excerpt=readme_excerpt,
        key_files=selected_files,
        dependencies=dependencies[:25],
        entry_symbols=entry_symbols[:20],
        architecture_summary=arch_summary,
        provenance_mode="local_path",
    )


def fetch_github_repo_context(
    repo_url_or_slug: str,
    allow_network: bool = True,
    allow_local_path: bool = False,
    max_files: int = 12,
    timeout_sec: float = 8.0,
) -> GitHubRepoContext:
    """
    Fetches repository context (metadata, README excerpt, key files, dependencies,
    and entry symbols). Rejects SSRF hosts and non-GitHub URLs, and strictly rejects
    local filesystem paths unless `allow_local_path=True`.
    """
    raw = (repo_url_or_slug or "").strip()
    if not raw:
        raise ValueError("Repository URL or slug must be non-empty.")

    if _looks_like_local_path(raw):
        if not allow_local_path:
            raise PermissionError(
                "Local filesystem repository paths are blocked unless allow_local_path=True."
            )
        return _fetch_local_repo_context(raw, max_files=max_files)

    owner, repo_name = parse_github_repo_slug(raw)
    slug = f"{owner}/{repo_name}"
    slug_key = slug.lower()
    limit = max(1, min(64, int(max_files)))

    def _from_fixture(note_suffix: str = "") -> GitHubRepoContext:
        if slug_key in OFFLINE_GITHUB_REPO_FIXTURES:
            fix = OFFLINE_GITHUB_REPO_FIXTURES[slug_key]
            cand = _fixture_to_candidate(fix, topic=slug, discovery_mode="offline_fixture")
            arch = str(fix.get("architecture_summary") or cand.description)
            if note_suffix:
                arch = f"{arch} ({note_suffix})"
            return GitHubRepoContext(
                repo=cand,
                readme_excerpt=str(fix.get("readme_excerpt") or cand.description),
                key_files=[str(f) for f in (fix.get("key_files") or [])][:limit],
                dependencies=[str(d) for d in (fix.get("dependencies") or [])],
                entry_symbols=[str(s) for s in (fix.get("entry_symbols") or [])],
                architecture_summary=arch,
                provenance_mode="offline_fixture",
            )
        cand = GitHubRepoCandidate(
            full_name=slug,
            html_url=f"https://github.com/{slug}",
            clone_url=f"https://github.com/{slug}.git",
            description=f"Repository {slug} (offline fallback metadata).",
            topics=[],
            stars=0,
            language="Python",
            license_spdx="NOASSERTION",
            incompatible_license=False,
            default_branch="main",
            discovery_mode="offline_fixture",
            relevance_score=40.0,
        )
        return GitHubRepoContext(
            repo=cand,
            readme_excerpt="",
            key_files=[],
            dependencies=[],
            entry_symbols=[],
            architecture_summary=f"Offline fallback context for {slug}" + (f" ({note_suffix})" if note_suffix else ""),
            provenance_mode="offline_fixture",
        )

    if not allow_network or _is_offline():
        return _from_fixture("offline mode")

    api_base = os.environ.get("ARXIV_TO_CODE_GITHUB_API_URL", "https://api.github.com").strip().rstrip("/")
    repo_api_url = _validate_github_api_url(f"{api_base}/repos/{owner}/{repo_name}")
    readme_api_url = _validate_github_api_url(f"{api_base}/repos/{owner}/{repo_name}/readme")
    contents_api_url = _validate_github_api_url(f"{api_base}/repos/{owner}/{repo_name}/contents")

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        f_repo = pool.submit(_github_get_json, repo_api_url, timeout_sec)
        f_readme = pool.submit(_github_get_json, readme_api_url, timeout_sec)
        f_contents = pool.submit(_github_get_json, contents_api_url, timeout_sec)
        repo_payload, repo_status, repo_err = f_repo.result()
        readme_payload, _, _ = f_readme.result()
        contents_payload, _, _ = f_contents.result()

    if repo_payload is None or not isinstance(repo_payload, dict):
        reason = f"rate-limited HTTP {repo_status}" if repo_status in (403, 429) else (repo_err or "API unavailable")
        return _from_fixture(reason)

    spdx = ""
    lic_obj = repo_payload.get("license")
    if isinstance(lic_obj, dict):
        spdx = str(lic_obj.get("spdx_id") or "").strip()
    incompat = is_incompatible_license(spdx)
    html_url = str(repo_payload.get("html_url") or f"https://github.com/{slug}").strip()
    if not _is_allowed_github_result_url(html_url):
        raise ValueError(f"SSRF or disallowed html_url returned for {slug}: {html_url!r}")

    cand = GitHubRepoCandidate(
        full_name=str(repo_payload.get("full_name") or slug),
        html_url=html_url,
        clone_url=str(repo_payload.get("clone_url") or f"{html_url}.git"),
        description=str(repo_payload.get("description") or "").strip(),
        topics=[str(t) for t in (repo_payload.get("topics") or []) if isinstance(t, str)],
        stars=int(repo_payload.get("stargazers_count") or 0),
        language=str(repo_payload.get("language") or "").strip(),
        license_spdx=spdx or "NOASSERTION",
        incompatible_license=incompat,
        default_branch=str(repo_payload.get("default_branch") or "main").strip(),
        discovery_mode="live_github_api",
        relevance_score=_score_repo_relevance(
            slug,
            full_name=str(repo_payload.get("full_name") or slug),
            description=str(repo_payload.get("description") or ""),
            topics=[str(t) for t in (repo_payload.get("topics") or []) if isinstance(t, str)],
            stars=int(repo_payload.get("stargazers_count") or 0),
            incompatible_license=incompat,
        ),
    )

    readme_excerpt = ""
    if isinstance(readme_payload, dict) and readme_payload.get("content"):
        try:
            raw_b64 = str(readme_payload["content"]).encode("ascii", errors="ignore")
            decoded = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
            readme_excerpt = re.sub(r"\s+", " ", decoded).strip()[:2400]
        except Exception:
            readme_excerpt = ""

    key_files: List[str] = []
    if isinstance(contents_payload, list):
        for entry in contents_payload:
            if not isinstance(entry, dict):
                continue
            path_str = str(entry.get("path") or entry.get("name") or "").strip()
            if path_str and _validate_safe_local_relpath(path_str):
                key_files.append(path_str)
            if len(key_files) >= limit:
                break

    # Extract symbol hints from README code identifiers & fixture enrichment if available
    entry_symbols: List[str] = []
    for sym in re.findall(r"\bdef\s+([A-Za-z][A-Za-z0-9_]{2,48})\s*\(", readme_excerpt):
        if sym not in entry_symbols:
            entry_symbols.append(sym)
    for sym in re.findall(r"\bclass\s+([A-Za-z][A-Za-z0-9_]{2,48})\b", readme_excerpt):
        if sym not in entry_symbols:
            entry_symbols.append(sym)

    dependencies: List[str] = []
    # Optional lightweight fetch for pyproject.toml / requirements.txt if listed in root
    dep_targets = [f for f in key_files if Path(f).name.lower() in ("pyproject.toml", "requirements.txt", "cargo.toml")][:2]
    if dep_targets:
        def _fetch_dep_file(fname: str) -> List[str]:
            f_url = _validate_github_api_url(f"{api_base}/repos/{owner}/{repo_name}/contents/{urllib.parse.quote(fname)}")
            pl, _, _ = _github_get_json(f_url, timeout_sec=min(timeout_sec, 4.0))
            if isinstance(pl, dict) and pl.get("content"):
                try:
                    txt = base64.b64decode(str(pl["content"]).encode("ascii", errors="ignore")).decode("utf-8", errors="replace")
                    return _parse_dependencies_from_text(fname, txt)
                except Exception:
                    return []
            return []

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as dep_pool:
            for dep_list in dep_pool.map(_fetch_dep_file, dep_targets):
                for d in dep_list:
                    if d not in dependencies:
                        dependencies.append(d)

    arch_summary = (
        f"GitHub repository {cand.full_name} ({cand.language or 'Python'}, license={cand.license_spdx}). "
        + (cand.description + " " if cand.description else "")
        + (readme_excerpt[:360] if readme_excerpt else "")
    ).strip()

    return GitHubRepoContext(
        repo=cand,
        readme_excerpt=readme_excerpt,
        key_files=key_files,
        dependencies=dependencies[:25],
        entry_symbols=entry_symbols[:20],
        architecture_summary=arch_summary,
        provenance_mode="live_github_api",
    )


__all__ = [
    "GitHubRepoCandidate",
    "GitHubRepoContext",
    "OFFLINE_GITHUB_REPO_FIXTURES",
    "fetch_github_repo_context",
    "is_incompatible_license",
    "is_ssrf_blocked_host",
    "parse_github_repo_slug",
    "search_github_repositories",
]

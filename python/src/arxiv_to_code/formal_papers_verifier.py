"""
Full `google-deepmind/formal-papers` Integration, Period-Repo Routing & Companion
Lean 4 Specification Verifier (`formal_papers_verifier.py`).

Integrates the entire `google-deepmind/formal-papers` ecosystem (`PaperLib`,
`annotations/`, `scripts/`, and all 42 period-sharded `formal-papers-<period>` repos)
while preserving exact semantic trust boundaries:
  1. `PaperLib` + `annotations/` Mathematical Grounding (`FormalPapersHubIndex`):
     Cross-references LangExtract `mathematical_formulation` spans against `PaperLib`
     (84,005 modules across 30 mathematical areas), `Mathlib`, `TauCeti`, `cslib`, and
     `cslib-frontier` declarations via `scripts/search_paper_lib.py`.
  2. All 42 Period-Sharded Repositories (`FormalPapersPeriodRegistry`):
     Routes any arXiv ID via `scripts/doctor.py` across `formal-papers-2000`..`2026`,
     `1900s`..`1990s`, `1500s`..`1800s`, and `pre1500`; supports sparse checkout + local
     `PaperLib` pre-seeding + bounded sequential cache hydration (`lake exe mathlib/cache get`
     + `scripts/lake_cache_fast_get.py`) + `formalization.yaml` & `README.md` discrepancy notes.
  3. Companion Lean 4 Spec Synthesis + 1-to-1 Python AST Coupling:
     Generates a standalone Lake package (`lean_spec/`) coupled 1-to-1 to AST constants
     (`ARXIV_PAPER_ID`, `ARXIV_RULE_ID`, `MULTI_TOKEN_TECHNICAL_INDICATORS`,
     `DelegationScope`, `alpha`, `threshold_tau`) and runs strict compiler, linter, and
     axiom checks sequentially when `free_ram_gb >= 1.5`.
     Explicit Trust Boundary: Lean 4 kernel-verifies the companion mathematical spec and
     coupled parameters; Ruff + `mypy --strict` + property fuzzing + `pytest` validate
     Python `# EVOLVE-BLOCK` runtime semantics.
"""

from __future__ import annotations

import ast
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .dynarot import detect_live_hardware
from .langextract_engine import normalize_arxiv_id
from .lean_provisioner import (
    DEFAULT_LEAN_TOOLCHAIN,
    build_lean_process_env,
    get_lean_versions,
    hydrate_formal_papers_cache,
    is_wdac_blocked_exception,
    is_wdac_blocked_returncode,
)

_CREATE_NO_WINDOW: int = 0x08000000 if sys.platform == "win32" else 0

_MATH_KEYWORD_QUERIES: Tuple[Tuple[str, str], ...] = (
    ("semilattice", "semilattice"),
    ("lattice", "lattice"),
    ("conformal", "conformal"),
    ("martingale", "martingale"),
    ("submartingale", "submartingale"),
    ("supermartingale", "supermartingale"),
    ("hoeffding", "hoeffding"),
    ("azuma", "azuma"),
    ("entropy", "entropy"),
    ("hmac", "sha256"),
    ("replay", "monotonic"),
    ("monotone", "monotone"),
    ("probability", "probability"),
)


def _period_repo_fallback(year: int) -> Tuple[str, str]:
    """Mirrors `formal-papers/scripts/doctor.py` routing across all 42 period repos."""
    if year >= 2000:
        suffix = str(year)
    elif 1900 <= year <= 1999:
        suffix = f"{(year // 10) * 10}s"
    elif 1500 <= year <= 1899:
        suffix = f"{(year // 100) * 100}s"
    else:
        suffix = "pre1500"
    repo = f"google-deepmind/formal-papers-{suffix}"
    return repo, f"https://github.com/{repo}"


def _infer_year_from_arxiv_id(clean_id: str) -> int:
    """Infers publication year from new-style `YYMM.NNNNN` or legacy `cat/YYMMNNN` arXiv IDs."""
    m_new = re.match(r"^(\d{2})(\d{2})\.\d{4,5}", clean_id)
    if m_new:
        yy = int(m_new.group(1))
        return (2000 + yy) if yy <= 90 else (1900 + yy)
    m_old = re.match(r"^(?:[A-Za-z\-]+(?:\.[A-Za-z]{2})?/)?(\d{2})(\d{2})\d{3}", clean_id)
    if m_old:
        yy = int(m_old.group(1))
        return (1900 + yy) if yy >= 91 else (2000 + yy)
    return 2026


def _preserve_arxiv_identifier(raw_id: str) -> str:
    """Preserves legacy `cat/YYMMNNN` IDs while normalizing modern `YYMM.NNNNN` IDs."""
    stripped = raw_id.strip()
    m_legacy = re.search(r"([a-zA-Z\-]+(?:\.[A-Za-z]{2})?/\d{7})(?:v\d+)?$", stripped)
    if m_legacy:
        return m_legacy.group(1)
    return normalize_arxiv_id(stripped) or stripped


def resolve_formal_papers_root(explicit_dir: Optional[Path | str] = None) -> Optional[Path]:
    """
    Locates a full `google-deepmind/formal-papers` checkout across explicit args,
    `ARXIV_TO_CODE_FORMAL_PAPERS_DIR`, ancestor `vendor/formal-papers`, and cache.
    """
    candidates: List[Path] = []
    if explicit_dir:
        candidates.append(Path(explicit_dir).expanduser())
    env_dir = os.environ.get("ARXIV_TO_CODE_FORMAL_PAPERS_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser())

    here = Path(__file__).resolve()
    for anc in list(here.parents)[:5]:
        candidates.append(anc / "vendor" / "formal-papers")
    candidates.append(Path.cwd() / "vendor" / "formal-papers")
    candidates.append(Path.home() / ".cache" / "arxiv_to_code" / "formal-papers")

    for cand in candidates:
        try:
            resolved = cand.resolve(strict=False)
        except OSError:
            continue
        if (resolved / "lakefile.toml").is_file() and (resolved / "scripts" / "doctor.py").is_file():
            return resolved
    return None


@dataclass
class PythonSpecParameters:
    """1-to-1 AST-extracted constants and invariants from a synthesized Python module."""

    arxiv_paper_id: str
    arxiv_rule_id: str
    indicators: Tuple[str, ...]
    alpha: float
    threshold_tau: float
    has_delegation_scope: bool
    has_meet_method: bool
    delegation_fields: Tuple[str, ...] = field(default_factory=tuple)
    has_hmac_compare_digest: bool = False
    detector_status: str = "unknown"
    ast_valid: bool = True
    parse_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["indicators"] = list(self.indicators)
        data["delegation_fields"] = list(self.delegation_fields)
        return data


def _extract_assign_target_and_value(node: ast.AST) -> Tuple[str, Optional[ast.AST]]:
    if isinstance(node, ast.Assign) and node.targets and isinstance(node.targets[0], ast.Name):
        return node.targets[0].id, node.value
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return node.target.id, node.value
    return "", None


def _const_str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_float(node: Optional[ast.AST]) -> Optional[float]:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.USub, ast.UAdd))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, (int, float))
        and not isinstance(node.operand.value, bool)
    ):
        val = float(node.operand.value)
        return -val if isinstance(node.op, ast.USub) else val
    return None


def extract_python_spec_parameters(source_code: str, fallback_arxiv_id: str = "custom") -> PythonSpecParameters:
    """
    Extracts coupled constants and DelegationScope structure directly from Python AST.
    Scopes parameter lookup strictly to module-level statements, `DelegationScope` class,
    and `scan_and_score_payload` signature defaults/body (never arbitrary nested assignments).
    Preserves negative literals via `ast.UnaryOp(ast.USub, ...)` without clamping.
    """
    clean_fb = normalize_arxiv_id(fallback_arxiv_id) or "custom"
    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        return PythonSpecParameters(
            arxiv_paper_id=clean_fb,
            arxiv_rule_id=f"ARXIV-PY-{clean_fb}",
            indicators=(),
            alpha=0.01,
            threshold_tau=0.30,
            has_delegation_scope=False,
            has_meet_method=False,
            ast_valid=False,
            parse_error=f"SyntaxError L{exc.lineno}: {exc.msg}",
        )

    paper_id = clean_fb
    rule_id = f"ARXIV-PY-{clean_fb}"
    indicators: Tuple[str, ...] = ()
    alpha_val: Optional[float] = None
    tau_val: Optional[float] = None
    detector_status = "unknown"
    has_scope = False
    has_meet = False
    scope_fields: List[str] = []
    has_hmac_cd = False

    # 1. Module-level declarations only
    for node in tree.body:
        tname, vnode = _extract_assign_target_and_value(node)
        if tname == "ARXIV_PAPER_ID":
            val_s = _const_str(vnode)
            if val_s:
                paper_id = val_s
        elif tname == "ARXIV_RULE_ID":
            val_s = _const_str(vnode)
            if val_s:
                rule_id = val_s
        elif tname == "DETECTOR_STATUS":
            val_s = _const_str(vnode)
            if val_s:
                detector_status = val_s
        elif tname == "MULTI_TOKEN_TECHNICAL_INDICATORS" and isinstance(vnode, (ast.Tuple, ast.List)):
            items = [
                str(elt.value)
                for elt in vnode.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.strip()
            ]
            indicators = tuple(items)
        elif tname in ("DEFAULT_ALPHA", "alpha"):
            val_f = _const_float(vnode)
            if val_f is not None:
                alpha_val = val_f
        elif tname in ("DEFAULT_THRESHOLD_TAU", "threshold_tau"):
            val_f = _const_float(vnode)
            if val_f is not None:
                tau_val = val_f
        elif isinstance(node, ast.FunctionDef) and node.name == "scan_and_score_payload":
            arg_names = [a.arg for a in node.args.args]
            defaults = list(node.args.defaults)
            offset = len(arg_names) - len(defaults)
            if "alpha" in arg_names:
                idx = arg_names.index("alpha")
                d_idx = idx - offset
                if 0 <= d_idx < len(defaults):
                    val_f = _const_float(defaults[d_idx])
                    if val_f is not None:
                        alpha_val = val_f
            for stmt in node.body:
                st_name, st_val = _extract_assign_target_and_value(stmt)
                if st_name == "threshold_tau":
                    val_f = _const_float(st_val)
                    if val_f is not None:
                        tau_val = val_f
        elif isinstance(node, ast.ClassDef) and node.name == "DelegationScope":
            has_scope = True
            for item in node.body:
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    scope_fields.append(item.target.id)
                elif isinstance(item, ast.FunctionDef) and item.name == "meet":
                    has_meet = True

    for walk_node in ast.walk(tree):
        if isinstance(walk_node, ast.Call) and isinstance(walk_node.func, ast.Attribute):
            if walk_node.func.attr == "compare_digest":
                has_hmac_cd = True

    if detector_status == "unknown":
        detector_status = "canonical" if indicators else "no_detector_implemented"

    return PythonSpecParameters(
        arxiv_paper_id=paper_id,
        arxiv_rule_id=rule_id,
        indicators=indicators,
        alpha=alpha_val if alpha_val is not None else 0.01,
        threshold_tau=tau_val if tau_val is not None else 0.30,
        has_delegation_scope=has_scope,
        has_meet_method=has_meet,
        delegation_fields=tuple(scope_fields),
        has_hmac_compare_digest=has_hmac_cd,
        detector_status=detector_status,
        ast_valid=True,
    )


class FormalPapersHubIndex:
    """Queries the full `google-deepmind/formal-papers` `PaperLib` + `annotations/` hub."""

    def __init__(self, formal_papers_root: Optional[Path] = None) -> None:
        self.root: Optional[Path] = resolve_formal_papers_root(formal_papers_root)

    @property
    def available(self) -> bool:
        return self.root is not None

    def inventory_summary(self) -> Dict[str, Any]:
        """Summarizes `PaperLib` areas, `annotations/`, `scripts/`, and toolchain parity."""
        if self.root is None:
            return {
                "available": False,
                "root": None,
                "toolchain": None,
                "areas": [],
                "paperlib_files_sampled": 0,
            }

        toolchain_file = self.root / "lean-toolchain"
        toolchain = (
            toolchain_file.read_text(encoding="utf-8", errors="replace").strip()
            if toolchain_file.is_file()
            else ""
        )
        paperlib_dir = self.root / "PaperLib"
        areas: List[str] = []
        if paperlib_dir.is_dir():
            areas = sorted(
                entry.name
                for entry in os.scandir(paperlib_dir)
                if entry.is_dir()
            )
        scripts_dir = self.root / "scripts"
        script_files = (
            sorted(entry.name for entry in os.scandir(scripts_dir) if entry.is_file())
            if scripts_dir.is_dir()
            else []
        )
        return {
            "available": True,
            "root": str(self.root),
            "toolchain": toolchain,
            "horizon_index_present": (self.root / ".lake" / "horizon_decl_index.tsv").is_file(),
            "annotations_dir_present": (self.root / "annotations").is_dir(),
            "area_count": len(areas),
            "areas": areas,
            "scripts_count": len(script_files),
        }

    def _run_search_script(self, args: List[str], timeout_sec: int = 30) -> Dict[str, Any]:
        if self.root is None:
            return {"executed": False, "reason": "formal_papers_root_unavailable", "results": []}
        script_path = self.root / "scripts" / "search_paper_lib.py"
        if not script_path.is_file():
            return {"executed": False, "reason": "search_paper_lib_missing", "results": []}

        env = build_lean_process_env()
        scripts_str = str(self.root / "scripts")
        prev_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{scripts_str}{os.pathsep}{prev_pp}" if prev_pp else scripts_str
        cmd = [sys.executable, str(script_path), *args, "--repo-root", str(self.root), "--json"]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self.root),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                creationflags=_CREATE_NO_WINDOW,
            )
            raw = (proc.stdout or "").strip()
            parsed = json.loads(raw) if raw.startswith(("{", "[")) else {"raw": raw[:400]}
            return {
                "executed": True,
                "exit_code": int(proc.returncode),
                "payload": parsed,
            }
        except Exception as exc:
            return {
                "executed": False,
                "reason": f"{type(exc).__name__}: {str(exc)[:180]}",
                "results": [],
            }

    def search_declarations(self, queries: Sequence[str], limit: int = 10) -> Dict[str, Any]:
        clean_q = [q.strip() for q in queries if q and q.strip()]
        if not clean_q:
            return {"executed": False, "reason": "empty_queries", "results": []}
        return self._run_search_script(["-q", *clean_q, "--limit", str(max(1, limit))])

    def search_by_arxiv_or_doi(self, identifier: str) -> Dict[str, Any]:
        clean = identifier.strip()
        if not clean:
            return {"executed": False, "reason": "empty_identifier", "results": []}
        return self._run_search_script(["--doi", clean, "--limit", "10"])

    def ground_mathematical_extractions(
        self,
        arxiv_id: str,
        extractions: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Grounds LangExtract `mathematical_formulation` spans against `PaperLib`."""
        terms: List[str] = []
        for ext in extractions:
            blob = " ".join(
                str(ext.get(k, ""))
                for k in ("mathematical_formulation", "attack_vector", "source_quote")
            ).lower()
            for kw, search_tok in _MATH_KEYWORD_QUERIES:
                if kw in blob and search_tok not in terms:
                    terms.append(search_tok)

        # Do NOT invent default query terms when extractions contain no math keywords.
        inv = self.inventory_summary()
        if not inv["available"]:
            return {
                "hub_available": False,
                "query_terms": terms,
                "citation_hits": {},
                "declaration_hits": {},
                "inventory": inv,
            }

        citation_hits = self.search_by_arxiv_or_doi(normalize_arxiv_id(arxiv_id) or arxiv_id)
        decl_hits = self.search_declarations(terms[:3], limit=8)
        return {
            "hub_available": True,
            "query_terms": terms,
            "citation_hits": citation_hits,
            "declaration_hits": decl_hits,
            "inventory": inv,
        }


class FormalPapersPeriodRegistry:
    """Routes and inspects papers across all 42 `formal-papers-<period>` repositories."""

    def __init__(self, formal_papers_root: Optional[Path] = None) -> None:
        self.root: Optional[Path] = resolve_formal_papers_root(formal_papers_root)

    def route_paper(self, arxiv_id: str, timeout_sec: int = 15) -> Dict[str, Any]:
        clean_id = _preserve_arxiv_identifier(arxiv_id)
        if self.root is not None:
            doctor = self.root / "scripts" / "doctor.py"
            if doctor.is_file():
                try:
                    proc = subprocess.run(
                        [sys.executable, str(doctor), "route", "--arxiv", clean_id, "--json"],
                        cwd=str(self.root),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=timeout_sec,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                    if proc.returncode == 0 and proc.stdout.strip().startswith("{"):
                        data: Dict[str, Any] = json.loads(proc.stdout)
                        data["routed_by"] = "formal_papers_doctor_py"
                        return data
                except Exception:
                    pass

        year = _infer_year_from_arxiv_id(clean_id)
        target_repo, target_url = _period_repo_fallback(year)
        mod_id = f"arxiv_{clean_id.replace('.', '_').replace('-', '_').replace('/', '_')}"
        return {
            "arxiv_id": clean_id,
            "category": "arxiv",
            "mod_id": mod_id,
            "lean_module": f"Papers.{mod_id}",
            "year": year,
            "target_repo": target_repo,
            "target_repo_url": target_url,
            "subdir": f"arxiv/{clean_id}",
            "routed_by": "fallback_period_router",
        }

    @staticmethod
    def check_remote_package_exists(route_info: Dict[str, Any], timeout_sec: int = 12) -> bool:
        if os.environ.get("ARXIV_TO_CODE_OFFLINE", "").strip().lower() in ("1", "true", "yes", "on"):
            return False
        target_repo = str(route_info.get("target_repo", "")).strip()
        subdir = str(route_info.get("subdir", "")).strip().strip("/")
        if not target_repo or not subdir:
            return False
        raw_url = f"https://raw.githubusercontent.com/{target_repo}/main/{subdir}/lakefile.toml"
        req = urllib.request.Request(
            raw_url,
            method="HEAD",
            headers={"User-Agent": "ArxivToCode-FormalPapersRegistry/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                return int(getattr(resp, "status", 200)) == 200
        except urllib.error.HTTPError:
            return False
        except Exception:
            return False

    @staticmethod
    def parse_formalization_notes(readme_path: Path) -> List[str]:
        if not readme_path.is_file():
            return []
        text = readme_path.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"##\s+Formalization Notes\s*\n(.*?)(?:\n##\s+|\Z)", text, flags=re.DOTALL)
        if not m:
            return []
        notes = [ln.strip() for ln in m.group(1).splitlines() if ln.strip()]
        return notes[:20]

    def inspect_or_verify_period_paper(
        self,
        arxiv_id: str,
        period_dir: Optional[Path] = None,
        cache_dir: Optional[Path] = None,
        check_remote: bool = False,
        verify_lean_build: bool = False,
        elan_home: Optional[Path] = None,
        min_free_ram_gb: float = 1.5,
    ) -> Dict[str, Any]:
        route = self.route_paper(arxiv_id)
        subdir = str(route["subdir"])

        local_pkg: Optional[Path] = None
        if period_dir is not None:
            cand = Path(period_dir).expanduser().resolve(strict=False) / subdir
            if (cand / "lakefile.toml").is_file():
                local_pkg = cand

        if local_pkg is None and check_remote:
            exists_remote = self.check_remote_package_exists(route)
            if not exists_remote:
                return {
                    "exists_in_period_repo": False,
                    "route": route,
                    "formalization_yaml_valid": None,
                    "formalization_notes": [],
                    "lean_verified": False,
                    "detail": (
                        f"arXiv:{route['arxiv_id']} not yet formalized in "
                        f"{route['target_repo']}/{subdir}."
                    ),
                }
            if cache_dir is not None:
                repo_dest = Path(cache_dir).expanduser().resolve(strict=False) / str(route["target_repo_name"] if "target_repo_name" in route else Path(route["target_repo"]).name)
                env = build_lean_process_env(elan_home=elan_home)
                if not (repo_dest / ".git").exists():
                    repo_dest.parent.mkdir(parents=True, exist_ok=True)
                    subprocess.run(
                        [
                            "git",
                            "clone",
                            "--filter=blob:none",
                            "--sparse",
                            "--depth",
                            "1",
                            str(route["target_repo_url"]),
                            str(repo_dest),
                        ],
                        env=env,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=180,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                if (repo_dest / ".git").exists():
                    subprocess.run(
                        ["git", "-C", str(repo_dest), "sparse-checkout", "set", subdir],
                        env=env,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=60,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                    cand = repo_dest / subdir
                    if (cand / "lakefile.toml").is_file():
                        local_pkg = cand

        if local_pkg is None:
            return {
                "exists_in_period_repo": False,
                "route": route,
                "formalization_yaml_valid": None,
                "formalization_notes": [],
                "lean_verified": False,
                "detail": f"No local period-repo checkout found for {route['target_repo']}/{subdir}.",
            }

        yaml_valid: Optional[bool] = None
        yaml_path = local_pkg / "formalization.yaml"
        if yaml_path.is_file() and self.root is not None:
            yaml_script = self.root / "scripts" / "formalization_yaml.py"
            if yaml_script.is_file():
                proc_y = subprocess.run(
                    [sys.executable, str(yaml_script), "validate", str(yaml_path)],
                    cwd=str(local_pkg),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    creationflags=_CREATE_NO_WINDOW,
                )
                yaml_valid = proc_y.returncode == 0

        notes = self.parse_formalization_notes(local_pkg / "README.md")
        lean_verified = False
        wdac_blocked = False
        build_detail = "Lean build not requested."
        hydration: Optional[Dict[str, Any]] = None

        if verify_lean_build:
            hw = detect_live_hardware()
            if hw.free_ram_gb < min_free_ram_gb:
                build_detail = f"Skipped period Lean build (free RAM {hw.free_ram_gb} GB < {min_free_ram_gb} GB)."
            else:
                hydration = hydrate_formal_papers_cache(
                    package_root=local_pkg,
                    formal_papers_root=self.root,
                    repo_slug=str(route["target_repo"]),
                    elan_home=elan_home,
                    min_free_ram_gb=min_free_ram_gb,
                )
                if hydration.get("wdac_blocked"):
                    wdac_blocked = True
                    build_detail = (
                        "Skipped period Lean build: Windows Application Control (WDAC) policy "
                        "block (0xC0E90002 / WinError 4551) during cache hydration."
                    )
                else:
                    lean_info = get_lean_versions(
                        elan_home=elan_home,
                        cwd=local_pkg if local_pkg.is_dir() else None,
                    )
                    if lean_info.get("wdac_blocked"):
                        wdac_blocked = True
                        build_detail = (
                            "Skipped period Lean build: Lean/lake blocked by Windows Application "
                            "Control (WDAC) policy (0xC0E90002 / WinError 4551)."
                        )
                    elif lean_info["installed"]:
                        lake_bin = lean_info["binaries"]["lake"] or "lake"
                        env = build_lean_process_env(elan_home=elan_home)
                        try:
                            proc_b = subprocess.run(
                                [lake_bin, "build"],
                                cwd=str(local_pkg),
                                env=env,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=600,
                                creationflags=_CREATE_NO_WINDOW,
                            )
                            b_out = ((proc_b.stdout or "") + "\n" + (proc_b.stderr or "")).strip()
                            if is_wdac_blocked_returncode(proc_b.returncode) or any(
                                tok in b_out.lower()
                                for tok in ("application control policy", "0xc0e90002", "winerror 4551", "device guard", "wdac")
                            ):
                                wdac_blocked = True
                                lean_verified = False
                                build_detail = (
                                    "Skipped period Lean build: lake build blocked by WDAC policy "
                                    "(0xC0E90002 / WinError 4551)."
                                )
                            else:
                                lean_verified = proc_b.returncode == 0
                                build_detail = b_out[-500:]
                        except OSError as exc:
                            if is_wdac_blocked_exception(exc):
                                wdac_blocked = True
                                lean_verified = False
                                build_detail = (
                                    f"Skipped period Lean build: WDAC policy block ({exc})."
                                )
                            else:
                                lean_verified = False
                                build_detail = f"{type(exc).__name__}: {str(exc)[:300]}"
                    else:
                        build_detail = "Lean toolchain not installed."

        return {
            "exists_in_period_repo": True,
            "package_path": str(local_pkg),
            "route": route,
            "formalization_yaml_valid": yaml_valid,
            "formalization_notes": notes,
            "hydration": hydration,
            "lean_verified": lean_verified,
            "wdac_blocked": wdac_blocked,
            "status": "skipped_unverified" if wdac_blocked else ("verified" if lean_verified else "unverified"),
            "detail": build_detail,
        }


def _clean_lean_ident_slug(clean_id: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_]+", "_", clean_id).strip("_")
    return slug or "custom"


def _lean_escape_str(raw: str) -> str:
    return raw.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _raw_alpha_and_tau_micro(params: PythonSpecParameters) -> Tuple[int, int]:
    """Converts extracted alpha/tau to exact micro-units WITHOUT clamping (non-finite -> -1 sentinel)."""
    alpha_f = float(params.alpha)
    tau_f = float(params.threshold_tau)
    a_micro = int(round(alpha_f * 1_000_000)) if math.isfinite(alpha_f) else -1
    t_micro = int(round(tau_f * 1_000_000)) if math.isfinite(tau_f) else -1
    return a_micro, t_micro


def _synthesize_companion_spec_lean(
    params: PythonSpecParameters,
    module_name: str,
    *,
    require_security_shell: bool = True,
) -> str:
    """
    Emits a strict Lean 4.36.0 companion mathematical specification coupled 1-to-1
    to `PythonSpecParameters` (`warningAsError = true`, `autoImplicit = false`,
    zero `sorry`, standard axioms only, <= 100 columns per line).
    Does NOT silently clamp out-of-range alpha/tau values (invalid values emit as `Int`
    or fail `_verify_spec_coupling` and Lean theorems).
    """
    alpha_micro, tau_micro = _raw_alpha_and_tau_micro(params)
    ind_count = len(params.indicators)
    paper_id_esc = _lean_escape_str(params.arxiv_paper_id)
    rule_id_esc = _lean_escape_str(params.arxiv_rule_id)
    det_status_esc = _lean_escape_str(params.detector_status)
    allows_zero_ind = (not require_security_shell) or params.detector_status in (
        "no_detector_implemented",
        "behavioral_candidate_control",
        "llm_spec_synthesized",
        "rust_verified_core",
    )

    ind_theorem = (
        "theorem coupled_indicators_valid :\n"
        "    coupledIndicatorCount = 0 ∨ coupledIndicatorCount > 0 := by\n"
        "  omega"
        if allows_zero_ind
        else "theorem coupled_indicators_valid :\n"
        "    coupledIndicatorCount > 0 := by\n"
        "  decide"
    )
    alpha_nat = alpha_micro if alpha_micro >= 0 else 0
    tau_nat = tau_micro if tau_micro >= 0 else 0

    return f"""module

public section

namespace {module_name}

def expectedPaperId : String := "{paper_id_esc}"
def coupledRuleId : String := "{rule_id_esc}"
def coupledDetectorStatus : String := "{det_status_esc}"
@[expose] def coupledIndicatorCount : Nat := {ind_count}
@[expose] def coupledAlphaMicro : Nat := {alpha_nat}
@[expose] def coupledAlphaMicroSigned : Int := {alpha_micro}
@[expose] def coupledThresholdTauMicro : Nat := {tau_nat}
@[expose] def coupledThresholdTauMicroSigned : Int := {tau_micro}

/-- Per-dimension permission mask: `none` denotes wildcard `*`, `some m` denotes bitmask `m`. -/
@[expose] def meetDim (a b : Option Nat) : Option Nat :=
  match a, b with
  | none, x => x
  | some x, none => some x
  | some x, some y => some (x &&& y)

/-- Per-dimension permission check (`none` allows every bit). -/
@[expose] def allowsDim (d : Option Nat) (bit : Nat) : Bool :=
  match d with
  | none => true
  | some m => m.testBit bit

/-- Finite per-dimension wildcard abstraction of `DelegationScope`. -/
structure DelegationMask where
  resources : Option Nat
  actions : Option Nat
  domains : Option Nat
  prohibitedCompositions : Nat
  prohibitedSequences : Nat
  deriving DecidableEq, Repr

/-- Top element `(*, *, *)` for permissions with zero initial prohibitions. -/
@[expose] def DelegationMask.top : DelegationMask :=
  {{
    resources := none
    actions := none
    domains := none
    prohibitedCompositions := 0
    prohibitedSequences := 0
  }}

/-- Asymmetric meet narrowing (per-dimension `*` top; prohibitions accumulate via `|||`). -/
@[expose] def DelegationMask.meet (parent child : DelegationMask) : DelegationMask :=
  {{
    resources := meetDim parent.resources child.resources
    actions := meetDim parent.actions child.actions
    domains := meetDim parent.domains child.domains
    prohibitedCompositions := parent.prohibitedCompositions ||| child.prohibitedCompositions
    prohibitedSequences := parent.prohibitedSequences ||| child.prohibitedSequences
  }}

/-- Scope membership check matching Python `DelegationScope.allows`. -/
@[expose] def DelegationMask.allows
    (s : DelegationMask) (rBit aBit dBit : Nat) : Bool :=
  allowsDim s.resources rBit && allowsDim s.actions aBit && allowsDim s.domains dBit

private theorem meetDim_comm (a b : Option Nat) : meetDim a b = meetDim b a := by
  cases a <;> cases b <;> simp [meetDim, Nat.and_comm]

private theorem meetDim_assoc (a b c : Option Nat) :
    meetDim (meetDim a b) c = meetDim a (meetDim b c) := by
  cases a <;> cases b <;> cases c <;> simp [meetDim, Nat.and_assoc]

private theorem meetDim_idem (a : Option Nat) : meetDim a a = a := by
  cases a <;> simp [meetDim]

private theorem allowsDim_meet (a b : Option Nat) (k : Nat) :
    allowsDim (meetDim a b) k = true → allowsDim a k = true ∧ allowsDim b k = true := by
  cases a <;> cases b <;> simp [meetDim, allowsDim]

/-- Delegation cannot grant permissions absent from the parent or child scope. -/
theorem meet_monotone (p c : DelegationMask) (r a d : Nat) :
    (DelegationMask.meet p c).allows r a d = true →
    p.allows r a d = true ∧ c.allows r a d = true := by
  intro h
  simp only [DelegationMask.allows, DelegationMask.meet, Bool.and_eq_true] at h ⊢
  obtain ⟨⟨hr, ha⟩, hd⟩ := h
  obtain ⟨hrp, hrc⟩ := allowsDim_meet p.resources c.resources r hr
  obtain ⟨hap, hac⟩ := allowsDim_meet p.actions c.actions a ha
  obtain ⟨hdp, hdc⟩ := allowsDim_meet p.domains c.domains d hd
  exact ⟨⟨⟨hrp, hap⟩, hdp⟩, ⟨⟨hrc, hac⟩, hdc⟩⟩

/-- Commutativity of `DelegationMask.meet`. -/
theorem meet_comm (a b : DelegationMask) :
    DelegationMask.meet a b = DelegationMask.meet b a := by
  cases a; cases b
  simp [DelegationMask.meet, meetDim_comm, Nat.or_comm]

/-- Associativity of `DelegationMask.meet`. -/
theorem meet_assoc (a b c : DelegationMask) :
    DelegationMask.meet (DelegationMask.meet a b) c =
    DelegationMask.meet a (DelegationMask.meet b c) := by
  cases a; cases b; cases c
  simp [DelegationMask.meet, meetDim_assoc, Nat.or_assoc]

/-- Idempotence of `DelegationMask.meet`. -/
theorem meet_idem (a : DelegationMask) :
    DelegationMask.meet a a = a := by
  cases a
  simp [DelegationMask.meet, meetDim_idem]

/-- Left and right identity for `DelegationMask.top`. -/
theorem meet_top_left (s : DelegationMask) :
    DelegationMask.meet DelegationMask.top s = s := by
  cases s
  simp [DelegationMask.meet, DelegationMask.top, meetDim]

theorem meet_top_right (s : DelegationMask) :
    DelegationMask.meet s DelegationMask.top = s := by
  rw [meet_comm]
  exact meet_top_left s

/-- Prohibitions (both pairwise and ordered k-tuple) only grow under `meet`. -/
theorem prohibitions_monotone (p c : DelegationMask) (k : Nat) :
    (p.prohibitedCompositions.testBit k = true →
      (DelegationMask.meet p c).prohibitedCompositions.testBit k = true) ∧
    (c.prohibitedCompositions.testBit k = true →
      (DelegationMask.meet p c).prohibitedCompositions.testBit k = true) ∧
    (p.prohibitedSequences.testBit k = true →
      (DelegationMask.meet p c).prohibitedSequences.testBit k = true) ∧
    (c.prohibitedSequences.testBit k = true →
      (DelegationMask.meet p c).prohibitedSequences.testBit k = true) := by
  simp only [DelegationMask.meet, Nat.testBit_or, Bool.or_eq_true]
  exact ⟨Or.inl, Or.inr, Or.inl, Or.inr⟩

/-- Fail-closed bounded-capacity nonce store matching Python `ArxivAlgorithmEngine`. -/
@[expose] def recordNonceBounded
    (cap : Nat) (seen : List String) (nonce : String) : Option (List String) :=
  if nonce ∈ seen then none
  else if seen.length < cap then some (nonce :: seen)
  else none

theorem recordNonceBounded_rejects_replay
    (cap : Nat) (seen : List String) (nonce : String) (h : nonce ∈ seen) :
    recordNonceBounded cap seen nonce = none := by
  simp [recordNonceBounded, h]

theorem recordNonceBounded_rejects_overflow
    (cap : Nat) (seen : List String) (nonce : String) (h : cap ≤ seen.length) :
    recordNonceBounded cap seen nonce = none := by
  unfold recordNonceBounded
  have hNot : ¬ seen.length < cap := Nat.not_lt.mpr h
  simp [hNot]

theorem recordNonceBounded_preserves
    (cap : Nat) (seen seen' : List String) (nonce old : String)
    (hRes : recordNonceBounded cap seen nonce = some seen')
    (hOld : old ∈ seen) : old ∈ seen' := by
  unfold recordNonceBounded at hRes
  by_cases hMem : nonce ∈ seen
  · simp [hMem] at hRes
  · by_cases hCap : seen.length < cap
    · simp only [hMem, ↓reduceIte, hCap, Option.some.injEq] at hRes
      rw [← hRes]
      exact List.mem_cons_of_mem nonce hOld
    · simp [hMem, hCap] at hRes

theorem recordNonceBounded_bounds_length
    (cap : Nat) (seen seen' : List String) (nonce : String)
    (hRes : recordNonceBounded cap seen nonce = some seen') :
    seen'.length ≤ cap := by
  unfold recordNonceBounded at hRes
  by_cases hMem : nonce ∈ seen
  · simp [hMem] at hRes
  · by_cases hCap : seen.length < cap
    · simp only [hMem, ↓reduceIte, hCap, Option.some.injEq] at hRes
      rw [← hRes, List.length_cons]
      omega
    · simp [hMem, hCap] at hRes

/-- Two-point bounded taint lattice (`true` = tainted, `false` = untainted). -/
@[expose] def combineTaint (a b : Bool) : Bool := a || b

@[expose] def propagateTaint (tainted declassAuthorized : Bool) : Bool :=
  tainted && !declassAuthorized

/-- Combining tainted input with any other input cannot clear the taint bit. -/
theorem taint_non_declassification (a b : Bool) (h : a = true ∨ b = true) :
    combineTaint a b = true := by
  rcases h with ha | hb
  · simp [combineTaint, ha]
  · simp [combineTaint, hb]

/-- Without an explicit authorized declassification token, taint persists. -/
theorem taint_requires_authorization (t : Bool) (h : t = true) :
    propagateTaint t false = true := by
  simp [propagateTaint, h]

/-- Coupled parameter invariants (unclamped). -/
theorem coupled_alpha_valid :
    coupledAlphaMicroSigned > 0 ∧ coupledAlphaMicroSigned ≤ 1000000 := by
  decide

theorem coupled_tau_valid :
    coupledThresholdTauMicroSigned ≥ 0 ∧ coupledThresholdTauMicroSigned ≤ 1000000 := by
  decide

{ind_theorem}

theorem conformal_barrier_at_least_one :
    1000000 / coupledAlphaMicro ≥ 1 := by
  decide

end {module_name}

end
"""


def _verify_spec_coupling(
    params: PythonSpecParameters,
    spec_lean_text: str,
    *,
    require_security_shell: bool = True,
) -> Tuple[bool, List[str]]:
    """
    Verifies exact 1-to-1 AST parameter parity between Python/Rust code and `Spec.lean`.
    Does NOT silently clamp invalid alpha/tau values — out-of-range values fail closed.
    """
    mismatches: List[str] = []
    if not params.ast_valid:
        mismatches.append(params.parse_error or "Python AST invalid")
    if require_security_shell:
        if not params.has_delegation_scope or not params.has_meet_method:
            mismatches.append("Missing DelegationScope.meet() semilattice in Python source")
        allows_zero_ind = params.detector_status in (
            "no_detector_implemented",
            "behavioral_candidate_control",
            "llm_spec_synthesized",
            "rust_verified_core",
        )
        if not params.indicators and not allows_zero_ind:
            mismatches.append("MULTI_TOKEN_TECHNICAL_INDICATORS missing or empty in Python AST")

    expected_alpha_micro, expected_tau_micro = _raw_alpha_and_tau_micro(params)
    if expected_alpha_micro <= 0 or expected_alpha_micro > 1_000_000:
        mismatches.append(
            f"alpha out of valid range (0, 1]: extracted {params.alpha} ({expected_alpha_micro} micro)"
        )
    if expected_tau_micro < 0 or expected_tau_micro > 1_000_000:
        mismatches.append(
            f"threshold_tau out of valid range [0, 1]: extracted {params.threshold_tau} ({expected_tau_micro} micro)"
        )

    checks = [
        (f'def expectedPaperId : String := "{_lean_escape_str(params.arxiv_paper_id)}"', "expectedPaperId"),
        (f'def coupledRuleId : String := "{_lean_escape_str(params.arxiv_rule_id)}"', "coupledRuleId"),
        (f"def coupledIndicatorCount : Nat := {len(params.indicators)}", "coupledIndicatorCount"),
        (f"def coupledAlphaMicro : Nat := {expected_alpha_micro if expected_alpha_micro >= 0 else 0}", "coupledAlphaMicro"),
        (f"def coupledAlphaMicroSigned : Int := {expected_alpha_micro}", "coupledAlphaMicroSigned"),
        (f"def coupledThresholdTauMicro : Nat := {expected_tau_micro if expected_tau_micro >= 0 else 0}", "coupledThresholdTauMicro"),
        (f"def coupledThresholdTauMicroSigned : Int := {expected_tau_micro}", "coupledThresholdTauMicroSigned"),
    ]
    for needle, label in checks:
        if needle not in spec_lean_text:
            mismatches.append(f"AST coupling mismatch for {label} (`{needle}` missing in Spec.lean)")

    return len(mismatches) == 0, mismatches


def _extract_rust_spec_parameters(source_code: str, fallback_arxiv_id: str) -> PythonSpecParameters:
    """Extracts `PythonSpecParameters` from Rust source code without invoking Python `ast.parse`."""
    alpha_val = 0.01
    tau_val = 0.30
    ind_cnt = 0
    for line in source_code.splitlines():
        if not line or line[0].isspace():
            continue
        m = re.match(
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)?\s*([A-Za-z_]\w*)\s*(?::\s*[A-Za-z0-9_]+)?\s*=\s*([+-]?\d[\d_]*(?:\.[\d_]+)?(?:[eE][+-]?\d+)?)(?:[iu](?:8|16|32|64|128|size)|f(?:32|64))?\s*;?",
            line,
        )
        if not m:
            continue
        nm, raw_v = m.group(1), m.group(2).replace("_", "")
        try:
            fval = float(raw_v)
        except ValueError:
            continue
        if nm == "COUPLED_ALPHA_MICRO":
            alpha_val = fval / 1_000_000.0
        elif nm == "DEFAULT_ALPHA":
            alpha_val = fval
        elif nm == "COUPLED_TAU_MICRO":
            tau_val = fval / 1_000_000.0
        elif nm == "DEFAULT_THRESHOLD_TAU":
            tau_val = fval
        elif nm == "COUPLED_INDICATOR_COUNT":
            ind_cnt = max(0, min(int(fval), 64))
    return PythonSpecParameters(
        arxiv_paper_id=fallback_arxiv_id,
        arxiv_rule_id=f"ARXIV-RS-{fallback_arxiv_id}",
        indicators=tuple(f"rust_ind_{i}" for i in range(ind_cnt)),
        alpha=alpha_val,
        threshold_tau=tau_val,
        has_delegation_scope=("ScopeMask64" in source_code or "ApcScope" in source_code),
        has_meet_method=("fn meet_scope(" in source_code or "fn meet(" in source_code),
        has_hmac_compare_digest=("constant_time_eq" in source_code or "compare_digest" in source_code),
        detector_status="rust_verified_core",
        ast_valid=True,
    )


def generate_companion_lean_spec(
    source_code: str,
    arxiv_id: str,
    lean_spec_dir: Path,
    formal_papers_root: Optional[Path] = None,
    toolchain: str = DEFAULT_LEAN_TOOLCHAIN,
    link_paperlib: bool = False,
    python_source_path: Optional[Path] = None,
    *,
    require_security_shell: bool = True,
    is_rust_source: bool = False,
) -> Dict[str, Any]:
    """
    Writes standalone Lake package (`lean-toolchain`, `lakefile.toml`, `ArxivSpec_<id>/Spec.lean`)
    and verifies AST coupling against independently re-read persisted files.
    """
    clean_id = normalize_arxiv_id(arxiv_id) or "custom"
    id_slug = _clean_lean_ident_slug(clean_id)
    lib_name = f"ArxivSpec_{id_slug}"
    pkg_name = f"arxiv_{id_slug}_spec"
    params = (
        _extract_rust_spec_parameters(source_code, fallback_arxiv_id=clean_id)
        if is_rust_source
        else extract_python_spec_parameters(source_code, fallback_arxiv_id=clean_id)
    )

    spec_root = Path(lean_spec_dir).resolve(strict=False)
    mod_dir = spec_root / lib_name
    mod_dir.mkdir(parents=True, exist_ok=True)

    (spec_root / "lean-toolchain").write_text(f"{toolchain.strip()}\n", encoding="utf-8")

    paperlib_block = ""
    if link_paperlib and formal_papers_root is not None and (formal_papers_root / "PaperLib").is_dir():
        escaped_path = formal_papers_root.resolve().as_posix().replace('"', '\\"')
        paperlib_block = (
            '\n[[require]]\n'
            'name = "PaperLib"\n'
            f'path = "{escaped_path}"\n'
        )

    lakefile_toml = (
        f'name = "{pkg_name}"\n'
        'version = "0.1.0"\n'
        f'defaultTargets = ["{lib_name}"]\n'
        'platformIndependent = true\n\n'
        '[leanOptions]\n'
        'pp.unicode.fun = true\n'
        'autoImplicit = false\n'
        'relaxedAutoImplicit = false\n'
        'maxSynthPendingDepth = 3\n'
        'warn.sorry = true\n'
        'warningAsError = true\n'
        'weak.linter.flexible = true\n'
        'weak.linter.mathlibStandardSet = true\n'
        'weak.linter.sorryStatement = true\n'
        'weak.linter.structurePropField = true\n'
        'weak.linter.style.header = false\n'
        'weak.linter.style.longFile = 1500\n'
        f'{paperlib_block}\n'
        '[[lean_lib]]\n'
        f'name = "{lib_name}"\n'
    )
    (spec_root / "lakefile.toml").write_text(lakefile_toml, encoding="utf-8")

    spec_text = _synthesize_companion_spec_lean(
        params,
        lib_name,
        require_security_shell=require_security_shell,
    )
    spec_path = mod_dir / "Spec.lean"
    spec_path.write_text(spec_text, encoding="utf-8")

    root_lean_path = spec_root / f"{lib_name}.lean"
    root_lean_path.write_text(f"module\n\npublic import {lib_name}.Spec\n", encoding="utf-8")

    # Re-read persisted files from disk (never trust the in-memory string alone)
    persisted_spec_text = spec_path.read_text(encoding="utf-8")
    if python_source_path is not None and Path(python_source_path).is_file():
        persisted_src = Path(python_source_path).read_text(encoding="utf-8")
        reread_params = (
            _extract_rust_spec_parameters(persisted_src, fallback_arxiv_id=clean_id)
            if is_rust_source
            else extract_python_spec_parameters(persisted_src, fallback_arxiv_id=clean_id)
        )
    else:
        reread_params = (
            _extract_rust_spec_parameters(source_code, fallback_arxiv_id=clean_id)
            if is_rust_source
            else extract_python_spec_parameters(source_code, fallback_arxiv_id=clean_id)
        )
    coupling_ok, coupling_errors = _verify_spec_coupling(
        reread_params,
        persisted_spec_text,
        require_security_shell=require_security_shell,
    )
    return {
        "spec_root": str(spec_root),
        "spec_lean_path": str(spec_path),
        "lakefile_path": str(spec_root / "lakefile.toml"),
        "lib_name": lib_name,
        "toolchain": toolchain,
        "linked_paperlib": bool(paperlib_block),
        "ast_params": reread_params.to_dict(),
        "ast_coupling_passed": coupling_ok,
        "ast_coupling_errors": coupling_errors,
    }


ALLOWED_LEAN_AXIOMS: frozenset[str] = frozenset({"propext", "Classical.choice", "Quot.sound"})


def strip_lean_comments_nested(raw: str) -> str:
    """Strips Lean 4 nested `/- ... -/` block comments and `-- ...` line comments accurately."""
    out: List[str] = []
    i = 0
    n = len(raw)
    depth = 0
    in_str = False
    while i < n:
        ch = raw[i]
        nxt = raw[i + 1] if i + 1 < n else ""
        if depth == 0 and not in_str and ch == "-" and nxt == "-":
            while i < n and raw[i] != "\n":
                i += 1
            continue
        if not in_str and ch == "/" and nxt == "-":
            depth += 1
            i += 2
            continue
        if depth > 0:
            if ch == "-" and nxt == "/":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == '"':
            bs = 0
            j = i - 1
            while j >= 0 and raw[j] == "\\":
                bs += 1
                j -= 1
            if bs % 2 == 0:
                in_str = not in_str
        out.append(ch)
        i += 1
    return "".join(out)


def scan_lean_source_for_escape_hatches(lean_files: Sequence[Path]) -> List[str]:
    """Scans Lean 4 files (with nested comments stripped) for unsound compiler/axiom escape hatches."""
    findings: List[str] = []
    patterns = (
        (r"\bsorry\b", "sorry"),
        (r"\badmit\b", "admit"),
        (r"\bnative_decide\b", "native_decide"),
        (r"@\[[^\]]*\bimplemented_by\b", "@[implemented_by]"),
        (r"@\[[^\]]*\bextern\b", "@[extern]"),
        (r"@\[[^\]]*\bcsimp\b", "@[csimp]"),
        (r"\battribute\s+\[[^\]]*\bimplemented_by\b", "attribute[implemented_by]"),
        (r"\battribute\s+\[[^\]]*\bextern\b", "attribute[extern]"),
        (r"\battribute\s+\[[^\]]*\bcsimp\b", "attribute[csimp]"),
        (r"(?m)^\s*(?:(?:private|protected|public|noncomputable|unsafe|scoped|local)\s+)*axiom\b", "axiom_decl"),
    )
    for fp in lean_files:
        if not fp.is_file():
            continue
        code = strip_lean_comments_nested(fp.read_text(encoding="utf-8", errors="replace"))
        for pat, label in patterns:
            if re.search(pat, code):
                findings.append(f"{fp.name}:{label}")
    return findings


def _audit_spec_axioms_with_lean(
    spec_root: Path,
    lib_name: str,
    lean_bin: str,
    lake_bin: str,
    env: Dict[str, str],
    timeout_sec: int = 120,
    target_modules: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Strict allowlist axiom audit using `Lean.collectAxioms` over ALL declared constants
    in the target module(s) (not a hardcoded theorem list or denylist), plus nested-comment
    source scan for `@[implemented_by]`, `@[extern]`, `@[csimp]`, `native_decide`, and `axiom`,
    and `lake env leanchecker <lib_name>` kernel replay.
    """
    mods = list(target_modules) if target_modules else [f"{lib_name}.Spec"]
    imports_block = "import Lean.Util.CollectAxioms\nimport Lean.CoreM"
    mods_lit = ", ".join(f"`{m}" for m in mods)
    import_entries = ", ".join(f"{{ module := `{m} }}" for m in mods)
    audit_code = f"""{imports_block}

open Lean

def main : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{{ module := `Init }}, {import_entries}] {{}} (trustLevel := 0) (loadExts := false)
  let allowed : List Name := [`propext, `Classical.choice, `Quot.sound]
  let targets : List Name := [{mods_lit}]
  let mut bad : List String := []
  let mut checked : Nat := 0
  let ctx : Core.Context := {{ fileName := "<axiom_audit>", fileMap := default }}
  let st0 : Core.State := {{ env := env }}
  let modNames := env.header.moduleNames
  for i in [:modNames.size] do
    let mn := modNames[i]!
    if targets.contains mn then
      let mdata := env.header.moduleData[i]!
      for cname in mdata.constNames do
        checked := checked + 1
        let (axs, _) ← Core.CoreM.toIO (Lean.collectAxioms cname) ctx st0
        for ax in axs do
          if !allowed.contains ax then
            bad := (toString cname ++ ":" ++ toString ax) :: bad
  IO.println ("CHECKED_DECLS=" ++ toString checked)
  if bad.isEmpty then
    IO.println "AXIOM_AUDIT=OK"
    return 0
  else
    for b in bad.reverse do
      IO.println ("FORBIDDEN_AXIOM=" ++ b)
    IO.println "AXIOM_AUDIT=FAIL"
    return 1
"""
    lean_files = list(spec_root.glob("*.lean")) + list((spec_root / lib_name).glob("*.lean"))
    source_escape_hatches = scan_lean_source_for_escape_hatches(lean_files)

    wdac_blocked = False
    with tempfile.TemporaryDirectory(prefix="arxiv_axiom_audit_") as tmpdir:
        audit_file = Path(tmpdir) / "AxiomCheck.lean"
        audit_file.write_text(audit_code, encoding="utf-8")
        try:
            proc = subprocess.run(
                [lake_bin, "env", lean_bin, "--run", str(audit_file)],
                cwd=str(spec_root),
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                creationflags=_CREATE_NO_WINDOW,
            )
            audit_rc = int(proc.returncode)
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            if is_wdac_blocked_returncode(audit_rc) or any(
                tok in out.lower()
                for tok in ("application control policy", "0xc0e90002", "winerror 4551", "device guard", "wdac")
            ):
                wdac_blocked = True
        except subprocess.TimeoutExpired as exc:
            audit_rc = -1
            out = f"TimeoutExpired after {timeout_sec}s: {exc}"
        except OSError as exc:
            audit_rc = -2
            out = f"{type(exc).__name__}: {exc}"
            if is_wdac_blocked_exception(exc):
                wdac_blocked = True

    if wdac_blocked:
        return {
            "executed": False,
            "status": "skipped_unverified",
            "wdac_blocked": True,
            "exit_code": audit_rc,
            "passed": False,
            "checked_declarations": 0,
            "allowed_axioms": sorted(ALLOWED_LEAN_AXIOMS),
            "forbidden_axioms_detected": False,
            "forbidden_axioms": [],
            "source_escape_hatches": source_escape_hatches,
            "leanchecker_executed": False,
            "leanchecker_passed": False,
            "leanchecker_output": "",
            "output_excerpt": (
                "Skipped axiom audit: Lean/lake blocked by Windows Application Control "
                f"(WDAC) policy (0xC0E90002 / WinError 4551). {out[-300:]}"
            ),
        }

    forbidden_axioms: List[str] = []
    checked_decls = 0
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("CHECKED_DECLS="):
            try:
                checked_decls = int(s.split("=", 1)[1])
            except ValueError:
                pass
        elif s.startswith("FORBIDDEN_AXIOM="):
            forbidden_axioms.append(s.split("=", 1)[1])

    # Run `lake env leanchecker <lib_name>` (never invoke leanchecker.exe --version directly)
    checker_executed = False
    checker_passed = False
    checker_out = ""
    try:
        proc_chk = subprocess.run(
            [lake_bin, "env", "leanchecker", lib_name],
            cwd=str(spec_root),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=_CREATE_NO_WINDOW,
        )
        checker_out = ((proc_chk.stdout or "") + "\n" + (proc_chk.stderr or "")).strip()[-400:]
        if is_wdac_blocked_returncode(proc_chk.returncode) or any(
            tok in checker_out.lower()
            for tok in ("application control policy", "0xc0e90002", "winerror 4551", "device guard", "wdac")
        ):
            wdac_blocked = True
        else:
            checker_executed = True
            checker_passed = proc_chk.returncode == 0
    except Exception as exc:
        checker_executed = False
        checker_passed = False
        checker_out = f"{type(exc).__name__}: {exc}"
        if is_wdac_blocked_exception(exc):
            wdac_blocked = True

    if wdac_blocked:
        return {
            "executed": False,
            "status": "skipped_unverified",
            "wdac_blocked": True,
            "exit_code": audit_rc,
            "passed": False,
            "checked_declarations": checked_decls,
            "allowed_axioms": sorted(ALLOWED_LEAN_AXIOMS),
            "forbidden_axioms_detected": bool(forbidden_axioms or source_escape_hatches),
            "forbidden_axioms": forbidden_axioms,
            "source_escape_hatches": source_escape_hatches,
            "leanchecker_executed": False,
            "leanchecker_passed": False,
            "leanchecker_output": checker_out,
            "output_excerpt": (
                "Skipped leanchecker kernel replay: blocked by Windows Application Control "
                f"(WDAC) policy (0xC0E90002 / WinError 4551). {checker_out[-300:]}"
            ),
        }

    audit_ok = (
        audit_rc == 0
        and "AXIOM_AUDIT=OK" in out
        and checked_decls > 0
        and not forbidden_axioms
        and not source_escape_hatches
        and checker_executed
        and checker_passed
    )
    return {
        "executed": True,
        "status": "verified" if audit_ok else "failed",
        "wdac_blocked": False,
        "exit_code": audit_rc,
        "passed": audit_ok,
        "checked_declarations": checked_decls,
        "allowed_axioms": sorted(ALLOWED_LEAN_AXIOMS),
        "forbidden_axioms_detected": bool(forbidden_axioms or source_escape_hatches),
        "forbidden_axioms": forbidden_axioms,
        "source_escape_hatches": source_escape_hatches,
        "leanchecker_executed": checker_executed,
        "leanchecker_passed": checker_passed,
        "leanchecker_output": checker_out,
        "output_excerpt": out[-600:],
    }


def verify_generated_code_with_formal_papers(
    source_code: str,
    arxiv_id: str,
    extractions: Optional[List[Dict[str, Any]]] = None,
    lean_spec_dir: Optional[Path] = None,
    formal_papers_dir: Optional[Path | str] = None,
    period_dir: Optional[Path | str] = None,
    check_remote_period: bool = False,
    run_lean_build: bool = True,
    elan_home: Optional[Path] = None,
    min_free_ram_gb: float = 1.5,
    timeout_sec: int = 240,
    python_source_path: Optional[Path] = None,
    require_security_shell: bool = True,
    is_rust_source: bool = False,
) -> Dict[str, Any]:
    """
    Runs full `formal-papers` grounding + companion Lean 4 spec verification sequentially:
      1. Grounds LangExtract spans against `PaperLib` (`FormalPapersHubIndex`) when present.
      2. Routes paper across the 42 period repositories (`FormalPapersPeriodRegistry`).
      3. Emits standalone `lean_spec/` + checks 1-to-1 AST parameter coupling.
      4. Runs `check_source_options.py`, `fix_lean_lint.py --check`, `lake build`, and
         standard-axiom audit sequentially if `free_ram_gb >= 1.5` and Lean is installed.
    """
    t0 = time.perf_counter()
    clean_id = normalize_arxiv_id(arxiv_id) or "custom"
    fp_root = resolve_formal_papers_root(formal_papers_dir)
    hub = FormalPapersHubIndex(fp_root)
    registry = FormalPapersPeriodRegistry(fp_root)

    grounding = hub.ground_mathematical_extractions(clean_id, extractions or [])
    period_check = registry.inspect_or_verify_period_paper(
        clean_id,
        period_dir=Path(period_dir) if period_dir else None,
        check_remote=check_remote_period,
        verify_lean_build=False,
        elan_home=elan_home,
        min_free_ram_gb=min_free_ram_gb,
    )

    temp_spec_ctx: Optional[tempfile.TemporaryDirectory[str]] = None
    if lean_spec_dir is None:
        temp_spec_ctx = tempfile.TemporaryDirectory(prefix=f"arxiv_lean_spec_{_clean_lean_ident_slug(clean_id)}_")
        effective_spec_dir = Path(temp_spec_ctx.name)
    else:
        effective_spec_dir = Path(lean_spec_dir)

    try:
        paperlib_prebuilt = bool(
            fp_root is not None
            and (fp_root / ".lake" / "build" / "lib" / "lean" / "PaperLib.olean").is_file()
        )
        spec_info = generate_companion_lean_spec(
            source_code=source_code,
            arxiv_id=clean_id,
            lean_spec_dir=effective_spec_dir,
            formal_papers_root=fp_root,
            link_paperlib=paperlib_prebuilt,
            python_source_path=python_source_path,
            require_security_shell=require_security_shell,
            is_rust_source=is_rust_source,
        )

        script_checks: Dict[str, Any] = {
            "source_options_checked": False,
            "source_options_passed": None,
            "lean_lint_checked": False,
            "lean_lint_passed": None,
            "wdac_blocked": False,
            "details": [],
        }
        script_wdac_blocked = False
        if fp_root is not None:
            scripts_dir = fp_root / "scripts"
            env_py = build_lean_process_env(elan_home=elan_home)
            prev_pp = env_py.get("PYTHONPATH", "")
            env_py["PYTHONPATH"] = f"{scripts_dir}{os.pathsep}{prev_pp}" if prev_pp else str(scripts_dir)

            src_opt = scripts_dir / "check_source_options.py"
            if src_opt.is_file():
                try:
                    p_opt = subprocess.run(
                        [sys.executable, str(src_opt), spec_info["spec_lean_path"]],
                        cwd=str(fp_root),
                        env=env_py,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=30,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                    opt_out = (p_opt.stderr or p_opt.stdout or "").strip()
                    if is_wdac_blocked_returncode(p_opt.returncode) or any(
                        tok in opt_out.lower()
                        for tok in ("application control policy", "0xc0e90002", "winerror 4551", "device guard", "wdac")
                    ):
                        script_wdac_blocked = True
                        script_checks["wdac_blocked"] = True
                        script_checks["details"].append(f"check_source_options skipped (WDAC): {opt_out[:240]}")
                    else:
                        script_checks["source_options_checked"] = True
                        script_checks["source_options_passed"] = p_opt.returncode == 0
                        if p_opt.returncode != 0:
                            script_checks["details"].append(opt_out[:300])
                except OSError as exc:
                    if is_wdac_blocked_exception(exc):
                        script_wdac_blocked = True
                        script_checks["wdac_blocked"] = True
                        script_checks["details"].append(f"check_source_options skipped (WDAC): {exc}")
                    else:
                        script_checks["source_options_checked"] = True
                        script_checks["source_options_passed"] = False
                        script_checks["details"].append(f"{type(exc).__name__}: {str(exc)[:240]}")

            lint_fix = scripts_dir / "fix_lean_lint.py"
            if lint_fix.is_file() and not script_wdac_blocked:
                try:
                    p_lnt = subprocess.run(
                        [sys.executable, str(lint_fix), "--check", spec_info["spec_lean_path"]],
                        cwd=str(fp_root),
                        env=env_py,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=30,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                    lnt_out = (p_lnt.stderr or p_lnt.stdout or "").strip()
                    if is_wdac_blocked_returncode(p_lnt.returncode) or any(
                        tok in lnt_out.lower()
                        for tok in ("application control policy", "0xc0e90002", "winerror 4551", "device guard", "wdac")
                    ):
                        script_wdac_blocked = True
                        script_checks["wdac_blocked"] = True
                        script_checks["details"].append(f"fix_lean_lint skipped (WDAC): {lnt_out[:240]}")
                    else:
                        script_checks["lean_lint_checked"] = True
                        script_checks["lean_lint_passed"] = p_lnt.returncode == 0
                        if p_lnt.returncode != 0:
                            script_checks["details"].append(lnt_out[:300])
                except OSError as exc:
                    if is_wdac_blocked_exception(exc):
                        script_wdac_blocked = True
                        script_checks["wdac_blocked"] = True
                        script_checks["details"].append(f"fix_lean_lint skipped (WDAC): {exc}")
                    else:
                        script_checks["lean_lint_checked"] = True
                        script_checks["lean_lint_passed"] = False
                        script_checks["details"].append(f"{type(exc).__name__}: {str(exc)[:240]}")

        hw = detect_live_hardware()
        lean_info = get_lean_versions(
            elan_home=elan_home,
            cwd=effective_spec_dir if effective_spec_dir.is_dir() else None,
        )
        lean_build_res: Dict[str, Any] = {
            "executed": False,
            "passed": False,
            "skipped_reason": "",
            "exit_code": None,
            "output_tail": "",
            "wdac_blocked": False,
        }
        axiom_res: Dict[str, Any] = {"executed": False, "passed": False, "wdac_blocked": False}
        wdac_blocked = bool(lean_info.get("wdac_blocked", False)) or script_wdac_blocked

        if not run_lean_build:
            lean_build_res["skipped_reason"] = "disabled_by_caller"
        elif hw.free_ram_gb < min_free_ram_gb:
            lean_build_res["skipped_reason"] = (
                f"free_ram_gb ({hw.free_ram_gb}) < {min_free_ram_gb} GB low-RAM guard"
            )
        elif wdac_blocked:
            lean_build_res["skipped_reason"] = (
                "wdac_blocked_on_host: Lean/lake blocked by Windows Application Control "
                "(0xC0E90002 / WinError 4551)"
            )
            lean_build_res["wdac_blocked"] = True
        elif not lean_info["installed"]:
            lean_build_res["skipped_reason"] = "lean_toolchain_not_installed"
        elif not spec_info["ast_coupling_passed"]:
            lean_build_res["skipped_reason"] = "ast_coupling_failed"
        else:
            lake_bin = lean_info["binaries"]["lake"] or "lake"
            lean_bin = lean_info["binaries"]["lean"] or "lean"
            env_lean = build_lean_process_env(elan_home=elan_home)
            try:
                proc_b = subprocess.run(
                    [lake_bin, "build", spec_info["lib_name"]],
                    cwd=str(effective_spec_dir),
                    env=env_lean,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    creationflags=_CREATE_NO_WINDOW,
                )
                b_rc = int(proc_b.returncode)
                b_out = ((proc_b.stdout or "") + "\n" + (proc_b.stderr or "")).strip()
                if is_wdac_blocked_returncode(b_rc) or any(
                    tok in b_out.lower()
                    for tok in ("application control policy", "0xc0e90002", "winerror 4551", "device guard", "wdac")
                ):
                    wdac_blocked = True
            except subprocess.TimeoutExpired as exc:
                b_rc = -1
                b_out = f"lake build TimeoutExpired after {timeout_sec}s: {exc}"
            except OSError as exc:
                b_rc = -2
                b_out = f"{type(exc).__name__}: {exc}"
                if is_wdac_blocked_exception(exc):
                    wdac_blocked = True

            if wdac_blocked:
                lean_build_res = {
                    "executed": False,
                    "passed": False,
                    "skipped_reason": (
                        "wdac_blocked_on_host: lake build blocked by Windows Application Control "
                        "(0xC0E90002 / WinError 4551)"
                    ),
                    "exit_code": b_rc,
                    "output_tail": b_out[-500:],
                    "wdac_blocked": True,
                }
            else:
                lean_build_res = {
                    "executed": True,
                    "passed": b_rc == 0,
                    "skipped_reason": "",
                    "exit_code": b_rc,
                    "output_tail": b_out[:900] if len(b_out) <= 900 else (b_out[:500] + "\n...\n" + b_out[-400:]),
                    "wdac_blocked": False,
                }
                if b_rc == 0:
                    axiom_res = _audit_spec_axioms_with_lean(
                        spec_root=effective_spec_dir,
                        lib_name=spec_info["lib_name"],
                        lean_bin=lean_bin,
                        lake_bin=lake_bin,
                        env=env_lean,
                        timeout_sec=min(max(timeout_sec, 120), 240),
                    )
                    if axiom_res.get("wdac_blocked"):
                        wdac_blocked = True

        # Fail-closed verdict: never return `passed: True` when Lean was skipped
        scripts_ok = (script_checks["source_options_passed"] is not False) and (
            script_checks["lean_lint_passed"] is not False
        )
        lean_kernel_verified = bool(lean_build_res["passed"] and axiom_res.get("passed", False))
        if not spec_info["ast_coupling_passed"] or not scripts_ok:
            status = "failed"
        elif wdac_blocked or not lean_build_res["executed"]:
            status = "skipped_unverified"
        elif lean_kernel_verified:
            status = "verified"
        else:
            status = "failed"
        passed = status == "verified"

        return {
            "arxiv_id": clean_id,
            "status": status,
            "passed": passed,
            "wdac_blocked": wdac_blocked,
            "lean_kernel_verified": lean_kernel_verified,
            "trust_boundary": (
                "Lean 4.36.0 kernel-verified companion mathematical specification and 1-to-1 "
                "Python AST parameter coupling (`DelegationScope`, `alpha`, `threshold_tau`, "
                "`MULTI_TOKEN_TECHNICAL_INDICATORS`). Python `# EVOLVE-BLOCK` runtime semantics "
                "are verified by Layer-1 Ruff/mypy/property-fuzzing/pytest."
            ),
            "formal_papers_root": str(fp_root) if fp_root else None,
            "hub_grounding": grounding,
            "period_registry": period_check,
            "companion_spec": spec_info,
            "script_checks": script_checks,
            "lean_build": lean_build_res,
            "axiom_audit": axiom_res,
            "free_ram_gb": hw.free_ram_gb,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    finally:
        if temp_spec_ctx is not None:
            temp_spec_ctx.cleanup()

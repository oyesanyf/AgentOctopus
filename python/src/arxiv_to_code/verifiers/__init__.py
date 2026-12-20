"""Multi-ecosystem formal verification backends for ArXiv-to-Code."""

from .dafny_verifier import synthesize_dafny_spec, verify_with_dafny
from .fstar_lowstar_verifier import synthesize_fstar_spec, verify_with_fstar
from .isabelle_afp_verifier import synthesize_isabelle_session, verify_with_isabelle
from .lean_ecosystem_verifier import verify_with_lean_ecosystem
from .rocq_mathcomp_verifier import synthesize_rocq_mathcomp_project, verify_with_rocq
from .rust_engine_bridge import (
    detect_rust_verifier_engine,
    locate_rust_verifier_engine_crate,
    run_rust_verifier_engine_status,
    run_rust_verifier_engine_verify,
)
from .rust_formal_verifiers import (
    synthesize_kani_rust_harness,
    synthesize_pure_rust_defense_kernel,
    synthesize_verus_rust_spec,
    verify_with_aeneas,
    verify_with_kani,
    verify_with_verus,
)

__all__ = [
    "detect_rust_verifier_engine",
    "locate_rust_verifier_engine_crate",
    "run_rust_verifier_engine_status",
    "run_rust_verifier_engine_verify",
    "synthesize_dafny_spec",
    "synthesize_fstar_spec",
    "synthesize_isabelle_session",
    "synthesize_kani_rust_harness",
    "synthesize_pure_rust_defense_kernel",
    "synthesize_rocq_mathcomp_project",
    "synthesize_verus_rust_spec",
    "verify_with_aeneas",
    "verify_with_dafny",
    "verify_with_fstar",
    "verify_with_isabelle",
    "verify_with_kani",
    "verify_with_lean_ecosystem",
    "verify_with_rocq",
    "verify_with_verus",
]

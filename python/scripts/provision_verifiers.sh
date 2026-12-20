#!/usr/bin/env bash
# Provisions all 8 formal verification ecosystems and optionally builds the pure-Rust
# multi-prover verification engine (`rust/arxiv-verifier-engine`) into user-local cache.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKENDS="all"
SKIP_DOCKER="0"
FORCE_REBUILD="0"
BUILD_RUST="0"
EMIT_SUITES="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --backends) BACKENDS="$2"; shift 2 ;;
    --skip-docker) SKIP_DOCKER="1"; shift ;;
    --force-rebuild-docker) FORCE_REBUILD="1"; shift ;;
    --build-rust-engine) BUILD_RUST="1"; shift ;;
    --emit-formal-suites) EMIT_SUITES="1"; shift ;;
    -h|--help)
      echo "Usage: $0 [--backends csv|all] [--skip-docker] [--force-rebuild-docker] [--build-rust-engine] [--emit-formal-suites]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

cd "${REPO_ROOT}"
export PYTHONPATH="${REPO_ROOT}/src:${PYTHONPATH:-}"

if [[ "${SKIP_DOCKER}" == "1" ]]; then
  python3 -c 'import json, sys; from arxiv_to_code.verifier_provisioner import provision_verifiers; print(json.dumps(provision_verifiers(backends=sys.argv[1], build_docker=False), indent=2))' "${BACKENDS}"
elif [[ "${FORCE_REBUILD}" == "1" ]]; then
  python3 -c 'import json, sys; from arxiv_to_code.verifier_provisioner import provision_verifiers; print(json.dumps(provision_verifiers(backends=sys.argv[1], build_docker=True, force_rebuild_docker=True), indent=2))' "${BACKENDS}"
else
  python3 arixv_to_code.py --provision-verifiers --formal-backends "${BACKENDS}"
fi

if [[ "${BUILD_RUST}" == "1" ]] && [[ -f "${REPO_ROOT}/rust/arxiv-verifier-engine/Cargo.toml" ]]; then
  cargo build --release --manifest-path "${REPO_ROOT}/rust/arxiv-verifier-engine/Cargo.toml"
fi

if [[ "${EMIT_SUITES}" == "1" ]] && [[ -x "${REPO_ROOT}/rust/arxiv-verifier-engine/target/release/arxiv-verifier-engine" ]]; then
  "${REPO_ROOT}/rust/arxiv-verifier-engine/target/release/arxiv-verifier-engine" \
    emit-suites --output-dir "${REPO_ROOT}/formal" --arxiv-id 2608.15888
fi

python3 arixv_to_code.py --verifier-status

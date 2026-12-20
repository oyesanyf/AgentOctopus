#!/usr/bin/env bash
# Idempotent Linux/macOS counterpart to scripts/provision_formal_verifiers.ps1.
# Verifies and optionally provisions Tier 1 native and Tier 2 Docker/native
# formal verification toolchains without mutating global/user shell profiles.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TIER="all"
CHECK_ONLY=0
INCLUDE_DOCKER_BUILD=0
PULL_DOCKER=0
REBUILD_DOCKER=0
STATUS_OUT="logs/verifier_toolchain_status.json"
PROBE_TIMEOUT=20

usage() {
    cat <<'EOF'
Usage: provision_formal_verifiers.sh [OPTIONS]
  --tier native|docker|all   Select verifier tier (default: all)
  --check-only               Probe only; do not download, install, pull, or build
  --include-docker-build     Build missing Docker verifier targets when not --check-only
  --pull-docker              Pull missing Docker verifier images when not --check-only
  --rebuild-docker           Force rebuild of Docker verifier targets
  --status-out PATH          Output JSON path (default: logs/verifier_toolchain_status.json)
  --probe-timeout SECS       Per-probe timeout seconds (default: 20)
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tier)
            TIER="${2:-}"
            shift 2
            ;;
        --check-only)
            CHECK_ONLY=1
            shift
            ;;
        --include-docker-build)
            INCLUDE_DOCKER_BUILD=1
            shift
            ;;
        --pull-docker)
            PULL_DOCKER=1
            shift
            ;;
        --rebuild-docker)
            REBUILD_DOCKER=1
            shift
            ;;
        --status-out)
            STATUS_OUT="${2:-}"
            shift 2
            ;;
        --probe-timeout)
            PROBE_TIMEOUT="${2:-20}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "${TIER}" in
    native|docker|all) ;;
    *)
        echo "Invalid --tier '${TIER}'. Expected native|docker|all." >&2
        exit 2
        ;;
esac

UNAME_S="$(uname -s)"
case "${UNAME_S}" in
    Linux)  HOST_OS="linux" ;;
    Darwin) HOST_OS="macos" ;;
    *)      HOST_OS="$(printf '%s' "${UNAME_S}" | tr '[:upper:]' '[:lower:]')" ;;
esac

UNAME_M="$(uname -m)"
XDG_DATA="${XDG_DATA_HOME:-${HOME}/.local/share}"
VERIFIERS_ROOT="${XDG_DATA}/agent-octopus/verifiers"
ELAN_BIN="${HOME}/.elan/bin"
DOTNET_TOOLS="${HOME}/.dotnet/tools"

PINNED_LEAN_TOOLCHAIN="leanprover/lean4:v4.36.0"
PINNED_DAFNY_VERSION="4.11.0"
PINNED_Z3_VERSION="5.5.0"
PINNED_VERUS_VERSION="0.2026.12.13.c2ee748"
PINNED_FSTAR_TAG="v2026.12.06"

sha256_file() {
    local f="$1"
    if [[ ! -f "${f}" ]]; then
        return 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${f}" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${f}" | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "${f}" | awk '{print tolower($NF)}'
    else
        return 1
    fi
}

run_bounded() {
    local secs="$1"
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout --kill-after=5s "${secs}" "$@"
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout --kill-after=5s "${secs}" "$@"
    else
        "$@"
    fi
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/}"
    s="${s//$'\t'/\\t}"
    printf '%s' "${s}"
}

json_str_or_null() {
    local v="$1"
    if [[ -z "${v}" ]]; then
        printf 'null'
    else
        printf '"%s"' "$(json_escape "${v}")"
    fi
}

PROVER_JSON_ENTRIES=()

add_prover_json() {
    local id="$1"
    local tier_name="$2"
    local provisioned="$3"
    local path_val="$4"
    local ver_val="$5"
    local sha_val="$6"
    local probe_ok="$7"
    local probe_detail="$8"
    local docker_image="$9"

    local entry
    entry="$(printf '    "%s": {\n      "tier": "%s",\n      "provisioned": %s,\n      "path": %s,\n      "version": %s,\n      "sha256": %s,\n      "probe_ok": %s,\n      "probe_detail": %s,\n      "docker_image": %s\n    }' \
        "$(json_escape "${id}")" \
        "$(json_escape "${tier_name}")" \
        "${provisioned}" \
        "$(json_str_or_null "${path_val}")" \
        "$(json_str_or_null "${ver_val}")" \
        "$(json_str_or_null "${sha_val}")" \
        "${probe_ok}" \
        "$(json_str_or_null "${probe_detail}")" \
        "$(json_str_or_null "${docker_image}")")"
    PROVER_JSON_ENTRIES+=("${entry}")
}

find_first_file() {
    local root="$1"
    local name="$2"
    if [[ -d "${root}" ]]; then
        find "${root}" -type f -name "${name}" 2>/dev/null | sort -r | head -n 1
    fi
}

Z3_BIN=""

probe_or_provision_z3() {
    local z3_root="${VERIFIERS_ROOT}/z3"
    local z3_bin=""
    z3_bin="$(find_first_file "${z3_root}" "z3")"
    if [[ -z "${z3_bin}" ]] && command -v z3 >/dev/null 2>&1; then
        z3_bin="$(command -v z3)"
    fi

    if [[ -z "${z3_bin}" && "${CHECK_ONLY}" -eq 0 ]]; then
        local url=""
        if [[ "${HOST_OS}" == "linux" && "${UNAME_M}" == "x86_64" ]]; then
            url="https://github.com/Z3Prover/z3/releases/download/z3-${PINNED_Z3_VERSION}/z3-${PINNED_Z3_VERSION}-x64-glibc-2.43.zip"
        elif [[ "${HOST_OS}" == "linux" && ( "${UNAME_M}" == "aarch64" || "${UNAME_M}" == "arm64" ) ]]; then
            url="https://github.com/Z3Prover/z3/releases/download/z3-${PINNED_Z3_VERSION}/z3-${PINNED_Z3_VERSION}-arm64-glibc-2.38.zip"
        elif [[ "${HOST_OS}" == "macos" && "${UNAME_M}" == "arm64" ]]; then
            url="https://github.com/Z3Prover/z3/releases/download/z3-${PINNED_Z3_VERSION}/z3-${PINNED_Z3_VERSION}-arm64-osx-13.3.zip"
        elif [[ "${HOST_OS}" == "macos" && "${UNAME_M}" == "x86_64" ]]; then
            url="https://github.com/Z3Prover/z3/releases/download/z3-${PINNED_Z3_VERSION}/z3-${PINNED_Z3_VERSION}-x64-osx-13.3.zip"
        fi
        if [[ -n "${url}" ]] && command -v curl >/dev/null 2>&1 && command -v unzip >/dev/null 2>&1; then
            mkdir -p "${z3_root}"
            local tmp_zip
            tmp_zip="$(mktemp)"
            if curl -fsSL "${url}" -o "${tmp_zip}" && unzip -oq "${tmp_zip}" -d "${z3_root}"; then
                z3_bin="$(find_first_file "${z3_root}" "z3")"
                if [[ -n "${z3_bin}" ]]; then chmod +x "${z3_bin}"; fi
            fi
            rm -f "${tmp_zip}"
        fi
    fi

    if [[ -z "${z3_bin}" || ! -x "${z3_bin}" ]]; then
        add_prover_json "z3" "native" "false" "" "" "" "false" "z3 binary not found under ${z3_root} or PATH" ""
        return
    fi

    Z3_BIN="${z3_bin}"
    local sha
    sha="$(sha256_file "${z3_bin}" || true)"
    local ver=""
    if ver="$(run_bounded "${PROBE_TIMEOUT}" "${z3_bin}" --version 2>/dev/null | head -n 1)"; then
        add_prover_json "z3" "native" "true" "${z3_bin}" "${ver}" "${sha}" "true" "z3 --version succeeded" ""
    else
        add_prover_json "z3" "native" "true" "${z3_bin}" "" "${sha}" "false" "z3 --version failed" ""
    fi
}

probe_or_provision_lean4() {
    local lean_bin="${ELAN_BIN}/lean"
    local lake_bin="${ELAN_BIN}/lake"
    local checker_bin="${ELAN_BIN}/leanchecker"

    if [[ ! -x "${lean_bin}" ]] && command -v lean >/dev/null 2>&1; then
        lean_bin="$(command -v lean)"
        lake_bin="$(command -v lake || true)"
        checker_bin="$(command -v leanchecker || true)"
    fi

    if [[ ! -x "${lean_bin}" && "${CHECK_ONLY}" -eq 0 ]]; then
        if command -v curl >/dev/null 2>&1; then
            local tmp_sh
            tmp_sh="$(mktemp)"
            if curl -fsSL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -o "${tmp_sh}"; then
                sh "${tmp_sh}" -y --no-modify-path --default-toolchain "${PINNED_LEAN_TOOLCHAIN}" >/dev/null 2>&1 || true
            fi
            rm -f "${tmp_sh}"
            lean_bin="${ELAN_BIN}/lean"
            lake_bin="${ELAN_BIN}/lake"
            checker_bin="${ELAN_BIN}/leanchecker"
        fi
    fi

    if [[ ! -x "${lean_bin}" ]]; then
        add_prover_json "lean4" "native" "false" "" "" "" "false" "lean binary not found at ${ELAN_BIN}/lean or PATH" ""
        return
    fi

    local sha lean_ver="" lake_ver="" lean_ok=0 lake_ok=0 checker_ok=0
    sha="$(sha256_file "${lean_bin}" || true)"
    if lean_ver="$(run_bounded "${PROBE_TIMEOUT}" "${lean_bin}" --version 2>/dev/null | head -n 1)" && [[ -n "${lean_ver}" ]]; then
        lean_ok=1
    fi
    if [[ -n "${lake_bin}" && -x "${lake_bin}" ]] && lake_ver="$(run_bounded "${PROBE_TIMEOUT}" "${lake_bin}" --version 2>/dev/null | head -n 1)" && [[ -n "${lake_ver}" ]]; then
        lake_ok=1
    fi
    if [[ -n "${checker_bin}" && -x "${checker_bin}" ]]; then
        checker_ok=1
    fi

    local ok_bool="false"
    if [[ "${lean_ok}" -eq 1 && "${lake_ok}" -eq 1 && "${checker_ok}" -eq 1 ]]; then
        ok_bool="true"
    fi
    local detail="lean_ok=${lean_ok}; lake_ok=${lake_ok}; leanchecker_present=${checker_ok}"
    add_prover_json "lean4" "native" "true" "${lean_bin}" "${lean_ver}" "${sha}" "${ok_bool}" "${detail}" ""
}

probe_bend2() {
    local -a paths=(
        "bend/LAWS.bend"
        "bend/Containment.bend"
        "bend/PROOF.bend"
        "bend/dist/containment.c"
        "bend/dist/containment.mjs"
        "bend/dist/PROOF.bendtt"
    )
    local -a expected=(
        "6bfef34b3dbe23a1e3a86e48417d9380baa69750638c9e6e74003faff3fb75aa"
        "2999659f02b079bec353cd246f5563c58c4cc72e793951924a2074026ade5145"
        "7db2ff967f29649e66db25e39f139289212dfe26ec86d497305e78b5cdd6c567"
        "78311580bd8dace491ca5d547a5289847888ed0beeb854c5ee30a2a9124733c0"
        "2825319d92a113fbc07dc281fd76509913269821ba9c509a0618faa1eada31d6"
        "d4e81b68378bb9781fd0ee9653786c5d4eca3608d79399bfe43651c992a61161"
    )

    local verified=0
    local mismatches=""
    local i
    for i in "${!paths[@]}"; do
        local full="${REPO_ROOT}/${paths[$i]}"
        if [[ ! -f "${full}" ]]; then
            mismatches+="${paths[$i]}(missing) "
        else
            local h
            h="$(sha256_file "${full}" || true)"
            if [[ "${h}" == "${expected[$i]}" ]]; then
                verified=$((verified + 1))
            else
                mismatches+="${paths[$i]}(sha256_mismatch) "
            fi
        fi
    done

    local bend_bin=""
    if [[ -x "${VERIFIERS_ROOT}/bend/bend" ]]; then
        bend_bin="${VERIFIERS_ROOT}/bend/bend"
    elif [[ -x "${HOME}/.cargo/bin/bend" ]]; then
        bend_bin="${HOME}/.cargo/bin/bend"
    elif command -v bend >/dev/null 2>&1; then
        bend_bin="$(command -v bend)"
    fi

    local proof_bend="${REPO_ROOT}/bend/PROOF.bend"
    if [[ -n "${bend_bin}" ]]; then
        local sha ver="" cli_ok=0
        sha="$(sha256_file "${bend_bin}" || true)"
        if ver="$(run_bounded "${PROBE_TIMEOUT}" "${bend_bin}" --version 2>/dev/null | head -n 1)"; then
            cli_ok=1
        fi
        if [[ "${verified}" -eq 6 && "${cli_ok}" -eq 1 ]]; then
            add_prover_json "bend2" "native" "true" "${bend_bin}" "${ver:-bend CLI}" "${sha}" "true" "bend CLI probed & 6/6 bend/ manifest files verified" ""
        else
            add_prover_json "bend2" "native" "false" "${bend_bin}" "${ver}" "${sha}" "false" "bend CLI ok=${cli_ok}; manifest=${verified}/6 ${mismatches}" ""
        fi
        return
    fi

    local psha=""
    psha="$(sha256_file "${proof_bend}" || true)"
    if [[ "${verified}" -eq 6 ]]; then
        add_prover_json "bend2" "native" "true" "${proof_bend}" "bend2-manifest (6/6 artifacts verified)" "${psha}" "true" "6/6 bend/ manifest files match pinned SHA-256; bend CLI not installed (in-process Rust gate active)" ""
    else
        add_prover_json "bend2" "native" "false" "${proof_bend}" "" "${psha}" "false" "bend/ manifest verification failed: ${mismatches}" ""
    fi
}

probe_or_provision_dafny() {
    local dafny_bin=""
    if [[ -x "${DOTNET_TOOLS}/dafny" ]]; then
        dafny_bin="${DOTNET_TOOLS}/dafny"
    elif [[ -x "${VERIFIERS_ROOT}/dafny/dafny" ]]; then
        dafny_bin="${VERIFIERS_ROOT}/dafny/dafny"
    elif command -v dafny >/dev/null 2>&1; then
        dafny_bin="$(command -v dafny)"
    fi

    if [[ -z "${dafny_bin}" && "${CHECK_ONLY}" -eq 0 ]] && command -v dotnet >/dev/null 2>&1; then
        dotnet tool install --global dafny --version "${PINNED_DAFNY_VERSION}" >/dev/null 2>&1 || true
        if [[ -x "${DOTNET_TOOLS}/dafny" ]]; then
            dafny_bin="${DOTNET_TOOLS}/dafny"
        fi
    fi

    if [[ -z "${dafny_bin}" || ! -x "${dafny_bin}" ]]; then
        add_prover_json "dafny" "native" "false" "" "" "" "false" "dafny binary not found" ""
        return
    fi

    local sha ver=""
    sha="$(sha256_file "${dafny_bin}" || true)"
    local proc_path="${PATH}"
    if [[ -n "${Z3_BIN}" ]]; then
        proc_path="$(dirname "${Z3_BIN}"):${PATH}"
    fi
    if ver="$(PATH="${proc_path}" run_bounded "${PROBE_TIMEOUT}" "${dafny_bin}" --version 2>/dev/null | head -n 1)" && [[ -n "${ver}" ]]; then
        add_prover_json "dafny" "native" "true" "${dafny_bin}" "${ver}" "${sha}" "true" "dafny --version succeeded" ""
    else
        add_prover_json "dafny" "native" "true" "${dafny_bin}" "" "${sha}" "false" "dafny --version failed" ""
    fi
}

probe_or_provision_verus() {
    local verus_root="${VERIFIERS_ROOT}/verus"
    local verus_bin=""
    verus_bin="$(find_first_file "${verus_root}" "verus")"
    if [[ -z "${verus_bin}" ]] && command -v verus >/dev/null 2>&1; then
        verus_bin="$(command -v verus)"
    fi

    if [[ -z "${verus_bin}" && "${CHECK_ONLY}" -eq 0 ]]; then
        local url=""
        if [[ "${HOST_OS}" == "linux" && "${UNAME_M}" == "x86_64" ]]; then
            url="https://github.com/verus-lang/verus/releases/download/release/rolling/${PINNED_VERUS_VERSION}/verus-${PINNED_VERUS_VERSION}-x86-linux.zip"
        elif [[ "${HOST_OS}" == "macos" && "${UNAME_M}" == "arm64" ]]; then
            url="https://github.com/verus-lang/verus/releases/download/release/rolling/${PINNED_VERUS_VERSION}/verus-${PINNED_VERUS_VERSION}-arm64-macos.zip"
        fi
        if [[ -n "${url}" ]] && command -v curl >/dev/null 2>&1 && command -v unzip >/dev/null 2>&1; then
            mkdir -p "${verus_root}"
            local tmp_zip
            tmp_zip="$(mktemp)"
            if curl -fsSL "${url}" -o "${tmp_zip}" && unzip -oq "${tmp_zip}" -d "${verus_root}"; then
                verus_bin="$(find_first_file "${verus_root}" "verus")"
                if [[ -n "${verus_bin}" ]]; then chmod +x "${verus_bin}"; fi
            fi
            rm -f "${tmp_zip}"
        fi
    fi

    if [[ -z "${verus_bin}" || ! -x "${verus_bin}" ]]; then
        add_prover_json "verus" "native" "false" "" "" "" "false" "verus binary not found under ${verus_root} or PATH" ""
        return
    fi

    local sha sibling_z3 eff_z3="" ver=""
    sha="$(sha256_file "${verus_bin}" || true)"
    # Verus requires its bundled Z3 version (e.g. 4.16.0) alongside the verus binary; prefer sibling z3 over standalone Z3.
    sibling_z3="$(dirname "${verus_bin}")/z3"
    if [[ -x "${sibling_z3}" ]]; then
        eff_z3="${sibling_z3}"
    elif [[ -n "${Z3_BIN}" ]]; then
        eff_z3="${Z3_BIN}"
    fi

    local out=""
    if [[ -n "${eff_z3}" ]]; then
        out="$(VERUS_Z3_PATH="${eff_z3}" run_bounded "${PROBE_TIMEOUT}" "${verus_bin}" --version 2>/dev/null || true)"
    else
        out="$(run_bounded "${PROBE_TIMEOUT}" "${verus_bin}" --version 2>/dev/null || true)"
    fi
    ver="$(printf '%s\n' "${out}" | awk -F': ' '/^Version:/ {print "Verus " $2; exit}')"
    if [[ -z "${ver}" ]]; then
        ver="$(printf '%s\n' "${out}" | awk 'NF {print; exit}')"
    fi

    if [[ -n "${ver}" ]]; then
        add_prover_json "verus" "native" "true" "${verus_bin}" "${ver}" "${sha}" "true" "verus --version succeeded" ""
    else
        add_prover_json "verus" "native" "true" "${verus_bin}" "" "${sha}" "false" "verus --version failed" ""
    fi
}

probe_or_provision_fstar() {
    local fstar_root="${VERIFIERS_ROOT}/fstar"
    local fstar_bin=""
    fstar_bin="$(find_first_file "${fstar_root}" "fstar.exe")"
    if [[ -z "${fstar_bin}" ]]; then
        fstar_bin="$(find_first_file "${fstar_root}" "fstar")"
    fi
    if [[ -z "${fstar_bin}" ]] && command -v fstar.exe >/dev/null 2>&1; then
        fstar_bin="$(command -v fstar.exe)"
    elif [[ -z "${fstar_bin}" ]] && command -v fstar >/dev/null 2>&1; then
        fstar_bin="$(command -v fstar)"
    fi

    if [[ -z "${fstar_bin}" && "${CHECK_ONLY}" -eq 0 ]]; then
        local url=""
        if [[ "${HOST_OS}" == "linux" && "${UNAME_M}" == "x86_64" ]]; then
            url="https://github.com/FStarLang/FStar/releases/download/${PINNED_FSTAR_TAG}/fstar-${PINNED_FSTAR_TAG}-Linux-x86_64.tar.gz"
        elif [[ "${HOST_OS}" == "macos" && "${UNAME_M}" == "arm64" ]]; then
            url="https://github.com/FStarLang/FStar/releases/download/${PINNED_FSTAR_TAG}/fstar-${PINNED_FSTAR_TAG}-Darwin-arm64.tar.gz"
        fi
        if [[ -n "${url}" ]] && command -v curl >/dev/null 2>&1; then
            mkdir -p "${fstar_root}"
            local tmp_tgz
            tmp_tgz="$(mktemp)"
            if curl -fsSL "${url}" -o "${tmp_tgz}" && tar -xzf "${tmp_tgz}" -C "${fstar_root}"; then
                fstar_bin="$(find_first_file "${fstar_root}" "fstar.exe")"
                if [[ -z "${fstar_bin}" ]]; then fstar_bin="$(find_first_file "${fstar_root}" "fstar")"; fi
            fi
            rm -f "${tmp_tgz}"
        fi
    fi

    if [[ -z "${fstar_bin}" || ! -x "${fstar_bin}" ]]; then
        add_prover_json "fstar" "native" "false" "" "" "" "false" "fstar binary not found under ${fstar_root} or PATH" ""
        return
    fi

    local sha ver="" proc_path="${PATH}"
    sha="$(sha256_file "${fstar_bin}" || true)"
    if [[ -n "${Z3_BIN}" ]]; then
        proc_path="$(dirname "${Z3_BIN}"):${PATH}"
    fi
    if ver="$(PATH="${proc_path}" run_bounded "${PROBE_TIMEOUT}" "${fstar_bin}" --version 2>/dev/null | head -n 1)" && [[ -n "${ver}" ]]; then
        add_prover_json "fstar" "native" "true" "${fstar_bin}" "${ver}" "${sha}" "true" "fstar --version succeeded" ""
    else
        add_prover_json "fstar" "native" "true" "${fstar_bin}" "" "${sha}" "false" "fstar --version failed" ""
    fi
}

probe_or_provision_tier2_prover() {
    local id="$1"
    local native_cmd="$2"
    local native_probe="$3"
    local target_stage="$4"
    local image_name="$5"
    local fallback_csv="$6"
    local docker_probe_cmd="$7"
    local docker_ready="$8"

    if [[ -n "${native_cmd}" ]] && command -v "${native_cmd}" >/dev/null 2>&1; then
        local bin_path sha ver=""
        bin_path="$(command -v "${native_cmd}")"
        sha="$(sha256_file "${bin_path}" || true)"
        if ver="$(run_bounded "${PROBE_TIMEOUT}" bash -c "${native_probe}" 2>/dev/null | head -n 1)" && [[ -n "${ver}" ]]; then
            add_prover_json "${id}" "native" "true" "${bin_path}" "${ver}" "${sha}" "true" "native ${native_cmd} probe succeeded" ""
            return
        fi
    fi

    if [[ "${docker_ready}" -ne 1 ]]; then
        add_prover_json "${id}" "docker" "false" "" "" "" "false" "Docker daemon unavailable and native ${native_cmd} not installed" "${image_name}"
        return
    fi

    local active_image="${image_name}"
    local raw_id=""
    raw_id="$(docker image inspect "${image_name}" --format '{{.Id}}' 2>/dev/null || true)"

    if [[ -z "${raw_id}" && "${REBUILD_DOCKER}" -eq 0 && -n "${fallback_csv}" ]]; then
        local IFS=','
        for fb in ${fallback_csv}; do
            local fb_id=""
            fb_id="$(docker image inspect "${fb}" --format '{{.Id}}' 2>/dev/null || true)"
            if [[ -n "${fb_id}" ]]; then
                if [[ "${CHECK_ONLY}" -eq 0 ]] && docker tag "${fb}" "${image_name}" >/dev/null 2>&1; then
                    raw_id="$(docker image inspect "${image_name}" --format '{{.Id}}' 2>/dev/null || true)"
                    active_image="${image_name}"
                else
                    raw_id="${fb_id}"
                    active_image="${fb}"
                fi
                break
            fi
        done
    fi

    if [[ ( -z "${raw_id}" || "${REBUILD_DOCKER}" -eq 1 ) && "${CHECK_ONLY}" -eq 0 ]]; then
        if [[ "${PULL_DOCKER}" -eq 1 && "${REBUILD_DOCKER}" -eq 0 ]]; then
            docker pull "${image_name}" >/dev/null 2>&1 || true
            raw_id="$(docker image inspect "${image_name}" --format '{{.Id}}' 2>/dev/null || true)"
            active_image="${image_name}"
        fi
        if [[ ( -z "${raw_id}" || "${REBUILD_DOCKER}" -eq 1 ) && ( "${INCLUDE_DOCKER_BUILD}" -eq 1 || "${REBUILD_DOCKER}" -eq 1 || ( "${TIER}" == "docker" && "${PULL_DOCKER}" -eq 0 ) ) ]]; then
            local df="${REPO_ROOT}/docker/Dockerfile.formal-verifiers"
            if [[ -f "${df}" ]]; then
                docker build --target "${target_stage}" -f "${df}" -t "${image_name}" "${REPO_ROOT}/docker"
                raw_id="$(docker image inspect "${image_name}" --format '{{.Id}}' 2>/dev/null || true)"
                active_image="${image_name}"
            fi
        fi
    fi

    if [[ -z "${raw_id}" ]]; then
        add_prover_json "${id}" "docker" "false" "" "" "" "false" "Docker image ${image_name} not present locally" "${image_name}"
        return
    fi

    local sha="${raw_id#sha256:}"
    local ver=""
    if ver="$(run_bounded "$((PROBE_TIMEOUT > 45 ? PROBE_TIMEOUT : 45))" docker run --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges "${active_image}" sh -c "${docker_probe_cmd}" 2>/dev/null | head -n 2 | paste -sd '; ' -)" && [[ -n "${ver}" ]]; then
        add_prover_json "${id}" "docker" "true" "docker://${active_image}" "${ver}" "${sha}" "true" "Hardened docker run probe succeeded" "${active_image}"
    else
        add_prover_json "${id}" "docker" "true" "docker://${active_image}" "${ver}" "${sha}" "false" "Hardened docker run probe failed" "${active_image}"
    fi
}

if [[ "${TIER}" == "native" || "${TIER}" == "all" ]]; then
    probe_or_provision_z3
    probe_or_provision_lean4
    probe_bend2
    probe_or_provision_dafny
    probe_or_provision_verus
    probe_or_provision_fstar
fi

if [[ "${TIER}" == "docker" || "${TIER}" == "all" ]]; then
    DOCKER_READY=0
    if command -v docker >/dev/null 2>&1 && docker info --format '{{.ServerVersion}}' >/dev/null 2>&1; then
        DOCKER_READY=1
    fi
    probe_or_provision_tier2_prover "kani" "kani" "kani --version && cargo kani --version" "kani" "agentoctopus/verifier-kani:latest" "rfchunt-kani:latest,arxiv-to-code-verifiers:rust-lean" "kani --version && cargo kani --version" "${DOCKER_READY}"
    probe_or_provision_tier2_prover "aeneas" "aeneas" "(charon --version 2>/dev/null || charon version) && (aeneas -version 2>/dev/null || aeneas --version)" "aeneas" "agentoctopus/verifier-aeneas:latest" "arxiv-to-code-verifiers:rust-lean" "(charon --version 2>/dev/null || charon version) && (aeneas -version 2>/dev/null || aeneas --version)" "${DOCKER_READY}"
    probe_or_provision_tier2_prover "rocq" "rocq" "(rocq -v 2>/dev/null || coqc --version) && dune --version" "rocq" "agentoctopus/verifier-rocq:latest" "arxiv-to-code-verifiers:rocq" "(rocq -v 2>/dev/null || coqc --version) && dune --version" "${DOCKER_READY}"
    probe_or_provision_tier2_prover "isabelle" "isabelle" "isabelle version" "isabelle" "agentoctopus/verifier-isabelle:latest" "arxiv-to-code-verifiers:isabelle" "isabelle version" "${DOCKER_READY}"
fi

if [[ "${STATUS_OUT}" != /* ]]; then
    STATUS_OUT="${REPO_ROOT}/${STATUS_OUT}"
fi
mkdir -p "$(dirname "${STATUS_OUT}")"

NOW_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
{
    printf '{\n'
    printf '  "schema_version": "1.0",\n'
    printf '  "generated_at_utc": "%s",\n' "${NOW_UTC}"
    printf '  "host_os": "%s",\n' "$(json_escape "${HOST_OS}")"
    printf '  "tier_requested": "%s",\n' "$(json_escape "${TIER}")"
    printf '  "provers": {\n'
    local_count=${#PROVER_JSON_ENTRIES[@]}
    for idx in "${!PROVER_JSON_ENTRIES[@]}"; do
        if [[ "${idx}" -lt $((local_count - 1)) ]]; then
            printf '%s,\n' "${PROVER_JSON_ENTRIES[$idx]}"
        else
            printf '%s\n' "${PROVER_JSON_ENTRIES[$idx]}"
        fi
    done
    printf '  }\n'
    printf '}\n'
} > "${STATUS_OUT}"

echo "[provision] Wrote toolchain status manifest: ${STATUS_OUT}"

#!/usr/bin/env bash
set -euo pipefail

# AgentOctopus macOS Packaging Script (.pkg & .tar.gz)
# Supports Universal (arm64 + x86_64 via lipo) or single-architecture bundles. Zero-Touch PATH.

BIN_DIR="${1:-target/universal-release}"
VERSION="${2:-0.2.0}"
INPUT_ARCH="${3:-universal}"
DIST_DIR="${4:-deploy/macos}"
PACKAGE_NAME="agent-octopus"

VERSION="${VERSION#v}"

case "$INPUT_ARCH" in
    aarch64|arm64) MACOS_ARCH="arm64" ;;
    x86_64|amd64)  MACOS_ARCH="x86_64" ;;
    *)             MACOS_ARCH="universal" ;;
esac

BIN_DIR="$(cd "${BIN_DIR}" && pwd)"
mkdir -p "${DIST_DIR}"
DIST_DIR="$(cd "${DIST_DIR}" && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

REQUIRED_BINS=(
    "agent_octopus"
    "octopus"
    "start"
    "octopus-sentinel"
    "octopus-supervisor"
    "octopus-worker"
)
OPTIONAL_BINS=(
    "octopus-r8-calibrate"
    "octopus-formal-verifier"
)

ACTIVE_BINS=()
for b in "${REQUIRED_BINS[@]}"; do
    if [ ! -f "${BIN_DIR}/${b}" ]; then
        echo "[-] Missing required macOS binary: ${BIN_DIR}/${b}" >&2
        exit 1
    fi
    ACTIVE_BINS+=("${b}")
done
for b in "${OPTIONAL_BINS[@]}"; do
    if [ -f "${BIN_DIR}/${b}" ]; then
        ACTIVE_BINS+=("${b}")
    else
        echo "[*] Optional macOS binary not found in ${BIN_DIR} (skipping): ${b}"
    fi
done

BEND_SRC_FILES=(
    "Containment.bend"
    "LAWS.bend"
    "PROOF.bend"
)
BEND_DIST_FILES=(
    "containment.c"
    "containment.mjs"
    "PROOF.bendtt"
)
REQUIRED_ASSETS=(
    "config/egress_domains.json"
    "formal/proof_manifest.json"
    "formal/rust_kernel/src/lib.rs"
    "stride_pipeline/architecture_graph.json"
    "stride_pipeline/stride_threats.json"
    "stride_pipeline/threat_model_status.json"
    "stride_pipeline/pipeline.py"
    "stride_pipeline/schemas.py"
    "stride_pipeline/__init__.py"
    "scripts/provision_formal_verifiers.ps1"
    "scripts/provision_formal_verifiers.sh"
    "scripts/run_aeneas_extract.ps1"
    "docker/Dockerfile.formal-verifiers"
    "assets/icons/agent_octopus.icns"
)

for bf in "${BEND_SRC_FILES[@]}"; do
    if [ ! -f "${ROOT_DIR}/bend/${bf}" ]; then
        echo "[-] Missing required Bend policy file: ${ROOT_DIR}/bend/${bf}" >&2
        exit 1
    fi
done
for df in "${BEND_DIST_FILES[@]}"; do
    if [ ! -f "${ROOT_DIR}/bend/dist/${df}" ]; then
        echo "[-] Missing required Bend dist artifact: ${ROOT_DIR}/bend/dist/${df}" >&2
        exit 1
    fi
done
for ra in "${REQUIRED_ASSETS[@]}"; do
    if [ ! -f "${ROOT_DIR}/${ra}" ]; then
        echo "[-] Missing required formal/STRIDE/script/docker asset: ${ROOT_DIR}/${ra}" >&2
        exit 1
    fi
done

stage_shared_assets() {
    local share_root="$1"
    mkdir -p "${share_root}/bend/dist" "${share_root}/formal" "${share_root}/stride_pipeline" "${share_root}/scripts" "${share_root}/docker"
    for bf in "${BEND_SRC_FILES[@]}"; do
        install -m 644 "${ROOT_DIR}/bend/${bf}" "${share_root}/bend/${bf}"
    done
    for df in "${BEND_DIST_FILES[@]}"; do
        install -m 644 "${ROOT_DIR}/bend/dist/${df}" "${share_root}/bend/dist/${df}"
    done
    tar --exclude='.lake' --exclude='*/.lake' --exclude='rust_kernel/target' --exclude='*/target' \
        -cf - -C "${ROOT_DIR}/formal" . | tar -xf - -C "${share_root}/formal"
    tar --exclude='__pycache__' --exclude='*.pyc' --exclude='*.pyo' \
        -cf - -C "${ROOT_DIR}/stride_pipeline" . | tar -xf - -C "${share_root}/stride_pipeline"
    install -m 644 "${ROOT_DIR}/scripts/provision_formal_verifiers.ps1" "${share_root}/scripts/provision_formal_verifiers.ps1"
    install -m 755 "${ROOT_DIR}/scripts/provision_formal_verifiers.sh" "${share_root}/scripts/provision_formal_verifiers.sh"
    install -m 644 "${ROOT_DIR}/scripts/run_aeneas_extract.ps1" "${share_root}/scripts/run_aeneas_extract.ps1"
    install -m 644 "${ROOT_DIR}/docker/Dockerfile.formal-verifiers" "${share_root}/docker/Dockerfile.formal-verifiers"
}

stage_macos_app_bundle() {
    local app_dir="$1/Agent Octopus.app"
    mkdir -p "${app_dir}/Contents/MacOS" "${app_dir}/Contents/Resources"
    install -m 644 "${ROOT_DIR}/assets/icons/agent_octopus.icns" "${app_dir}/Contents/Resources/AppIcon.icns"
    cat <<'EOF' > "${app_dir}/Contents/MacOS/AgentOctopus"
#!/usr/bin/env bash
set -euo pipefail
if [ -x "/usr/local/bin/start" ]; then
    exec /usr/local/bin/start "$@"
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/../../../bin/start" "$@"
EOF
    chmod 755 "${app_dir}/Contents/MacOS/AgentOctopus"
    cat <<EOF > "${app_dir}/Contents/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>AgentOctopus</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>dev.agentoctopus.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Agent Octopus</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF
    if command -v plutil >/dev/null 2>&1; then
        plutil -lint "${app_dir}/Contents/Info.plist"
    fi
}

echo "[*] Packaging AgentOctopus v${VERSION} for macOS (${MACOS_ARCH})"

# 1. Portable Tarball (.tar.gz)
TAR_TMP="$(mktemp -d)"
STAGE="${TAR_TMP}/${PACKAGE_NAME}-${VERSION}-macos-${MACOS_ARCH}"
mkdir -p "${STAGE}/bin" "${STAGE}/config"
for b in "${ACTIVE_BINS[@]}"; do
    install -m 755 "${BIN_DIR}/${b}" "${STAGE}/bin/${b}"
done
install -m 644 "${ROOT_DIR}/config/egress_domains.json" "${STAGE}/config/egress_domains.json"
stage_shared_assets "${STAGE}"
stage_macos_app_bundle "${STAGE}"
[ -f "${ROOT_DIR}/LICENSE-MIT" ] && install -m 644 "${ROOT_DIR}/LICENSE-MIT" "${STAGE}/LICENSE-MIT"
[ -f "${ROOT_DIR}/LICENSE-APACHE" ] && install -m 644 "${ROOT_DIR}/LICENSE-APACHE" "${STAGE}/LICENSE-APACHE"

TAR_OUT="${DIST_DIR}/${PACKAGE_NAME}-${VERSION}-macos-${MACOS_ARCH}.tar.gz"
tar -czf "${TAR_OUT}" -C "${TAR_TMP}" "$(basename "${STAGE}")"
rm -rf "${TAR_TMP}"
echo "[+] Created: ${TAR_OUT}"

TAR_LIST="$(tar -tzf "${TAR_OUT}")"
for check_path in \
    "formal/proof_manifest.json" \
    "stride_pipeline/architecture_graph.json" \
    "stride_pipeline/stride_threats.json" \
    "scripts/provision_formal_verifiers.sh" \
    "docker/Dockerfile.formal-verifiers" \
    "Agent Octopus.app/Contents/Info.plist" \
    "Agent Octopus.app/Contents/Resources/AppIcon.icns"
do
    if ! printf '%s\n' "${TAR_LIST}" | grep -qF "${check_path}"; then
        echo "[-] macOS tarball verification failed: missing ${check_path}" >&2
        exit 1
    fi
done
if printf '%s\n' "${TAR_LIST}" | grep -qE '(/\.lake/|/rust_kernel/target/)'; then
    echo "[-] macOS tarball verification failed: leaked .lake or rust_kernel/target" >&2
    exit 1
fi

# 2. Native macOS Installer (.pkg)
if command -v pkgbuild >/dev/null 2>&1; then
    PKG_ROOT="$(mktemp -d)"
    APP_SUPPORT="${PKG_ROOT}/Library/Application Support/AgentOctopus"
    mkdir -p "${PKG_ROOT}/usr/local/bin" "${PKG_ROOT}/Applications" "${APP_SUPPORT}/config"
    for b in "${ACTIVE_BINS[@]}"; do
        install -m 755 "${BIN_DIR}/${b}" "${PKG_ROOT}/usr/local/bin/${b}"
    done
    install -m 644 "${ROOT_DIR}/config/egress_domains.json" "${APP_SUPPORT}/config/egress_domains.json"
    stage_shared_assets "${APP_SUPPORT}"
    stage_macos_app_bundle "${PKG_ROOT}/Applications"

    PKG_OUT="${DIST_DIR}/AgentOctopus-${VERSION}-macos-${MACOS_ARCH}.pkg"
    pkgbuild \
        --root "${PKG_ROOT}" \
        --identifier "dev.agentoctopus.runtime" \
        --version "${VERSION}" \
        --install-location "/" \
        "${PKG_OUT}"
    rm -rf "${PKG_ROOT}"
    echo "[+] Created: ${PKG_OUT}"

    if command -v pkgutil >/dev/null 2>&1; then
        PKG_LIST="$(pkgutil --payload-files "${PKG_OUT}")"
        for check_path in \
            "Library/Application Support/AgentOctopus/formal/proof_manifest.json" \
            "Library/Application Support/AgentOctopus/stride_pipeline/architecture_graph.json" \
            "Library/Application Support/AgentOctopus/scripts/provision_formal_verifiers.sh" \
            "Library/Application Support/AgentOctopus/docker/Dockerfile.formal-verifiers" \
            "Applications/Agent Octopus.app/Contents/Info.plist" \
            "Applications/Agent Octopus.app/Contents/Resources/AppIcon.icns"
        do
            if ! printf '%s\n' "${PKG_LIST}" | grep -qF "${check_path}"; then
                echo "[-] macOS .pkg verification failed: missing ${check_path}" >&2
                exit 1
            fi
        done
    fi
fi

(cd "${DIST_DIR}" && shasum -a 256 ./*.tar.gz ./*.pkg 2>/dev/null || true) > "${DIST_DIR}/SHA256SUMS-macos-${MACOS_ARCH}.txt"
echo "[+] macOS (${MACOS_ARCH}) packaging complete."

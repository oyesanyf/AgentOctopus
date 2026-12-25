#!/usr/bin/env bash
set -euo pipefail

# AgentOctopus Linux Multi-Format Packaging Script (.deb, .rpm, .tar.gz)
# Strictly Zero-Touch PATH: installs binaries into /usr/bin without mutating user/system PATH.

BIN_DIR="${1:-target/release}"
VERSION="${2:-0.2.0}"
INPUT_ARCH="${3:-amd64}"
DIST_DIR="${4:-deploy/linux}"
PACKAGE_NAME="agent-octopus"

VERSION="${VERSION#v}"

case "$INPUT_ARCH" in
    x86_64|amd64)
        DEB_ARCH="amd64"
        RPM_ARCH="x86_64"
        ;;
    aarch64|arm64)
        DEB_ARCH="arm64"
        RPM_ARCH="aarch64"
        ;;
    *)
        DEB_ARCH="$INPUT_ARCH"
        RPM_ARCH="$INPUT_ARCH"
        ;;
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
        echo "[-] Missing required binary: ${BIN_DIR}/${b}" >&2
        exit 1
    fi
    ACTIVE_BINS+=("${b}")
done
for b in "${OPTIONAL_BINS[@]}"; do
    if [ -f "${BIN_DIR}/${b}" ]; then
        ACTIVE_BINS+=("${b}")
    else
        echo "[*] Optional binary not found in ${BIN_DIR} (skipping): ${b}"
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
    "packaging/linux/agent-octopus.desktop"
    "assets/icons/agent_octopus_128.png"
    "assets/icons/agent_octopus_256.png"
    "assets/icons/agent_octopus.png"
    "assets/icons/agent_octopus.svg"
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

stage_desktop_assets() {
    local usr_share_root="$1"
    mkdir -p \
        "${usr_share_root}/applications" \
        "${usr_share_root}/icons/hicolor/128x128/apps" \
        "${usr_share_root}/icons/hicolor/256x256/apps" \
        "${usr_share_root}/icons/hicolor/512x512/apps" \
        "${usr_share_root}/icons/hicolor/scalable/apps"
    install -m 644 "${ROOT_DIR}/packaging/linux/agent-octopus.desktop" "${usr_share_root}/applications/agent-octopus.desktop"
    install -m 644 "${ROOT_DIR}/assets/icons/agent_octopus_128.png" "${usr_share_root}/icons/hicolor/128x128/apps/agent-octopus.png"
    install -m 644 "${ROOT_DIR}/assets/icons/agent_octopus_256.png" "${usr_share_root}/icons/hicolor/256x256/apps/agent-octopus.png"
    install -m 644 "${ROOT_DIR}/assets/icons/agent_octopus.png" "${usr_share_root}/icons/hicolor/512x512/apps/agent-octopus.png"
    install -m 644 "${ROOT_DIR}/assets/icons/agent_octopus.svg" "${usr_share_root}/icons/hicolor/scalable/apps/agent-octopus.svg"
}

echo "[*] Packaging AgentOctopus v${VERSION} for Linux (${DEB_ARCH} / ${RPM_ARCH})"

# 1. Portable Tarball (.tar.gz)
TAR_TMP="$(mktemp -d)"
STAGE="${TAR_TMP}/${PACKAGE_NAME}-${VERSION}-linux-${RPM_ARCH}"
mkdir -p "${STAGE}/bin" "${STAGE}/config"
for b in "${ACTIVE_BINS[@]}"; do
    install -m 755 "${BIN_DIR}/${b}" "${STAGE}/bin/${b}"
done
install -m 644 "${ROOT_DIR}/config/egress_domains.json" "${STAGE}/config/egress_domains.json"
stage_shared_assets "${STAGE}"
stage_desktop_assets "${STAGE}/share"
[ -f "${ROOT_DIR}/LICENSE-MIT" ] && install -m 644 "${ROOT_DIR}/LICENSE-MIT" "${STAGE}/LICENSE-MIT"
[ -f "${ROOT_DIR}/LICENSE-APACHE" ] && install -m 644 "${ROOT_DIR}/LICENSE-APACHE" "${STAGE}/LICENSE-APACHE"

cat <<'EOF' > "${STAGE}/install.sh"
#!/usr/bin/env bash
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
    exec sudo "$0" "$@"
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p /usr/bin /etc/agent-octopus /usr/share/agent-octopus
for bin_path in "${SCRIPT_DIR}"/bin/*; do
    [ -f "${bin_path}" ] && install -m 755 "${bin_path}" "/usr/bin/$(basename "${bin_path}")"
done
install -m 644 "${SCRIPT_DIR}/config/egress_domains.json" /etc/agent-octopus/egress_domains.json
for subdir in bend formal stride_pipeline scripts docker; do
    if [ -d "${SCRIPT_DIR}/${subdir}" ]; then
        rm -rf "/usr/share/agent-octopus/${subdir}"
        cp -a "${SCRIPT_DIR}/${subdir}" "/usr/share/agent-octopus/${subdir}"
    fi
done
if [ -d "${SCRIPT_DIR}/share/applications" ]; then
    mkdir -p /usr/share/applications
    install -m 644 "${SCRIPT_DIR}/share/applications/agent-octopus.desktop" /usr/share/applications/agent-octopus.desktop
fi
if [ -d "${SCRIPT_DIR}/share/icons/hicolor" ]; then
    cp -a "${SCRIPT_DIR}/share/icons/hicolor/." /usr/share/icons/hicolor/
    command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t /usr/share/icons/hicolor || true
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications || true
fi
echo "[+] Installed AgentOctopus binaries, desktop icon, and formal/STRIDE/Bend assets (Zero-Touch PATH)."
EOF
chmod 755 "${STAGE}/install.sh"

TAR_OUT="${DIST_DIR}/${PACKAGE_NAME}-${VERSION}-linux-${RPM_ARCH}.tar.gz"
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
    "share/applications/agent-octopus.desktop" \
    "share/icons/hicolor/256x256/apps/agent-octopus.png" \
    "share/icons/hicolor/scalable/apps/agent-octopus.svg"
do
    if ! printf '%s\n' "${TAR_LIST}" | grep -qF "${check_path}"; then
        echo "[-] Tarball verification failed: missing ${check_path}" >&2
        exit 1
    fi
done
if printf '%s\n' "${TAR_LIST}" | grep -qE '(/\.lake/|/rust_kernel/target/)'; then
    echo "[-] Tarball verification failed: leaked .lake or rust_kernel/target" >&2
    exit 1
fi

# 2. Debian Package (.deb)
if command -v dpkg-deb >/dev/null 2>&1; then
    DEB_TMP="$(mktemp -d)"
    mkdir -p "${DEB_TMP}/DEBIAN" "${DEB_TMP}/usr/bin" "${DEB_TMP}/etc/agent-octopus"
    for b in "${ACTIVE_BINS[@]}"; do
        install -m 755 "${BIN_DIR}/${b}" "${DEB_TMP}/usr/bin/${b}"
    done
    install -m 644 "${ROOT_DIR}/config/egress_domains.json" "${DEB_TMP}/etc/agent-octopus/egress_domains.json"
    stage_shared_assets "${DEB_TMP}/usr/share/agent-octopus"
    stage_desktop_assets "${DEB_TMP}/usr/share"
    cat <<EOF > "${DEB_TMP}/DEBIAN/control"
Package: ${PACKAGE_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Agent Octopus Security <oyesanyf@gmail.com>
Description: Agent Octopus Zero-Trust Wasm, Kernel Patcher, Kernel Firewall & AgentMesh Runtime
 Biologically-inspired decentralized autonomous swarm breakout defense, AWS Cedar v4.13
 zero-trust policy engine, formal verification signals & STRIDE pipeline, and native kernel firewall.
EOF
    DEB_OUT="${DIST_DIR}/${PACKAGE_NAME}_${VERSION}_${DEB_ARCH}.deb"
    dpkg-deb --build --root-owner-group "${DEB_TMP}" "${DEB_OUT}"
    rm -rf "${DEB_TMP}"
    echo "[+] Created: ${DEB_OUT}"

    DEB_LIST="$(dpkg-deb -c "${DEB_OUT}")"
    for check_path in \
        "usr/share/agent-octopus/formal/proof_manifest.json" \
        "usr/share/agent-octopus/stride_pipeline/architecture_graph.json" \
        "usr/share/agent-octopus/scripts/provision_formal_verifiers.sh" \
        "usr/share/agent-octopus/docker/Dockerfile.formal-verifiers" \
        "usr/share/applications/agent-octopus.desktop" \
        "usr/share/icons/hicolor/256x256/apps/agent-octopus.png" \
        "usr/share/icons/hicolor/scalable/apps/agent-octopus.svg"
    do
        if ! printf '%s\n' "${DEB_LIST}" | grep -qF "${check_path}"; then
            echo "[-] .deb verification failed: missing ${check_path}" >&2
            exit 1
        fi
    done
fi

# 3. RPM Package (.rpm)
if command -v rpmbuild >/dev/null 2>&1; then
    RPM_TOP="$(mktemp -d)"
    mkdir -p "${RPM_TOP}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,STAGED/bin,STAGED/etc,STAGED/share,STAGED/usr_share}
    for b in "${ACTIVE_BINS[@]}"; do
        install -m 755 "${BIN_DIR}/${b}" "${RPM_TOP}/STAGED/bin/${b}"
    done
    install -m 644 "${ROOT_DIR}/config/egress_domains.json" "${RPM_TOP}/STAGED/etc/egress_domains.json"
    stage_shared_assets "${RPM_TOP}/STAGED/share"
    stage_desktop_assets "${RPM_TOP}/STAGED/usr_share"

    SPEC_FILE="${RPM_TOP}/SPECS/${PACKAGE_NAME}.spec"
    {
        cat <<EOF
Name:           ${PACKAGE_NAME}
Version:        ${VERSION}
Release:        1
Summary:        Agent Octopus Zero-Trust Wasm, Kernel Patcher & AgentMesh Runtime
License:        MIT OR Apache-2.0
URL:            https://github.com/oyesanyf/AgentOctopus
AutoReqProv:    no

%description
Biologically-inspired decentralized autonomous swarm breakout defense, AWS Cedar v4.13
zero-trust policy engine, formal verification signals & STRIDE pipeline, and native kernel firewall.

%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/etc/agent-octopus %{buildroot}/usr/share/agent-octopus %{buildroot}/usr/share/applications %{buildroot}/usr/share/icons/hicolor
cp -a "${RPM_TOP}/STAGED/bin/." %{buildroot}/usr/bin/
cp -a "${RPM_TOP}/STAGED/etc/." %{buildroot}/etc/agent-octopus/
cp -a "${RPM_TOP}/STAGED/share/." %{buildroot}/usr/share/agent-octopus/
cp -a "${RPM_TOP}/STAGED/usr_share/applications/." %{buildroot}/usr/share/applications/
cp -a "${RPM_TOP}/STAGED/usr_share/icons/hicolor/." %{buildroot}/usr/share/icons/hicolor/

%files
EOF
        for b in "${ACTIVE_BINS[@]}"; do
            echo "/usr/bin/${b}"
        done
        echo "%config(noreplace) /etc/agent-octopus/egress_domains.json"
        echo "/usr/share/agent-octopus/"
        echo "/usr/share/applications/agent-octopus.desktop"
        echo "/usr/share/icons/hicolor/128x128/apps/agent-octopus.png"
        echo "/usr/share/icons/hicolor/256x256/apps/agent-octopus.png"
        echo "/usr/share/icons/hicolor/512x512/apps/agent-octopus.png"
        echo "/usr/share/icons/hicolor/scalable/apps/agent-octopus.svg"
    } > "${SPEC_FILE}"

    rpmbuild --define "_topdir ${RPM_TOP}" --target "${RPM_ARCH}" -bb "${SPEC_FILE}"
    RPM_BUILT="$(find "${RPM_TOP}/RPMS" -name '*.rpm' | head -n 1)"
    if [ -n "${RPM_BUILT}" ]; then
        RPM_OUT="${DIST_DIR}/${PACKAGE_NAME}-${VERSION}-1.${RPM_ARCH}.rpm"
        cp -f "${RPM_BUILT}" "${RPM_OUT}"
        echo "[+] Created: ${RPM_OUT}"
        RPM_LIST="$(rpm -qlp "${RPM_OUT}")"
        for check_path in \
            "/usr/share/agent-octopus/formal/proof_manifest.json" \
            "/usr/share/agent-octopus/stride_pipeline/architecture_graph.json" \
            "/usr/share/agent-octopus/scripts/provision_formal_verifiers.sh" \
            "/usr/share/agent-octopus/docker/Dockerfile.formal-verifiers" \
            "/usr/share/applications/agent-octopus.desktop" \
            "/usr/share/icons/hicolor/256x256/apps/agent-octopus.png" \
            "/usr/share/icons/hicolor/scalable/apps/agent-octopus.svg"
        do
            if ! printf '%s\n' "${RPM_LIST}" | grep -qF "${check_path}"; then
                echo "[-] .rpm verification failed: missing ${check_path}" >&2
                exit 1
            fi
        done
    fi
    rm -rf "${RPM_TOP}"
fi

(cd "${DIST_DIR}" && sha256sum ./*.tar.gz ./*.deb ./*.rpm 2>/dev/null || true) > "${DIST_DIR}/SHA256SUMS-linux-${RPM_ARCH}.txt"
echo "[+] Linux (${RPM_ARCH}) packaging complete."

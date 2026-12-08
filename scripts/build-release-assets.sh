#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mukutist
#
# Builds all downloadable GitHub Release assets for BANYUX Control Center:
#   1. banyux-control-center_<version>_<arch>.deb
#   2. banyux-control-center-linux-<arch>.tar.gz
#   3. SHA256SUMS
#   4. INSTALL.md

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

die() {
    echo "Error: $*" >&2
    exit 1
}

info() {
    echo "[BANYUX Release] $*"
}

OUT_DIR=""
EXPLICIT_BINARY=""
FORCE_BUILD=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)
            [[ $# -ge 2 ]] || die "--out-dir requires a directory argument."
            OUT_DIR="$2"
            shift 2
            ;;
        --out-dir=*)
            OUT_DIR="${1#*=}"
            shift
            ;;
        --binary)
            [[ $# -ge 2 ]] || die "--binary requires a file path argument."
            EXPLICIT_BINARY="$2"
            shift 2
            ;;
        --binary=*)
            EXPLICIT_BINARY="${1#*=}"
            shift
            ;;
        --build)
            FORCE_BUILD=1
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: ./scripts/build-release-assets.sh [OPTIONS]

Builds downloadable GitHub Release assets (.deb, .tar.gz, INSTALL.md, SHA256SUMS).

Options:
  --out-dir <DIR>     Output directory (default: ./target/release-assets/v<VERSION>)
  --binary <PATH>     Use a specific prebuilt banyux-control-center binary
  --build             Force 'cargo build --release --locked' with path remapping
EOF
            exit 0
            ;;
        *)
            die "Unknown option '$1'."
            ;;
    esac
done

VERSION="$(awk -F'"' '/^version = / { print $2; exit }' "${REPO_ROOT}/Cargo.toml")"
[[ -n "${VERSION}" ]] || die "Unable to read version from Cargo.toml."

if [[ -z "${OUT_DIR}" ]]; then
    OUT_DIR="${REPO_ROOT}/target/release-assets/v${VERSION}"
fi
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

RELEASE_INSTALL_MD="${REPO_ROOT}/packaging/release/INSTALL.md"
[[ -f "${RELEASE_INSTALL_MD}" ]] || die "Missing end-user install guide: ${RELEASE_INSTALL_MD}"
[[ -f "${REPO_ROOT}/LICENSE" ]] || die "Missing LICENSE file."
[[ -f "${REPO_ROOT}/README.md" ]] || die "Missing README.md file."

build_remapped_release() {
    local home_dir="${HOME:-/nonexistent}"
    local cargo_home="${CARGO_HOME:-${home_dir}/.cargo}"
    local rustup_home="${RUSTUP_HOME:-${home_dir}/.rustup}"
    RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${home_dir}=~ --remap-path-prefix=${cargo_home}=~/.cargo --remap-path-prefix=${rustup_home}=~/.rustup --remap-path-prefix=${REPO_ROOT}=." \
        cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --workspace --release --locked
}

is_clean_elf() {
    local f="$1"
    [[ -f "${f}" ]] || return 1
    if command -v strings >/dev/null 2>&1; then
        ! strings "${f}" 2>/dev/null | grep -q "/home/"
    else
        return 0
    fi
}

BINARY_SRC=""
if [[ -n "${EXPLICIT_BINARY}" ]]; then
    [[ -f "${EXPLICIT_BINARY}" ]] || die "Specified binary '${EXPLICIT_BINARY}' does not exist."
    BINARY_SRC="${EXPLICIT_BINARY}"
    if ! is_clean_elf "${REPO_ROOT}/target/release/banyux-tuner" || ! is_clean_elf "${REPO_ROOT}/target/release/banyux-tuner-helper"; then
        if command -v cargo >/dev/null 2>&1; then
            info "Building path-remapped System Tuner companion binaries..."
            build_remapped_release
        fi
    fi
elif [[ "${FORCE_BUILD}" -eq 0 ]] \
    && is_clean_elf "${REPO_ROOT}/target/release/banyux-control-center" \
    && is_clean_elf "${REPO_ROOT}/target/release/banyux-tuner" \
    && is_clean_elf "${REPO_ROOT}/target/release/banyux-tuner-helper"; then
    BINARY_SRC="${REPO_ROOT}/target/release/banyux-control-center"
else
    command -v cargo >/dev/null 2>&1 || die "'cargo' is required to build the path-remapped release binaries."
    info "Building path-remapped workspace release binaries with Cargo..."
    build_remapped_release
    BINARY_SRC="${REPO_ROOT}/target/release/banyux-control-center"
fi

# Verify actual host & ELF architecture before labeling assets amd64/arm64
command -v readelf >/dev/null 2>&1 || die "'readelf' is required to verify binary architecture."
ELF_MACHINE="$(LC_ALL=C readelf -h "${BINARY_SRC}" | awk -F: '/Machine:/ { gsub(/^[ \t]+/, "", $2); print $2; exit }')"
ARCH_LABEL=""
case "${ELF_MACHINE}" in
    "Advanced Micro Devices X86-64")
        ARCH_LABEL="amd64"
        ;;
    "AArch64")
        ARCH_LABEL="arm64"
        ;;
    *)
        die "Unsupported ELF Machine '${ELF_MACHINE}' in ${BINARY_SRC}."
        ;;
esac

DEB_FILENAME="banyux-control-center_${VERSION}_${ARCH_LABEL}.deb"
TAR_FILENAME="banyux-control-center-linux-${ARCH_LABEL}.tar.gz"
INSTALL_SH_FILENAME="install.sh"
INSTALL_FILENAME="INSTALL.md"
SUMS_FILENAME="SHA256SUMS"

rm -f \
    "${OUT_DIR}/${DEB_FILENAME}" \
    "${OUT_DIR}/${TAR_FILENAME}" \
    "${OUT_DIR}/${INSTALL_SH_FILENAME}" \
    "${OUT_DIR}/${INSTALL_FILENAME}" \
    "${OUT_DIR}/${SUMS_FILENAME}"

# 1. Build .deb asset
info "Building ${DEB_FILENAME}..."
bash "${SCRIPT_DIR}/build-deb.sh" \
    --out-dir "${OUT_DIR}" \
    --binary "${BINARY_SRC}" \
    --version "${VERSION}"
[[ -f "${OUT_DIR}/${DEB_FILENAME}" ]] || die "Expected .deb output '${OUT_DIR}/${DEB_FILENAME}' was not created."

# 2. Build portable .tar.gz distribution bundle
info "Building ${TAR_FILENAME}..."
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/banyux-tar-stage.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

BUNDLE_DIR_NAME="banyux-control-center-${VERSION}-linux-${ARCH_LABEL}"
BUNDLE_ROOT="${WORK_DIR}/${BUNDLE_DIR_NAME}"
mkdir -p "${BUNDLE_ROOT}/scripts" "${BUNDLE_ROOT}/resources/desktop" "${BUNDLE_ROOT}/resources/icons" "${BUNDLE_ROOT}/packaging/polkit"

install -m 0755 "${BINARY_SRC}" "${BUNDLE_ROOT}/banyux-control-center"
if [[ -f "${REPO_ROOT}/target/release/banyux-tuner" ]]; then
    install -m 0755 "${REPO_ROOT}/target/release/banyux-tuner" "${BUNDLE_ROOT}/banyux-tuner"
fi
if [[ -f "${REPO_ROOT}/target/release/banyux-tuner-helper" ]]; then
    install -m 0755 "${REPO_ROOT}/target/release/banyux-tuner-helper" "${BUNDLE_ROOT}/banyux-tuner-helper"
fi
if [[ -f "${REPO_ROOT}/packaging/polkit/org.banyux.SystemTuner.policy" ]]; then
    install -m 0644 "${REPO_ROOT}/packaging/polkit/org.banyux.SystemTuner.policy" "${BUNDLE_ROOT}/packaging/polkit/org.banyux.SystemTuner.policy"
fi

for bundled_elf in "${BUNDLE_ROOT}/banyux-control-center" "${BUNDLE_ROOT}/banyux-tuner" "${BUNDLE_ROOT}/banyux-tuner-helper"; do
    if [[ -f "${bundled_elf}" ]]; then
        if command -v strip >/dev/null 2>&1; then
            strip --strip-unneeded "${bundled_elf}"
        fi
        chmod 0755 "${bundled_elf}"
        if command -v strings >/dev/null 2>&1; then
            if strings "${bundled_elf}" | grep -q "/home/"; then
                die "Refusing to bundle '${bundled_elf}' containing hardcoded '/home/' paths."
            fi
        fi
    fi
done

install -m 0755 "${REPO_ROOT}/scripts/install.sh" "${BUNDLE_ROOT}/scripts/install.sh"
install -m 0755 "${REPO_ROOT}/scripts/uninstall.sh" "${BUNDLE_ROOT}/scripts/uninstall.sh"

cat <<'EOF' > "${BUNDLE_ROOT}/install.sh"
#!/usr/bin/env bash
set -euo pipefail
BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "${BUNDLE_DIR}/scripts/install.sh" "$@"
EOF

cat <<'EOF' > "${BUNDLE_ROOT}/uninstall.sh"
#!/usr/bin/env bash
set -euo pipefail
BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "${BUNDLE_DIR}/scripts/uninstall.sh" "$@"
EOF
chmod 0755 "${BUNDLE_ROOT}/install.sh" "${BUNDLE_ROOT}/uninstall.sh"

install -m 0644 \
    "${REPO_ROOT}/resources/desktop/org.banyux.ControlCenter.desktop" \
    "${BUNDLE_ROOT}/resources/desktop/org.banyux.ControlCenter.desktop"

cp -R "${REPO_ROOT}/resources/icons/hicolor" "${BUNDLE_ROOT}/resources/icons/hicolor"
find "${BUNDLE_ROOT}/resources" -type f -exec chmod 0644 {} +

install -m 0644 "${RELEASE_INSTALL_MD}" "${BUNDLE_ROOT}/INSTALL.md"
install -m 0644 "${REPO_ROOT}/README.md" "${BUNDLE_ROOT}/README.md"
install -m 0644 "${REPO_ROOT}/LICENSE" "${BUNDLE_ROOT}/LICENSE"

# Normalize all bundle directories to 00755 (clears any inherited setgid bit)
find "${BUNDLE_ROOT}" -type d -exec chmod 00755 {} +

GZIP=-n tar --format=gnu --owner=root:0 --group=root:0 --sort=name \
    -C "${WORK_DIR}" -czf "${OUT_DIR}/${TAR_FILENAME}" "${BUNDLE_DIR_NAME}"
chmod 0644 "${OUT_DIR}/${TAR_FILENAME}"

# 3. Copy standalone INSTALL.md & generate standalone hybrid install.sh release assets
install -m 0644 "${RELEASE_INSTALL_MD}" "${OUT_DIR}/${INSTALL_FILENAME}"

cat > "${OUT_DIR}/${INSTALL_SH_FILENAME}" <<EOF
#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Standalone & Local Hybrid Installer for BANYUX Control Center v${VERSION}
set -euo pipefail
umask 022

SELF_DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "\${SELF_DIR}/scripts/install.sh" && ( -f "\${SELF_DIR}/banyux-control-center" || -d "\${SELF_DIR}/target/release" ) ]]; then
  exec bash "\${SELF_DIR}/scripts/install.sh" "\$@"
fi

REPO_SLUG="muktiaji13/banyux-control-center"
VER="${VERSION}"
TAG="v\${VER}"
DEB_NAME="banyux-control-center_\${VER}_${ARCH_LABEL}.deb"
TAR_NAME="banyux-control-center-linux-${ARCH_LABEL}.tar.gz"
BASE_URL="https://github.com/\${REPO_SLUG}/releases/download/\${TAG}"

fetch_file() {
  local url="\$1" dst="\$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 -o "\${dst}" "\${url}"
  elif command -v wget >/dev/null 2>&1; then
    wget -O "\${dst}" "\${url}"
  else
    echo "Error: curl or wget is required to download release assets." >&2
    exit 1
  fi
}

WORK_TMP="\$(mktemp -d "\${TMPDIR:-/tmp}/banyux-cc-install.XXXXXX")"
trap 'rm -rf "\${WORK_TMP}"' EXIT

fetch_file "\${BASE_URL}/SHA256SUMS" "\${WORK_TMP}/SHA256SUMS"

if [[ \$# -eq 0 && "\${EUID:-\$(id -u)}" -eq 0 ]] && command -v apt-get >/dev/null 2>&1; then
  if [[ -f "\${SELF_DIR}/\${DEB_NAME}" ]]; then
    cp "\${SELF_DIR}/\${DEB_NAME}" "\${WORK_TMP}/\${DEB_NAME}"
  else
    fetch_file "\${BASE_URL}/\${DEB_NAME}" "\${WORK_TMP}/\${DEB_NAME}"
  fi
  (cd "\${WORK_TMP}" && grep "  \${DEB_NAME}\$" SHA256SUMS | sha256sum -c -)
  apt-get update -y || true
  apt-get install -y "\${WORK_TMP}/\${DEB_NAME}"
  exit 0
fi

if [[ -f "\${SELF_DIR}/\${TAR_NAME}" ]]; then
  cp "\${SELF_DIR}/\${TAR_NAME}" "\${WORK_TMP}/\${TAR_NAME}"
else
  fetch_file "\${BASE_URL}/\${TAR_NAME}" "\${WORK_TMP}/\${TAR_NAME}"
fi
(cd "\${WORK_TMP}" && grep "  \${TAR_NAME}\$" SHA256SUMS | sha256sum -c -)
tar -xzf "\${WORK_TMP}/\${TAR_NAME}" -C "\${WORK_TMP}"
exec bash "\${WORK_TMP}/${BUNDLE_DIR_NAME}/install.sh" "\$@"
EOF
chmod 0755 "${OUT_DIR}/${INSTALL_SH_FILENAME}"

# 4. Generate and self-verify SHA256SUMS (bare filenames only)
info "Generating and verifying ${SUMS_FILENAME}..."
(
    cd "${OUT_DIR}"
    sha256sum "${DEB_FILENAME}" "${TAR_FILENAME}" "${INSTALL_SH_FILENAME}" "${INSTALL_FILENAME}" > "${SUMS_FILENAME}"
    chmod 0644 "${SUMS_FILENAME}"
    sha256sum -c "${SUMS_FILENAME}"
)

info "All release assets prepared in ${OUT_DIR}:"
ls -lh "${OUT_DIR}/${DEB_FILENAME}" "${OUT_DIR}/${TAR_FILENAME}" "${OUT_DIR}/${INSTALL_SH_FILENAME}" "${OUT_DIR}/${INSTALL_FILENAME}" "${OUT_DIR}/${SUMS_FILENAME}"

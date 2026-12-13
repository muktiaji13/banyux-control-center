#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mukutist
#
# Builds a native Debian/Ubuntu .deb package (banyux-control-center_0.2.0_amd64.deb)
# bundling stripped release binaries (banyux-control-center, banyux-tuner, banyux-tuner-helper),
# Polkit policy, 8 PNG hicolor icons, scalable SVG, and .desktop launcher.
# Uses dpkg-deb when available (Ubuntu/Debian CI) and falls back to a deterministic
# spec-compliant deb(5) v2.0 builder (ar + GNU tar) on non-Debian Linux hosts.

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

die() {
    echo "Error: $*" >&2
    exit 1
}

info() {
    echo "[BANYUX .deb] $*"
}

OUT_DIR=""
EXPLICIT_BINARY=""
VERSION=""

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
        --version)
            [[ $# -ge 2 ]] || die "--version requires a version string."
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#*=}"
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: ./scripts/build-deb.sh [OPTIONS] [OUT_DIR]

Options:
  --out-dir <DIR>     Output directory (default: ./target/debian)
  --binary <PATH>     Prebuilt banyux-control-center ELF binary
  --version <VER>     Package version (default: version from Cargo.toml)
EOF
            exit 0
            ;;
        -*)
            die "Unknown option '$1'."
            ;;
        *)
            if [[ -z "${OUT_DIR}" ]]; then
                OUT_DIR="$1"
                shift
            else
                die "Unexpected positional argument '$1'."
            fi
            ;;
    esac
done

if [[ -z "${VERSION}" ]]; then
    VERSION="$(awk -F'"' '/^version = / { print $2; exit }' "${REPO_ROOT}/Cargo.toml")"
fi
[[ -n "${VERSION}" ]] || die "Unable to determine package version from Cargo.toml."

if [[ -z "${OUT_DIR}" ]]; then
    OUT_DIR="${REPO_ROOT}/target/debian"
fi
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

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
elif is_clean_elf "${REPO_ROOT}/target/release/banyux-control-center" \
    && is_clean_elf "${REPO_ROOT}/target/release/banyux-tuner" \
    && is_clean_elf "${REPO_ROOT}/target/release/banyux-tuner-helper"; then
    BINARY_SRC="${REPO_ROOT}/target/release/banyux-control-center"
else
    command -v cargo >/dev/null 2>&1 || die "Path-remapped release binaries missing and 'cargo' is not installed."
    info "Building path-remapped workspace release binaries with Cargo..."
    build_remapped_release
    BINARY_SRC="${REPO_ROOT}/target/release/banyux-control-center"
fi

# Verify actual ELF machine architecture before labeling package amd64/arm64
command -v readelf >/dev/null 2>&1 || die "'readelf' (binutils) is required to verify binary architecture."
ELF_MACHINE="$(LC_ALL=C readelf -h "${BINARY_SRC}" | awk -F: '/Machine:/ { gsub(/^[ \t]+/, "", $2); print $2; exit }')"
DEB_ARCH=""
case "${ELF_MACHINE}" in
    "Advanced Micro Devices X86-64")
        DEB_ARCH="amd64"
        ;;
    "AArch64")
        DEB_ARCH="arm64"
        ;;
    *)
        die "Unsupported or unrecognized ELF Machine '${ELF_MACHINE}' in ${BINARY_SRC}."
        ;;
esac

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/banyux-deb-work.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_DIR="${WORK_DIR}/pkg"
mkdir -p "${STAGE_DIR}"
chmod 00755 "${STAGE_DIR}"

bash "${SCRIPT_DIR}/install.sh" \
    --prefix /usr \
    --destdir "${STAGE_DIR}" \
    --binary "${BINARY_SRC}" \
    --skip-dep-check \
    --no-cache-update

# Defensively ensure zero generated desktop/icon cache files or /tmp paths exist in package payload
rm -f \
    "${STAGE_DIR}/usr/share/applications/mimeinfo.cache" \
    "${STAGE_DIR}/usr/share/applications/intent.cache" \
    "${STAGE_DIR}/usr/share/icons/hicolor/icon-theme.cache"

if grep -rn '/tmp/' "${STAGE_DIR}/usr/share" 2>/dev/null; then
    die "Refusing to package files containing staged '/tmp/' paths under usr/share."
fi

for staged_bin in \
    "${STAGE_DIR}/usr/bin/banyux-control-center" \
    "${STAGE_DIR}/usr/bin/banyux-tuner" \
    "${STAGE_DIR}/usr/libexec/banyux-tuner-helper"; do
    if [[ -f "${staged_bin}" ]]; then
        if command -v strip >/dev/null 2>&1; then
            strip --strip-unneeded "${staged_bin}"
        fi
        chmod 0755 "${staged_bin}"
        if command -v strings >/dev/null 2>&1; then
            if strings "${staged_bin}" | grep -q "/home/"; then
                die "Refusing to package '${staged_bin}' containing hardcoded '/home/' developer paths."
            fi
        fi
    fi
done

install -Dm0644 "${REPO_ROOT}/packaging/debian/copyright" \
    "${STAGE_DIR}/usr/share/doc/banyux-control-center/copyright"

# Normalize all staged directories (including STAGE_DIR root) to 00755, clearing any inherited setgid bit
find "${STAGE_DIR}" -type d -exec chmod 00755 {} +

INSTALLED_KB="$(du -sk "${STAGE_DIR}/usr" | awk '{print $1}')"

mkdir -p "${STAGE_DIR}/DEBIAN"
chmod 00755 "${STAGE_DIR}" "${STAGE_DIR}/DEBIAN"

cat <<EOF > "${STAGE_DIR}/DEBIAN/control"
Package: banyux-control-center
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Mukutist <banyux-dev@mukutist.my.id>
Homepage: https://mukutist.my.id
Depends: libc6 (>= 2.34), libgtk-4-1 (>= 4.10), libcairo2, libglib2.0-0t64 (>= 2.76) | libglib2.0-0 (>= 2.76), libgcc-s1 (>= 4.2), librsvg2-common
Recommends: desktop-file-utils, xdg-desktop-portal-gtk | xdg-desktop-portal, gsettings-desktop-schemas, pkexec | policykit-1
Description: Native GTK4 system management and hardware-aware tuning utility for BANYUX OS
 BANYUX Control Center consolidates system health overview, hardware
 diagnostics, process inspection, storage analysis, network monitoring,
 startup management, system care, selective SHA-256 verified backup,
 and hardware-aware reversible system tuning (BANYUX System Tuner)
 into a single lightweight native GTK4 desktop application.
EOF
chmod 0644 "${STAGE_DIR}/DEBIAN/control"

cat <<'EOF' > "${STAGE_DIR}/DEBIAN/postinst"
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -f /usr/share/icons/hicolor/index.theme ]; then
        gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications || true
    fi
fi
exit 0
EOF

cat <<'EOF' > "${STAGE_DIR}/DEBIAN/postrm"
#!/bin/sh
set -e
case "$1" in
    remove|disappear|abort-install|abort-upgrade)
        if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -f /usr/share/icons/hicolor/index.theme ]; then
            gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor || true
        fi
        if command -v update-desktop-database >/dev/null 2>&1; then
            update-desktop-database -q /usr/share/applications || true
        fi
        ;;
esac
exit 0
EOF

chmod 0755 "${STAGE_DIR}/DEBIAN/postinst" "${STAGE_DIR}/DEBIAN/postrm"

# Generate deterministic Debian md5sums over all staged regular files under usr/
(
    cd "${STAGE_DIR}"
    LC_ALL=C find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums
)
chmod 0644 "${STAGE_DIR}/DEBIAN/md5sums"

OUT_DEB="${OUT_DIR}/banyux-control-center_${VERSION}_${DEB_ARCH}.deb"
rm -f "${OUT_DEB}"

if command -v dpkg-deb >/dev/null 2>&1; then
    info "Building ${OUT_DEB} via dpkg-deb..."
    dpkg-deb --root-owner-group -Zxz --build "${STAGE_DIR}" "${OUT_DEB}" >/dev/null
else
    info "dpkg-deb not found on host; assembling spec-compliant deb(5) v2.0 archive (${DEB_ARCH})..."
    command -v tar >/dev/null 2>&1 || die "'tar' is required to assemble .deb archives."
    command -v gzip >/dev/null 2>&1 || die "'gzip' is required to assemble .deb archives."
    command -v xz >/dev/null 2>&1 || die "'xz' is required to assemble .deb archives."
    command -v python3 >/dev/null 2>&1 || die "'python3' is required when dpkg-deb is unavailable."

    CTRL_SRC="${WORK_DIR}/control_tree"
    DATA_SRC="${WORK_DIR}/data_tree"
    mkdir -p "${CTRL_SRC}" "${DATA_SRC}"
    chmod 00755 "${CTRL_SRC}" "${DATA_SRC}"

    mv "${STAGE_DIR}/DEBIAN/"* "${CTRL_SRC}/"
    mv "${STAGE_DIR}/usr" "${DATA_SRC}/usr"
    find "${CTRL_SRC}" "${DATA_SRC}" -type d -exec chmod 00755 {} +

    printf '2.0\n' > "${WORK_DIR}/debian-binary"

    GZIP=-n tar --format=gnu --owner=root:0 --group=root:0 --sort=name \
        -C "${CTRL_SRC}" -czf "${WORK_DIR}/control.tar.gz" .

    XZ_OPT="-6" tar --format=gnu --owner=root:0 --group=root:0 --sort=name \
        -C "${DATA_SRC}" -cJf "${WORK_DIR}/data.tar.xz" .

    # Write standard BSD/common 60-byte ar headers (no GNU '/' member name suffix) per deb(5)
    python3 - "${OUT_DEB}" \
        "${WORK_DIR}/debian-binary" \
        "${WORK_DIR}/control.tar.gz" \
        "${WORK_DIR}/data.tar.xz" <<'PYEOF'
import os
import sys

out_deb = sys.argv[1]
members = sys.argv[2:]
mtime = int(os.environ.get("SOURCE_DATE_EPOCH", "1733313600"))

with open(out_deb, "wb") as out:
    out.write(b"!<arch>\n")
    for path in members:
        name = os.path.basename(path).encode("ascii")
        if len(name) > 16:
            raise ValueError(f"ar member name too long: {name!r}")
        with open(path, "rb") as fh:
            payload = fh.read()
        header = (
            f"{name.decode('ascii'):<16}"
            f"{mtime:<12d}"
            f"{0:<6d}"
            f"{0:<6d}"
            f"{0o100644:<8o}"
            f"{len(payload):<10d}"
            "`\n"
        ).encode("ascii")
        assert len(header) == 60
        out.write(header)
        out.write(payload)
        if len(payload) % 2 == 1:
            out.write(b"\n")
PYEOF
    chmod 0644 "${OUT_DEB}"
fi

info "Built package: ${OUT_DEB}"

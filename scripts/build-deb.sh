#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mukutist
#
# Builds a native Debian/Ubuntu .deb package (banyux-control-center_0.1.0-1_amd64.deb)
# bundling the release binary, 8 PNG hicolor icons, scalable SVG, and .desktop launcher.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

command -v dpkg-deb >/dev/null 2>&1 || {
    echo "Error: 'dpkg-deb' is required to build a .deb package (install 'dpkg-dev' on Ubuntu/Debian)." >&2
    exit 1
}

VERSION="$(awk -F'"' '/^version = / { print $2; exit }' "${REPO_ROOT}/Cargo.toml")"
DEB_ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
OUT_DIR="${1:-${REPO_ROOT}/target/debian}"
mkdir -p "${OUT_DIR}"

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/banyux-deb-stage.XXXXXX")"
trap 'rm -rf "${STAGE_DIR}"' EXIT

if [[ ! -f "${REPO_ROOT}/target/release/banyux-control-center" ]]; then
    RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${REPO_ROOT}=. --remap-path-prefix=${HOME:-/nonexistent}=~" \
        cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release --locked
fi

bash "${SCRIPT_DIR}/install.sh" \
    --prefix "${STAGE_DIR}/usr" \
    --binary "${REPO_ROOT}/target/release/banyux-control-center" \
    --skip-dep-check

install -Dm0644 "${REPO_ROOT}/packaging/debian/copyright" \
    "${STAGE_DIR}/usr/share/doc/banyux-control-center/copyright"

mkdir -p "${STAGE_DIR}/DEBIAN"
cat <<EOF > "${STAGE_DIR}/DEBIAN/control"
Package: banyux-control-center
Version: ${VERSION}-1
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Mukutist <banyux-dev@mukutist.my.id>
Homepage: https://mukutist.my.id
Depends: libc6 (>= 2.34), libgtk-4-1 (>= 4.10), libcairo2, libglib2.0-0, librsvg2-common
Recommends: xdg-desktop-portal-gtk | xdg-desktop-portal, gsettings-desktop-schemas
Description: Native GTK4 system management utility for BANYUX OS
 BANYUX Control Center consolidates system health overview, hardware
 diagnostics, process inspection, storage analysis, network monitoring,
 startup management, system care, and selective SHA-256 verified backup
 utilities into a single lightweight native GTK4 desktop application.
EOF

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
if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -f /usr/share/icons/hicolor/index.theme ]; then
    gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
exit 0
EOF

chmod 0755 "${STAGE_DIR}/DEBIAN/postinst" "${STAGE_DIR}/DEBIAN/postrm"

OUT_DEB="${OUT_DIR}/banyux-control-center_${VERSION}-1_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group --build "${STAGE_DIR}" "${OUT_DEB}"
echo "[BANYUX .deb] Built package: ${OUT_DEB}"

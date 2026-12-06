#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mukutist
#
# Safe Native Uninstaller for BANYUX Control Center (org.banyux.ControlCenter)
# Removes only installer-owned application files; preserves user config & backups.

set -euo pipefail
umask 022

APP_ID="org.banyux.ControlCenter"
APP_NAME="BANYUX Control Center"
BIN_NAME="banyux-control-center"
ICON_SIZES=(16 24 32 48 64 128 256 512)

usage() {
    cat <<'EOF'
Usage: ./scripts/uninstall.sh [OPTIONS]

Removes BANYUX Control Center binaries, icons, and desktop launcher while
preserving user configuration and personal backup snapshots by default.

Options:
  --user              Uninstall from ~/.local
  --prefix <DIR>      Uninstall from explicit prefix (default: /usr when root)
  --purge-config      Also remove ~/.config/banyux-control-center/settings.conf*
                      (personal backup snapshots are NEVER deleted)
  -h, --help          Show this help message
EOF
}

die() {
    echo "Error: $*" >&2
    exit 1
}

info() {
    echo "[BANYUX Uninstall] $*"
}

PREFIX=""
USER_MODE=0
PURGE_CONFIG=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --user)
            USER_MODE=1
            shift
            ;;
        --prefix)
            [[ $# -ge 2 ]] || die "--prefix requires a directory argument."
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#*=}"
            shift
            ;;
        --purge-config)
            PURGE_CONFIG=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown option '$1'. Run './scripts/uninstall.sh --help' for usage."
            ;;
    esac
done

if [[ -n "${PREFIX}" && "${USER_MODE}" -eq 1 ]]; then
    die "Specify either --user or --prefix, not both."
fi

if [[ "${USER_MODE}" -eq 1 ]]; then
    [[ -n "${HOME:-}" ]] || die "HOME environment variable is not set."
    PREFIX="${HOME}/.local"
elif [[ -z "${PREFIX}" ]]; then
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        PREFIX="/usr"
    else
        die "System-wide uninstallation from /usr requires root privileges. Re-run with 'sudo ./scripts/uninstall.sh' or pass '--user' to uninstall from ~/.local."
    fi
fi

[[ "${PREFIX}" == /* ]] || die "Prefix '${PREFIX}' must be an absolute path."
while [[ "${PREFIX}" != "/" && "${PREFIX}" == */ ]]; do
    PREFIX="${PREFIX%/}"
done
[[ -n "${PREFIX}" && "${PREFIX}" != "/" ]] || die "Refusing bare '/' as prefix."
case "/${PREFIX}/" in
    *"/../"*|*"/./"*)
        die "Refusing prefix '${PREFIX}' containing '.' or '..' segments."
        ;;
esac

BIN_FILE="${PREFIX}/bin/${BIN_NAME}"
APP_DIR="${PREFIX}/share/applications"
DESKTOP_FILE="${APP_DIR}/${APP_ID}.desktop"
LEGACY_DESKTOP="${APP_DIR}/${BIN_NAME}.desktop"
ICON_BASE="${PREFIX}/share/icons/hicolor"

remove_owned_file() {
    local target="$1"
    if [[ -f "${target}" && ! -L "${target}" ]]; then
        rm -f "${target}"
        info "Removed ${target}"
    fi
}

remove_owned_file "${BIN_FILE}"
remove_owned_file "${PREFIX}/bin/banyux-tuner"
remove_owned_file "${PREFIX}/libexec/banyux-tuner-helper"
remove_owned_file "${PREFIX}/share/polkit-1/actions/org.banyux.SystemTuner.policy"
remove_owned_file "${DESKTOP_FILE}"

if [[ -f "${LEGACY_DESKTOP}" && ! -L "${LEGACY_DESKTOP}" ]]; then
    if grep -qE "(X-Banyux-AppId=${APP_ID}|Name=${APP_NAME})" "${LEGACY_DESKTOP}" 2>/dev/null; then
        remove_owned_file "${LEGACY_DESKTOP}"
    fi
fi

for sz in "${ICON_SIZES[@]}"; do
    remove_owned_file "${ICON_BASE}/${sz}x${sz}/apps/${APP_ID}.png"
done
remove_owned_file "${ICON_BASE}/scalable/apps/${APP_ID}.svg"

if command -v gtk-update-icon-cache >/dev/null 2>&1 && [[ -f "${ICON_BASE}/index.theme" ]]; then
    gtk-update-icon-cache -q -f -t "${ICON_BASE}" 2>/dev/null || true
fi
if command -v update-desktop-database >/dev/null 2>&1 && [[ -d "${APP_DIR}" ]]; then
    update-desktop-database -q "${APP_DIR}" 2>/dev/null || true
fi

if [[ "${PURGE_CONFIG}" -eq 1 ]]; then
    CFG_BASE=""
    if [[ -n "${BANYUX_CONFIG_DIR:-}" ]]; then
        CFG_BASE="${BANYUX_CONFIG_DIR}"
    elif [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
        CFG_BASE="${XDG_CONFIG_HOME}/banyux-control-center"
    elif [[ "${EUID:-$(id -u)}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]] && command -v getent >/dev/null 2>&1; then
        SUDO_HOME="$(getent passwd "${SUDO_USER}" | cut -d: -f6 || true)"
        if [[ -n "${SUDO_HOME}" && -d "${SUDO_HOME}" ]]; then
            CFG_BASE="${SUDO_HOME}/.config/banyux-control-center"
        fi
    elif [[ -n "${HOME:-}" ]]; then
        CFG_BASE="${HOME}/.config/banyux-control-center"
    fi

    if [[ -n "${CFG_BASE}" && -d "${CFG_BASE}" && ! -L "${CFG_BASE}" ]]; then
        rm -f "${CFG_BASE}/settings.conf" "${CFG_BASE}/settings.conf.bak"
        rmdir "${CFG_BASE}" 2>/dev/null || true
        info "Purged application configuration in ${CFG_BASE} (personal backups untouched)."
    fi
else
    info "Preserved user configuration and personal backup snapshots."
fi

info "Uninstallation from ${PREFIX} complete."

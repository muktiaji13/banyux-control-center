#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Mukutist
#
# Native Linux Installer for BANYUX Control Center (org.banyux.ControlCenter)

set -euo pipefail
umask 022

APP_ID="org.banyux.ControlCenter"
APP_NAME="BANYUX Control Center"
BIN_NAME="banyux-control-center"
ICON_SIZES=(16 24 32 48 64 128 256 512)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TMP_DESKTOP_DIR=""
cleanup_tmp() {
    if [[ -n "${TMP_DESKTOP_DIR}" && -d "${TMP_DESKTOP_DIR}" ]]; then
        rm -rf "${TMP_DESKTOP_DIR}"
    fi
}
trap cleanup_tmp EXIT

usage() {
    cat <<'EOF'
Usage: ./scripts/install.sh [OPTIONS]

Installs BANYUX Control Center (binary, hicolor icons, and desktop launcher).

Options:
  --user               Install for current user under ~/.local (no sudo needed)
  --prefix <DIR>       Runtime/install prefix (default: /usr when root)
  --destdir <DIR>      Stage files under <DIR>/<PREFIX> without baking <DIR> into .desktop
  --binary <PATH>      Use a specific prebuilt banyux-control-center binary
  --build              Force 'cargo build --release --locked' before installing
  --skip-dep-check     Skip runtime shared-library verification (staging only)
  --no-cache-update    Skip desktop/icon cache generation (package staging only)
  -h, --help           Show this help message
EOF
}

die() {
    echo "Error: $*" >&2
    exit 1
}

info() {
    echo "[BANYUX Install] $*"
}

warn() {
    echo "[BANYUX Warning] $*" >&2
}

PREFIX=""
DESTDIR=""
USER_MODE=0
FORCE_BUILD=0
SKIP_DEP_CHECK=0
NO_CACHE_UPDATE=0
EXPLICIT_BINARY=""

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
        --destdir)
            [[ $# -ge 2 ]] || die "--destdir requires a directory argument."
            DESTDIR="$2"
            shift 2
            ;;
        --destdir=*)
            DESTDIR="${1#*=}"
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
        --skip-dep-check)
            SKIP_DEP_CHECK=1
            shift
            ;;
        --no-cache-update)
            NO_CACHE_UPDATE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown option '$1'. Run './scripts/install.sh --help' for usage."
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
        die "System-wide installation to /usr requires root privileges. Re-run with 'sudo ./scripts/install.sh' or pass '--user' to install into ~/.local."
    fi
fi

# Validate safe absolute prefix without '..' traversal, bare '/', or unsafe control chars
[[ "${PREFIX}" == /* ]] || die "Installation prefix '${PREFIX}' must be an absolute path."
while [[ "${PREFIX}" != "/" && "${PREFIX}" == */ ]]; do
    PREFIX="${PREFIX%/}"
done
[[ -n "${PREFIX}" && "${PREFIX}" != "/" ]] || die "Refusing to use bare '/' as installation prefix."
case "/${PREFIX}/" in
    *"/../"*|*"/./"*)
        die "Refusing installation prefix '${PREFIX}' containing relative '.' or '..' segments."
        ;;
esac
if [[ "${PREFIX}" == *$'\n'* || "${PREFIX}" == *$'\r'* || "${PREFIX}" == *'"'* || "${PREFIX}" == *'\'* || "${PREFIX}" == *'$'* || "${PREFIX}" == *'`'* ]]; then
    die "Refusing installation prefix '${PREFIX}' containing control characters or unsafe metacharacters."
fi

if [[ -n "${DESTDIR}" ]]; then
    [[ "${DESTDIR}" == /* ]] || die "Staging --destdir '${DESTDIR}' must be an absolute path."
    while [[ "${DESTDIR}" != "/" && "${DESTDIR}" == */ ]]; do
        DESTDIR="${DESTDIR%/}"
    done
    [[ -n "${DESTDIR}" && "${DESTDIR}" != "/" ]] || die "Refusing to use bare '/' as --destdir."
    case "/${DESTDIR}/" in
        *"/../"*|*"/./"*)
            die "Refusing --destdir '${DESTDIR}' containing '.' or '..' segments."
            ;;
    esac
    if [[ "${DESTDIR}" == *$'\n'* || "${DESTDIR}" == *$'\r'* || "${DESTDIR}" == *'"'* || "${DESTDIR}" == *'\'* || "${DESTDIR}" == *'$'* || "${DESTDIR}" == *'`'* ]]; then
        die "Refusing --destdir '${DESTDIR}' containing unsafe metacharacters."
    fi
fi

# Locate icon and desktop assets inside repository/bundle
DESKTOP_SRC="${REPO_ROOT}/resources/desktop/${APP_ID}.desktop"
HICOLOR_SRC="${REPO_ROOT}/resources/icons/hicolor"
[[ -f "${DESKTOP_SRC}" ]] || die "Missing desktop launcher template: ${DESKTOP_SRC}"
[[ -f "${HICOLOR_SRC}/scalable/apps/${APP_ID}.svg" ]] || die "Missing scalable SVG icon: ${HICOLOR_SRC}/scalable/apps/${APP_ID}.svg"
for sz in "${ICON_SIZES[@]}"; do
    [[ -f "${HICOLOR_SRC}/${sz}x${sz}/apps/${APP_ID}.png" ]] || die "Missing ${sz}x${sz} PNG icon asset in ${HICOLOR_SRC}"
done

build_remapped_release() {
    local home_dir="${HOME:-/nonexistent}"
    local cargo_home="${CARGO_HOME:-${home_dir}/.cargo}"
    local rustup_home="${RUSTUP_HOME:-${home_dir}/.rustup}"
    RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${home_dir}=~ --remap-path-prefix=${cargo_home}=~/.cargo --remap-path-prefix=${rustup_home}=~/.rustup --remap-path-prefix=${REPO_ROOT}=." \
        cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --workspace --release --locked
}

# Resolve or build release binary
BINARY_SRC=""
if [[ -n "${EXPLICIT_BINARY}" ]]; then
    [[ -f "${EXPLICIT_BINARY}" ]] || die "Specified binary '${EXPLICIT_BINARY}' does not exist."
    BINARY_SRC="${EXPLICIT_BINARY}"
elif [[ "${FORCE_BUILD}" -eq 1 ]]; then
    command -v cargo >/dev/null 2>&1 || die "'cargo' is not installed. Install Rust (rustc >= 1.85) or provide a prebuilt release binary."
    info "Building optimized release binary with Cargo..."
    build_remapped_release
    BINARY_SRC="${REPO_ROOT}/target/release/${BIN_NAME}"
elif [[ -f "${REPO_ROOT}/${BIN_NAME}" && -x "${REPO_ROOT}/${BIN_NAME}" ]]; then
    BINARY_SRC="${REPO_ROOT}/${BIN_NAME}"
elif [[ -f "${REPO_ROOT}/target/release/${BIN_NAME}" ]]; then
    BINARY_SRC="${REPO_ROOT}/target/release/${BIN_NAME}"
else
    if command -v cargo >/dev/null 2>&1 && [[ -f "${REPO_ROOT}/Cargo.toml" ]]; then
        info "No prebuilt release binary found; building with 'cargo build --release --locked'..."
        build_remapped_release
        BINARY_SRC="${REPO_ROOT}/target/release/${BIN_NAME}"
    else
        die "Release binary not found at '${REPO_ROOT}/target/release/${BIN_NAME}' and Cargo is unavailable."
    fi
fi

[[ -f "${BINARY_SRC}" ]] || die "Resolved binary '${BINARY_SRC}' does not exist."

# Check runtime shared-library dependencies and symbol relocations unless staging
if [[ "${SKIP_DEP_CHECK}" -eq 0 ]]; then
    if command -v ldd >/dev/null 2>&1; then
        LDD_OUT="$(LC_ALL=C ldd -r "${BINARY_SRC}" 2>&1 || true)"
        if echo "${LDD_OUT}" | grep -q "=> not found"; then
            echo "${LDD_OUT}" | grep "=> not found" >&2
            die "Missing required GTK4/system shared libraries. On Ubuntu 24.04 / Debian 13 / Mint 22 run:
  sudo apt update && sudo apt install -y libgtk-4-1 librsvg2-common xdg-desktop-portal-gtk gsettings-desktop-schemas"
        fi
        if echo "${LDD_OUT}" | grep -qE "(version .* not found|undefined symbol:)"; then
            echo "${LDD_OUT}" | grep -E "(version .* not found|undefined symbol:)" | head -n 10 >&2
            die "Incompatible system library ABI (requires glibc >= 2.34 and GTK4 >= 4.10)."
        fi
    fi

    # Check for SVG loader plugin (librsvg2-common / glycin)
    HAS_SVG_LOADER=0
    LDCONFIG_BIN=""
    if command -v ldconfig >/dev/null 2>&1; then
        LDCONFIG_BIN="$(command -v ldconfig)"
    elif [[ -x /usr/sbin/ldconfig ]]; then
        LDCONFIG_BIN="/usr/sbin/ldconfig"
    elif [[ -x /sbin/ldconfig ]]; then
        LDCONFIG_BIN="/sbin/ldconfig"
    fi

    if [[ -n "${LDCONFIG_BIN}" ]] && "${LDCONFIG_BIN}" -p 2>/dev/null | grep -q "librsvg-2.so"; then
        HAS_SVG_LOADER=1
    elif [[ -d /usr/lib/glycin-loaders ]] || [[ -d /usr/libexec/glycin-loaders ]]; then
        HAS_SVG_LOADER=1
    else
        for loader_glob in /usr/lib/*/gdk-pixbuf-2.0/*/loaders/*svg*.so /usr/lib/gdk-pixbuf-2.0/*/loaders/*svg*.so; do
            if [[ -e "${loader_glob}" ]]; then
                HAS_SVG_LOADER=1
                break
            fi
        done
    fi
    if [[ "${HAS_SVG_LOADER}" -eq 0 ]]; then
        warn "SVG GdkPixbuf loader ('librsvg2-common') was not detected. Built-in fallback icons will work, but installing 'librsvg2-common' is recommended for crisp in-app vector icons."
    fi
fi

STAGE_PREFIX="${DESTDIR}${PREFIX}"
BIN_DIR="${STAGE_PREFIX}/bin"
APP_DIR="${STAGE_PREFIX}/share/applications"
ICON_BASE="${STAGE_PREFIX}/share/icons/hicolor"

install_atomic() {
    local mode="$1"
    local src="$2"
    local dst="$3"
    local dst_dir
    dst_dir="$(dirname "${dst}")"
    mkdir -p "${dst_dir}"
    if [[ -L "${dst_dir}" ]]; then
        die "Refusing to install into symlinked directory '${dst_dir}'."
    fi
    if [[ -L "${dst}" ]]; then
        die "Refusing to overwrite symlink '${dst}'."
    fi
    local tmp_dst="${dst}.banyux-tmp.$$"
    rm -f "${tmp_dst}"
    install -m "${mode}" "${src}" "${tmp_dst}"
    mv -f "${tmp_dst}" "${dst}"
}

info "Installing binary to ${BIN_DIR}/${BIN_NAME}..."
install_atomic 0755 "${BINARY_SRC}" "${BIN_DIR}/${BIN_NAME}"

# Install companion BANYUX System Tuner CLI, narrowly-scoped helper, and Polkit policy when present
BIN_SRC_DIR="$(cd "$(dirname "${BINARY_SRC}")" && pwd)"
TUNER_CLI_SRC=""
for cand in "${BIN_SRC_DIR}/banyux-tuner" "${REPO_ROOT}/banyux-tuner" "${REPO_ROOT}/target/release/banyux-tuner"; do
    if [[ -f "${cand}" && -x "${cand}" ]]; then
        TUNER_CLI_SRC="${cand}"
        break
    fi
done
if [[ -n "${TUNER_CLI_SRC}" ]]; then
    info "Installing System Tuner CLI to ${BIN_DIR}/banyux-tuner..."
    install_atomic 0755 "${TUNER_CLI_SRC}" "${BIN_DIR}/banyux-tuner"
fi

if [[ "${USER_MODE}" -eq 0 ]]; then
    TUNER_HELPER_SRC=""
    for cand in "${BIN_SRC_DIR}/banyux-tuner-helper" "${REPO_ROOT}/banyux-tuner-helper" "${REPO_ROOT}/target/release/banyux-tuner-helper"; do
        if [[ -f "${cand}" && -x "${cand}" ]]; then
            TUNER_HELPER_SRC="${cand}"
            break
        fi
    done
    if [[ -n "${TUNER_HELPER_SRC}" ]]; then
        info "Installing System Tuner privileged helper to ${STAGE_PREFIX}/libexec/banyux-tuner-helper..."
        install_atomic 0755 "${TUNER_HELPER_SRC}" "${STAGE_PREFIX}/libexec/banyux-tuner-helper"
    fi

    POLICY_SRC="${REPO_ROOT}/packaging/polkit/org.banyux.SystemTuner.policy"
    if [[ -f "${POLICY_SRC}" ]]; then
        info "Installing Polkit policy to ${STAGE_PREFIX}/share/polkit-1/actions/org.banyux.SystemTuner.policy..."
        install_atomic 0644 "${POLICY_SRC}" "${STAGE_PREFIX}/share/polkit-1/actions/org.banyux.SystemTuner.policy"
    fi
fi

info "Installing hicolor PNG (16x16..512x512) and scalable SVG icons to ${ICON_BASE}..."
for sz in "${ICON_SIZES[@]}"; do
    install_atomic 0644 \
        "${HICOLOR_SRC}/${sz}x${sz}/apps/${APP_ID}.png" \
        "${ICON_BASE}/${sz}x${sz}/apps/${APP_ID}.png"
done
install_atomic 0644 \
    "${HICOLOR_SRC}/scalable/apps/${APP_ID}.svg" \
    "${ICON_BASE}/scalable/apps/${APP_ID}.svg"

# Remove legacy duplicate launcher filename if owned by BANYUX Control Center
LEGACY_DESKTOP="${APP_DIR}/${BIN_NAME}.desktop"
if [[ -f "${LEGACY_DESKTOP}" && ! -L "${LEGACY_DESKTOP}" ]]; then
    if grep -qE "(X-Banyux-AppId=${APP_ID}|Name=${APP_NAME})" "${LEGACY_DESKTOP}" 2>/dev/null; then
        info "Removing legacy duplicate launcher ${LEGACY_DESKTOP}..."
        rm -f "${LEGACY_DESKTOP}"
    fi
fi

# Render and validate canonical org.banyux.ControlCenter.desktop pointing to runtime binary
INSTALLED_BIN_PATH="${PREFIX}/bin/${BIN_NAME}"
DESKTOP_DST="${APP_DIR}/${APP_ID}.desktop"
mkdir -p "${APP_DIR}"
[[ ! -L "${DESKTOP_DST}" ]] || die "Refusing to overwrite symlinked desktop file '${DESKTOP_DST}'."

TMP_DESKTOP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/banyux-desktop.XXXXXX")"
TMP_DESKTOP="${TMP_DESKTOP_DIR}/${APP_ID}.desktop"

# Quote Exec= argument per FreeDesktop Desktop Entry Spec when path contains spaces or reserved chars
EXEC_FIELD="${INSTALLED_BIN_PATH//%/%%}"
if [[ "${EXEC_FIELD}" =~ [[:space:]\&\;\|\<\>\(\)\~\*\?\#\'\=] ]]; then
    EXEC_FIELD="\"${EXEC_FIELD}\""
fi

EXEC_VAL="${EXEC_FIELD}" TRYEXEC_VAL="${INSTALLED_BIN_PATH}" awk '
    /^Exec=/    { print "Exec=" ENVIRON["EXEC_VAL"]; next }
    /^TryExec=/ { print "TryExec=" ENVIRON["TRYEXEC_VAL"]; next }
    { print }
' "${DESKTOP_SRC}" > "${TMP_DESKTOP}"
chmod 0644 "${TMP_DESKTOP}"

if command -v desktop-file-validate >/dev/null 2>&1; then
    if ! desktop-file-validate "${TMP_DESKTOP}"; then
        die "Generated desktop entry failed desktop-file-validate check."
    fi
fi
install_atomic 0644 "${TMP_DESKTOP}" "${DESKTOP_DST}"
rm -rf "${TMP_DESKTOP_DIR}"
TMP_DESKTOP_DIR=""
info "Installed desktop launcher to ${DESKTOP_DST}."

# Refresh icon and desktop caches unless staging a package tree
if [[ "${NO_CACHE_UPDATE}" -eq 0 ]]; then
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [[ -f "${ICON_BASE}/index.theme" ]]; then
        gtk-update-icon-cache -q -f -t "${ICON_BASE}" 2>/dev/null || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q "${APP_DIR}" 2>/dev/null || true
    fi
fi

info "Successfully installed ${APP_NAME} (${APP_ID}) under ${PREFIX}."
if [[ "${USER_MODE}" -eq 1 ]] && [[ ":${PATH:-}:" != *":${BIN_DIR}:"* ]]; then
    info "Note: '${BIN_DIR}' is not in your shell PATH, but desktop menu launching uses '${INSTALLED_BIN_PATH}' directly."
fi

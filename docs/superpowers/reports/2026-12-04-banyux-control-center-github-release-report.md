# BANYUX Control Center — GitHub Release (`v0.1.0`) Preparation Report

- **Date:** 2026-12-04
- **Project:** BANYUX Control Center (`org.banyux.ControlCenter`)
- **Version / Target Tag:** `0.1.0` / `v0.1.0`
- **Release Title:** `BANYUX Control Center v0.1.0`
- **Branch:** `feat/stage-0-1-dashboard`
- **Release Preparation Commit:** `ce1924b` (`ce1924b968d433b83a326471e03c4b848aea77b8`)
- **Remote / Publication State:** **Prepared locally only** (`main` untouched at `2fcfd87`, no Git tag created yet, nothing pushed to `origin`, no GitHub Release published yet — awaiting explicit approval).

---

## 1. Release Asset Filenames, Sizes & SHA-256 Checksums

All 4 downloadable release assets have been built and verified in `target/release-assets/v0.1.0/` after confirming the actual binary ELF machine type (`Advanced Micro Devices X86-64` → `amd64`):

| Asset Filename | Size | SHA-256 Checksum | Contents / Purpose |
|---|---|---|---|
| `banyux-control-center_0.1.0_amd64.deb` | `1,185,434 B` (`1.13 MiB`) | `84c94a282a95027a7c2aa542e195f142e45c8ad740d794fec83ee4e49ef91aba` | Debian/Ubuntu `deb(5)` v2.0 binary package (`root:root`, `0755`/`0644` normalized modes, zero host cache files, `xz`-compressed `data.tar.xz`, `md5sums`, `postinst`/`postrm`, stripped `0755` binary, `.desktop` launcher, 8 PNG + scalable SVG `hicolor` icons, `GPL-3.0-or-later` `copyright`). |
| `banyux-control-center-linux-amd64.tar.gz` | `1,496,954 B` (`1.43 MiB`) | `3f5a3779fbf5a90bbab2fad1c7e32defaf515dccf5e97f07c5898271c999d83f` | Portable `x86_64` tarball unpacking `banyux-control-center-0.1.0-linux-amd64/` with stripped binary, `install.sh`, `uninstall.sh`, `scripts/`, `hicolor` icons, `.desktop` launcher, `INSTALL.md`, `README.md`, and `LICENSE` (`root:root` tar ownership). |
| `INSTALL.md` | `4,626 B` (`4.5 KiB`) | `c0655a07e421a0afe3911e45131baee6a596a36ab651dd3b80799d81476bec8d` | Concise end-user installation, SHA-256 verification, dependency, launch, and safe uninstallation guide (tracked at `packaging/release/INSTALL.md`). |
| `SHA256SUMS` | `288 B` | *(Manifest over the 3 files above)* | Standard `sha256sum` manifest with bare filenames (`sha256sum -c SHA256SUMS` verified `OK`). |

Prepared GitHub Release body markdown: `packaging/release/RELEASE_NOTES_v0.1.0.md`.

---

## 2. Build, Audit & Test Results

### Release Readiness Audit Findings
- **Architecture Verified:** `uname -m` = `x86_64` and `readelf -h` `Machine` = `Advanced Micro Devices X86-64` (`ELF64` LSB PIE).
- **Dynamic ABI Audit (`readelf -V`, `nm -D -u`):** Highest non-weak `libc.so.6` symbol version is `GLIBC_2.34` (`GLIBC_2.39` weak); newest GTK4 symbols are `gtk_file_dialog_*` (`GTK 4.10`). Zero `GTK > 4.10` or `GLib > 2.76` symbols are referenced.
- **Developer Path & Ownership Audit:** Stripped release binary (`2.8 MiB`) has **`0`** `/home/` strings (`strings ... | grep -c '/home/' == 0`). Both `.deb` and `.tar.gz` archives normalize all tar member ownership to `root/root` (`0/0`), leaking zero local developer usernames or UIDs.
- **Secrets Audit:** `git grep` and `git ls-files` confirmed zero tokens, API keys, `.env` files, private keys, or personal user configs in the repository or release bundles.

### Automated Verification Suite Results

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt -- --check` | **PASS** |
| Strict Clippy | `cargo clippy --offline --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Library Unit Tests | `cargo test --offline --lib` | **PASS** (`83 passed; 0 failed`) |
| Binary Metadata Tests | `cargo test --offline --bins` | **PASS** (`3 passed; 0 failed`) |
| Telemetry Integration Tests | `cargo test --offline --test telemetry_integration` | **PASS** (`4 passed; 0 failed`) |
| GTK4 Lifecycle & Identity (`Xvfb`) | `xvfb-run -a cargo test --offline --test gtk_lifecycle` | **PASS** |
| Native Installer Workflow (12 Steps) | `cargo test --offline --test installer_workflow` | **PASS** (`1 passed; 0 failed`) |
| Release Packaging & CI Workflow Test | `cargo test --offline --test release_packaging` | **PASS** (`1 passed; 0 failed` — validates `.deb` `ar`/control/`md5sums`/data, standalone `.tar.gz` install/uninstall without `cargo`, `SHA256SUMS`, `INSTALL.md`, release notes, and workflow YAML) |
| Shell Syntax Check | `bash -n scripts/*.sh` | **PASS** |
| Workflow YAML Parse | Python `yaml.safe_load('.github/workflows/release.yml')` | **PASS** |
| Checksum Verification | `(cd target/release-assets/v0.1.0 && sha256sum -c SHA256SUMS)` | **PASS** (`3/3 OK`) |

---

## 3. Package Dependency Information

### Debian / Ubuntu `.deb` Control Metadata (`DEBIAN/control`)
- **`Package`:** `banyux-control-center`
- **`Version`:** `0.1.0`
- **`Architecture`:** `amd64`
- **`Depends`:** `libc6 (>= 2.34), libgtk-4-1 (>= 4.10), libcairo2, libglib2.0-0t64 (>= 2.76) | libglib2.0-0 (>= 2.76), libgcc-s1 (>= 4.2), librsvg2-common`
- **`Recommends`:** `desktop-file-utils, xdg-desktop-portal-gtk | xdg-desktop-portal, gsettings-desktop-schemas`

### Shared Libraries Linked by `banyux-control-center` (`DT_NEEDED`)
1. `libgtk-4.so.1` (`GTK >= 4.10`)
2. `libcairo.so.2`
3. `libgio-2.0.so.0`
4. `libgobject-2.0.so.0`
5. `libglib-2.0.so.0`
6. `libgcc_s.so.1` (`GCC_4.2.0`)
7. `libc.so.6` (`glibc >= 2.34`)

---

## 4. GitHub Actions Workflow Status

- **Workflow File:** `.github/workflows/release.yml` (implemented and committed locally; **not yet pushed or triggered on GitHub**).
- **Trigger:** Runs automatically when a semantic version tag matching `v[0-9]+.[0-9]+.[0-9]*` (such as `v0.1.0`) is pushed.
- **Security & Least Privilege:**
  - Top-level `permissions: {}` (deny-all default).
  - Job 1 (`build-and-verify`, `ubuntu-24.04`): Runs with `permissions: contents: read`; verifies Git tag matches `Cargo.toml` version; runs `cargo fmt --check`, strict `clippy -D warnings`, all unit/integration/`Xvfb` GTK4/installer/packaging tests; builds `.deb`, `.tar.gz`, `INSTALL.md`, and `SHA256SUMS` natively on Ubuntu 24.04 LTS; runs `dpkg-deb --info` and a live `sudo apt-get install -y ./banyux-control-center_0.1.0_amd64.deb` smoke test; fails immediately if any gate fails.
  - Job 2 (`publish-release`, `ubuntu-24.04`, `needs: build-and-verify`): Elevates only `permissions: contents: write`, re-verifies `sha256sum -c SHA256SUMS`, and publishes the release + all 4 assets via GitHub's preinstalled `gh` CLI using `${{ secrets.GITHUB_TOKEN }}` with `packaging/release/RELEASE_NOTES_v0.1.0.md`. Zero hardcoded credentials or personal access tokens.

---

## 5. Tag & Version Recommendations

- **Recommended Initial Release Tag:** `v0.1.0` (annotated Git tag matching `version = "0.1.0"` in `Cargo.toml`).
- **Release Title:** `BANYUX Control Center v0.1.0`
- **Versioning Policy:** Follow Semantic Versioning (`vMAJOR.MINOR.PATCH`). Always bump `version` in `Cargo.toml` and add `packaging/release/RELEASE_NOTES_vX.Y.Z.md` before tagging `vX.Y.Z` (`.github/workflows/release.yml` enforces tag-to-`Cargo.toml` version matching automatically).

---

## 6. Exact Commands Needed to Publish the Release (After Approval)

### Recommended Path A — Automated Ubuntu 24.04 Build & Release via GitHub Actions

Once you approve merging `feat/stage-0-1-dashboard` into `main` and pushing to GitHub (`origin` → `git@github.com:muktiaji13/banyux-control-panel.git`), pushing tag `v0.1.0` will automatically build on a clean `ubuntu-24.04` runner, run every test + `apt` install check, and publish the GitHub Release with all 4 assets:

```bash
cd /home/mukti/Projects/SO/banyux-control-center

# 1. Fast-forward main to feat/stage-0-1-dashboard
git checkout main
git merge --ff-only feat/stage-0-1-dashboard

# 2. Push main to GitHub
git push origin main

# 3. Create annotated tag v0.1.0 and push it to trigger .github/workflows/release.yml
git tag -a v0.1.0 -m "BANYUX Control Center v0.1.0"
git push origin v0.1.0
```

### Alternative Path B — Upload the Locally Prepared Assets Directly (`gh` CLI or Web UI)

If you prefer to upload the 4 locally generated files in `target/release-assets/v0.1.0/` directly without waiting for GitHub Actions:

```bash
cd /home/mukti/Projects/SO/banyux-control-center

# Ensure gh CLI is installed and authenticated (gh auth login), after pushing main & tag v0.1.0:
gh release create v0.1.0 \
  target/release-assets/v0.1.0/banyux-control-center_0.1.0_amd64.deb \
  target/release-assets/v0.1.0/banyux-control-center-linux-amd64.tar.gz \
  target/release-assets/v0.1.0/SHA256SUMS \
  target/release-assets/v0.1.0/INSTALL.md \
  --verify-tag \
  --title "BANYUX Control Center v0.1.0" \
  --notes-file packaging/release/RELEASE_NOTES_v0.1.0.md
```

*(Or in the GitHub Web UI under **Releases → Draft a new release**, select tag `v0.1.0`, set title `BANYUX Control Center v0.1.0`, paste `packaging/release/RELEASE_NOTES_v0.1.0.md`, and attach the 4 files from `target/release-assets/v0.1.0/`.)*

---

## 7. Remaining Manual Steps

1. **Review & Approve Branch Merge / Push:** Confirm you are ready to merge `feat/stage-0-1-dashboard` into `main` and push `main` + `v0.1.0` to `origin`.
2. **Verify GitHub Actions Repository Setting (One-Time Check):** In GitHub repository **Settings → Actions → General → Workflow permissions**, confirm Actions is enabled (note `.github/workflows/release.yml` explicitly declares `permissions: contents: write` on the `publish-release` job, which works even when the repository default is restricted to read-only).
3. **Post-Release Smoke Check on Live Ubuntu 24.04 Desktop:** Download `banyux-control-center_0.1.0_amd64.deb` + `SHA256SUMS` from the published GitHub Release page, run `sha256sum -c --ignore-missing SHA256SUMS`, install with `sudo apt install ./banyux-control-center_0.1.0_amd64.deb`, and launch **BANYUX Control Center** from GNOME Application Search.

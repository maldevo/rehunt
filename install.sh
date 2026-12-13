#!/usr/bin/env bash
#
# install.sh — environment bootstrap for Rehunt.
#
# Installs what rehunt.py's recon pipeline needs on a fresh Debian / Ubuntu /
# Kali host:
#   * APT base packages (build tools, Chromium, libpcap)
#   * Go and the external recon binaries
#   * Python virtualenv + requirements.txt
#   * Optional Playwright Chromium
#
# Safe to re-run: steps are idempotent and non-fatal failures only warn.
#
# Usage:
#   ./install.sh                    # full Rehunt bootstrap
#   ./install.sh --no-apt           # skip apt (no sudo / already provisioned)
#
set -uo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_DIR}/.venv"
DO_APT=1

for arg in "$@"; do
  case "$arg" in
    --no-apt) DO_APT=0 ;;
    -h|--help) grep '^#' "$0" | sed 's/^#//'; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 1 ;;
  esac
done

c_g='\033[1;32m'; c_y='\033[1;33m'; c_r='\033[1;31m'; c_b='\033[1;34m'; c_0='\033[0m'
info() { echo -e "${c_b}[*]${c_0} $*"; }
ok()   { echo -e "${c_g}[+]${c_0} $*"; }
warn() { echo -e "${c_y}[!]${c_0} $*"; }
err()  { echo -e "${c_r}[-]${c_0} $*" >&2; }
section() { echo; echo -e "${c_b}══════════════════════════════════════════════════════════${c_0}"; echo -e "${c_b}  $*${c_0}"; echo -e "${c_b}══════════════════════════════════════════════════════════${c_0}"; }

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi
have() { command -v "$1" >/dev/null 2>&1; }

# ── 1. APT base packages ─────────────────────────────────────────────────────
apt_stage() {
  section "1/7  APT base packages"
  if ! have apt-get; then
    warn "apt-get not found — non-Debian system. Install base packages manually."
    return
  fi
  $SUDO apt-get update -y
  $SUDO apt-get install -y --no-install-recommends \
    git curl wget unzip zip make gcc g++ build-essential ca-certificates gnupg \
    python3 python3-pip python3-venv python3-full \
    golang-go libpcap-dev jq \
    chromium chromium-driver 2>/dev/null \
    || $SUDO apt-get install -y --no-install-recommends chromium-browser 2>/dev/null \
    || warn "Chromium package unavailable — Playwright ships its own browser."
  ok "APT base packages installed."
}

# ── 2. Go toolchain ──────────────────────────────────────────────────────────
GO_BIN=""
setup_go() {
  section "2/7  Go toolchain"
  if ! have go; then
    err "Go is not installed and apt could not provide it. Install Go 1.21+ and re-run."
    return 1
  fi
  GO_BIN="$(go env GOPATH)/bin"
  mkdir -p "$GO_BIN"
  export PATH="$PATH:$GO_BIN"
  ok "Go $(go version | awk '{print $3}')  (GOPATH bin: $GO_BIN)"
}

# ── 3. Python virtualenv ─────────────────────────────────────────────────────
setup_python() {
  section "3/7  Python virtualenv"
  if [ ! -d "$VENV_DIR" ]; then
    python3 -m venv "$VENV_DIR" || { err "venv creation failed"; return 1; }
    ok "Created virtualenv at .venv"
  else
    ok "Reusing existing .venv"
  fi
  # shellcheck disable=SC1091
  source "$VENV_DIR/bin/activate"
  python -m pip install --upgrade pip wheel setuptools
  python -m pip install -r "$PROJECT_DIR/requirements.txt"
  python -m pip install --no-deps --no-build-isolation -e "$PROJECT_DIR"
  ok "Python requirements and rehunt entry point installed."

  if [ ! -f "$PROJECT_DIR/.env" ] && [ -f "$PROJECT_DIR/.env.example" ]; then
    cp "$PROJECT_DIR/.env.example" "$PROJECT_DIR/.env"
    chmod 600 "$PROJECT_DIR/.env"
    ok "Created .env from .env.example (fill in API keys as needed)."
  fi
}

# ── 4. Playwright Chromium ───────────────────────────────────────────────────
setup_playwright() {
  section "4/7  Playwright Chromium"
  # shellcheck disable=SC1091
  source "$VENV_DIR/bin/activate"
  if [ -n "$SUDO" ]; then
    $SUDO "$VENV_DIR/bin/python" -m playwright install-deps 2>/dev/null \
      || warn "playwright install-deps skipped (non-fatal)"
  else
    python -m playwright install-deps 2>/dev/null || true
  fi
  python -m playwright install chromium \
    || warn "Playwright browser download failed (re-run: playwright install chromium)"
  ok "Playwright Chromium ready."
}

# ── 5. Go recon tools ────────────────────────────────────────────────────────
go_tools() {
  section "5/7  Go recon tools"
  [ -z "$GO_BIN" ] && { warn "Go not set up — skipping Go tools."; return; }
  export GOFLAGS=-buildvcs=false
  local tools=(
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
    "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "github.com/projectdiscovery/katana/cmd/katana@latest"
    "github.com/lc/gau/v2/cmd/gau@latest"
    "github.com/tomnomnom/waybackurls@latest"
    "github.com/tomnomnom/assetfinder@latest"
    "github.com/jaeles-project/gospider@latest"
    "github.com/hakluke/hakrawler@latest"
    "github.com/sensepost/gowitness@latest"
  )
  for t in "${tools[@]}"; do
    local name="${t%@*}"; name="${name##*/}"
    if have "$name"; then
      ok "$name already installed"
    else
      info "go install $t"
      go install -v "$t" 2>/dev/null && ok "$name installed" || warn "$name FAILED (re-run manually)"
    fi
  done
}

# ── 6. Standalone tools ──────────────────────────────────────────────────────
standalone_tools() {
  section "6/6  Standalone tools (findomain, waymore, gitleaks)"

  if ! have findomain; then
    local tmp; tmp="$(mktemp -d)"
    if curl -fsSL -o "$tmp/f.zip" https://github.com/findomain/findomain/releases/latest/download/findomain-linux.zip 2>/dev/null; then
      unzip -o -q "$tmp/f.zip" -d "$tmp" && chmod +x "$tmp/findomain" \
        && $SUDO mv "$tmp/findomain" /usr/local/bin/ && ok "findomain installed"
    else warn "findomain download failed"; fi
    rm -rf "$tmp"
  else ok "findomain already installed"; fi

  if ! have gitleaks; then
    $SUDO apt-get install -y gitleaks 2>/dev/null \
      || go install -v github.com/gitleaks/gitleaks/v8@latest 2>/dev/null \
      || warn "gitleaks install failed"
    have gitleaks && ok "gitleaks installed"
  else ok "gitleaks already installed"; fi
}

# ── PATH persistence ─────────────────────────────────────────────────────────
persist_path() {
  local line='export PATH="$PATH:$(go env GOPATH 2>/dev/null)/bin:/usr/local/bin"'
  for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
    [ -f "$rc" ] || continue
    grep -qF 'go env GOPATH' "$rc" 2>/dev/null || echo "$line" >> "$rc"
  done
  ok "PATH persisted to shell rc files."
}

# ── Verification ─────────────────────────────────────────────────────────────
verify() {
  section "Verification"
  local bins=(subfinder dnsx naabu httpx katana gau waybackurls assetfinder \
              gospider hakrawler gowitness findomain gitleaks)
  local missing=()
  for b in "${bins[@]}"; do
    if have "$b"; then printf "  ${c_g}✓${c_0} %s\n" "$b"; else printf "  ${c_r}✗${c_0} %s\n" "$b"; missing+=("$b"); fi
  done
  echo
  info "Python modules (in .venv):"
  "$VENV_DIR/bin/python" - <<'PY' 2>/dev/null || warn "venv python check failed"
import importlib
for m in ["requests", "httpx", "socks", "yaml", "jsbeautifier",
          "playwright", "certifi", "boto3"]:
    try:
        importlib.import_module(m)
        print("  \033[1;32m✓\033[0m", m)
    except Exception:
        print("  \033[1;31m✗\033[0m", m)
PY
  echo
  if [ "${#missing[@]}" -gt 0 ]; then
    warn "Missing CLI tools: ${missing[*]}"
    warn "Open a new shell (PATH updated) or re-run the specific 'go install' lines."
  else
    ok "All CLI tools present."
  fi
}

# ── Run ─────────────────────────────────────────────────────────────────────
section "Rehunt bootstrap  →  ${PROJECT_DIR}"
[ "$DO_APT" -eq 1 ] && apt_stage || warn "apt stage skipped (--no-apt)"
setup_go
setup_python
setup_playwright
go_tools
standalone_tools
persist_path
verify

section "Done"
info "Next: rehunt recon example.com"

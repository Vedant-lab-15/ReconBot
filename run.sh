#!/usr/bin/env bash
# =============================================================================
# ReconBot — One-command setup and launcher
# Usage:
#   ./run.sh                        → interactive menu
#   ./run.sh scan example.com       → run a scan directly
#   ./run.sh dashboard              → launch Streamlit web UI
#   ./run.sh test                   → run the test suite
# =============================================================================

set -euo pipefail

# ── Colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
RESET='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"
PYTHON_BIN=""

# ── Banner ────────────────────────────────────────────────────────────────────
print_banner() {
  echo -e "${CYAN}"
  echo '██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██████╗  ██████╗ ████████╗'
  echo '██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔══██╗██╔═══██╗╚══██╔══╝'
  echo '██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║██████╔╝██║   ██║   ██║   '
  echo '██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██╔══██╗██║   ██║   ██║   '
  echo '██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██████╔╝╚██████╔╝   ██║   '
  echo '╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═════╝  ╚═════╝    ╚═╝   '
  echo -e "${RESET}"
  echo -e "${BOLD}  Automated Passive Reconnaissance Framework${RESET}"
  echo ""
}

# ── Helpers ───────────────────────────────────────────────────────────────────
info()    { echo -e "${CYAN}[*]${RESET} $*"; }
success() { echo -e "${GREEN}[✓]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
error()   { echo -e "${RED}[✗]${RESET} $*"; exit 1; }

# ── Find Python 3.10+ ─────────────────────────────────────────────────────────
find_python() {
  for cmd in python3.12 python3.11 python3.10 python3; do
    if command -v "$cmd" &>/dev/null; then
      version=$("$cmd" -c 'import sys; print(sys.version_info[:2])')
      if "$cmd" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' 2>/dev/null; then
        PYTHON_BIN="$cmd"
        return 0
      fi
    fi
  done
  error "Python 3.10+ is required. Please install it and try again."
}

# ── Setup virtual environment ─────────────────────────────────────────────────
setup_venv() {
  if [ ! -d "$VENV_DIR" ]; then
    info "Creating virtual environment..."
    "$PYTHON_BIN" -m venv "$VENV_DIR"
    success "Virtual environment created at .venv/"
  else
    info "Virtual environment already exists, skipping creation."
  fi
}

# ── Activate venv ─────────────────────────────────────────────────────────────
activate_venv() {
  # shellcheck disable=SC1091
  source "$VENV_DIR/bin/activate"
  PYTHON_BIN="$VENV_DIR/bin/python"
}

# ── Install dependencies ──────────────────────────────────────────────────────
install_deps() {
  local pip="$VENV_DIR/bin/pip"

  # Check if already installed by testing a key package
  if "$VENV_DIR/bin/python" -c "import reconbot" 2>/dev/null; then
    info "Dependencies already installed, skipping."
    return 0
  fi

  info "Installing dependencies (this may take a minute)..."
  "$pip" install --quiet --upgrade pip
  "$pip" install --quiet -r "$SCRIPT_DIR/requirements.txt"
  "$pip" install --quiet -e "$SCRIPT_DIR"
  success "Dependencies installed."
}

# ── Copy .env if missing ──────────────────────────────────────────────────────
setup_env() {
  if [ ! -f "$SCRIPT_DIR/.env" ]; then
    cp "$SCRIPT_DIR/.env.example" "$SCRIPT_DIR/.env"
    warn ".env created from .env.example — add your API keys for full functionality."
    warn "Edit: $SCRIPT_DIR/.env"
    echo ""
  fi
}

# ── Create scans output dir ───────────────────────────────────────────────────
setup_dirs() {
  mkdir -p "$SCRIPT_DIR/scans"
}

# ── Full setup ────────────────────────────────────────────────────────────────
do_setup() {
  find_python
  setup_venv
  activate_venv
  install_deps
  setup_env
  setup_dirs
}

# ── Run a scan ────────────────────────────────────────────────────────────────
cmd_scan() {
  local domain="${1:-}"
  local extra_args="${*:2}"

  if [ -z "$domain" ]; then
    echo -ne "${BOLD}Enter target domain (e.g. example.com): ${RESET}"
    read -r domain
  fi

  if [ -z "$domain" ]; then
    error "No domain provided."
  fi

  info "Starting scan for: ${BOLD}$domain${RESET}"
  "$VENV_DIR/bin/reconbot" scan "$domain" $extra_args
}

# ── Run multi-domain scan ─────────────────────────────────────────────────────
cmd_multi() {
  local file="${1:-}"

  if [ -z "$file" ]; then
    echo -ne "${BOLD}Enter path to domains file: ${RESET}"
    read -r file
  fi

  [ -f "$file" ] || error "File not found: $file"
  "$VENV_DIR/bin/reconbot" multi "$file"
}

# ── Launch dashboard ──────────────────────────────────────────────────────────
cmd_dashboard() {
  info "Starting Streamlit dashboard at http://localhost:8501"
  info "Press Ctrl+C to stop."
  echo ""
  "$VENV_DIR/bin/streamlit" run "$SCRIPT_DIR/dashboard.py" \
    --server.port 8501 \
    --server.address 0.0.0.0 \
    --browser.gatherUsageStats false
}

# ── Run tests ─────────────────────────────────────────────────────────────────
cmd_test() {
  info "Running test suite..."
  "$VENV_DIR/bin/python" -m pytest "$SCRIPT_DIR/tests/" -v --tb=short
}

# ── View scan history ─────────────────────────────────────────────────────────
cmd_history() {
  "$VENV_DIR/bin/reconbot" history "${@}"
}

# ── Interactive menu ──────────────────────────────────────────────────────────
show_menu() {
  echo -e "${BOLD}What would you like to do?${RESET}"
  echo ""
  echo "  1) Scan a domain"
  echo "  2) Scan a domain (with PDF export)"
  echo "  3) Scan multiple domains from file"
  echo "  4) Launch web dashboard"
  echo "  5) View scan history"
  echo "  6) Run tests"
  echo "  7) Exit"
  echo ""
  echo -ne "${BOLD}Choice [1-7]: ${RESET}"
  read -r choice

  case "$choice" in
    1) cmd_scan ;;
    2)
      echo -ne "${BOLD}Enter target domain: ${RESET}"
      read -r domain
      cmd_scan "$domain" --pdf
      ;;
    3) cmd_multi ;;
    4) cmd_dashboard ;;
    5) cmd_history ;;
    6) cmd_test ;;
    7) echo "Bye."; exit 0 ;;
    *) warn "Invalid choice."; show_menu ;;
  esac
}

# ── Entry point ───────────────────────────────────────────────────────────────
main() {
  print_banner
  do_setup

  # If arguments passed, run directly without menu
  case "${1:-}" in
    scan)      shift; cmd_scan "$@" ;;
    multi)     shift; cmd_multi "$@" ;;
    dashboard) cmd_dashboard ;;
    test)      cmd_test ;;
    history)   shift; cmd_history "$@" ;;
    "")        show_menu ;;
    *)
      warn "Unknown command: $1"
      echo ""
      echo "Usage: ./run.sh [scan <domain>|multi <file>|dashboard|test|history]"
      exit 1
      ;;
  esac
}

main "$@"

#!/usr/bin/env bash
#
# rl-d installer - puts an `rl-d` command on your PATH.
# Prefers pipx (isolated); falls back to a local venv + symlink.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${HOME}/.local/bin"

say() { printf '  %s\n' "$*"; }

if command -v pipx >/dev/null 2>&1; then
    say "Installing rl-d via pipx..."
    pipx install --force "${SCRIPT_DIR}"
    pipx ensurepath >/dev/null 2>&1 || true
    say ""
    say "✔ Installed.  Run:  rl-d --help"
    say "  (open a new terminal if 'rl-d' isn't found yet)"
else
    say "pipx not found - installing into a local venv + symlink..."
    VENV="${HOME}/.local/share/rl-d/venv"
    mkdir -p "${BIN}"
    if ! python3 -m venv --clear "${VENV}" >/dev/null 2>&1; then
        say "✖ Error: 'python3 -m venv' failed (on Debian/Ubuntu, install: sudo apt install python3-venv)"
        exit 1
    fi
    "${VENV}/bin/pip" install -q --upgrade pip
    "${VENV}/bin/pip" install -q "${SCRIPT_DIR}"
    ln -sf "${VENV}/bin/rl-d" "${BIN}/rl-d"
    say ""
    say "✔ Installed to ${BIN}/rl-d"
    case ":${PATH}:" in
        *":${BIN}:"*) ;;
        *)
            RC_FILE="~/.bashrc"
            case "${SHELL:-}" in
                */zsh)  RC_FILE="~/.zshrc" ;;
                */fish) RC_FILE="~/.config/fish/config.fish" ;;
            esac
            say "⚠ Add ${BIN} to your PATH, then reopen your shell:"
            say "    echo 'export PATH=\"${BIN}:\$PATH\"' >> ${RC_FILE}"
            ;;
    esac
    say "  Run:  rl-d --help"
fi

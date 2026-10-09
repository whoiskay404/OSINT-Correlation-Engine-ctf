#!/usr/bin/env bash
# Install the OSINT Correlation Engine and the native recon tools it prefers.
#
#   sudo ./scripts/install-kali.sh          # engine + tools + python fallbacks
#   ./scripts/install-kali.sh --no-fallbacks
#   ./scripts/install-kali.sh --minimal     # engine + Python fallbacks only
#
# Every apt package below maps to an entry in osint/tools.py NATIVE_TOOLS.
# The engine degrades gracefully when a binary is missing, but it is faster and
# more complete with them present.

set -euo pipefail

WITH_FALLBACKS=1
WITH_TOOLS=1

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# The header recommends `sudo ./scripts/install-kali.sh`, and sudo rewrites HOME
# to /root. Install the venv into the invoking user's home instead, otherwise the
# `source` line printed at the end is useless to the person who ran it.
if [ -n "${SUDO_USER:-}" ]; then
    SUDO_HOME="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"
    if [ -n "$SUDO_HOME" ]; then
        HOME="$SUDO_HOME"
    else
        warn "could not resolve the home directory for $SUDO_USER; using \$HOME"
    fi
fi
export HOME
VENV_DIR="${OSINT_VENV:-$HOME/.venvs/osint}"

while [ $# -gt 0 ]; do
    case "$1" in
        --no-fallbacks) WITH_FALLBACKS=0; shift ;;
        --minimal)      WITH_TOOLS=0; shift ;;
        -h|--help)
            # Print the contiguous comment block after the shebang, so the
            # help text cannot drift out of sync with the header.
            awk 'NR>1 && /^#/ { sub(/^# ?/, ""); print; next } NR>1 { exit }' "$0"
            exit 0 ;;
        *) die "unknown option: $1 (try --help)" ;;
    esac
done

# NB: the "native tools need root" warning lives in maybe_install_native, so it
# only appears when native tools are actually wanted (not under --minimal).

# apt package -> the engine's key in NATIVE_TOOLS
APT_PACKAGES=(
    dnsutils          # dig, host
    whois             # domain registration data
    openssl           # TLS certificates
    curl              # HTTP headers and redirect chains
    wget
    binutils          # strings
    file
    poppler-utils     # pdfinfo
    libimage-exiftool-perl
    exifread
    ripgrep
    sqlite3
)

# Heavier enumeration tools, installed separately so a slow mirror cannot block
# the essentials above.
OPTIONAL_PACKAGES=(
    amass
    subfinder
    theharvester
)

install_native() {
    log "Refreshing apt package lists"
    apt-get update -qq

    log "Installing core recon tools"
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${APT_PACKAGES[@]}"

    log "Installing optional enumeration tools (this can take a while)"
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        "${OPTIONAL_PACKAGES[@]}" || warn "some optional packages were unavailable; skipping"
}

install_engine() {
    command -v python3 >/dev/null || die "python3 is required"
    python3 - <<'PY' || die "Python 3.10 or newer is required"
import sys
raise SystemExit(0 if sys.version_info >= (3, 10) else 1)
PY

    if [ ! -d "$VENV_DIR" ]; then
        log "Creating virtualenv at $VENV_DIR"
        python3 -m venv "$VENV_DIR"
    fi

    # shellcheck disable=SC1091
    . "$VENV_DIR/bin/activate"
    python -m pip install --quiet --upgrade pip wheel

    local source_dir
    source_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

    log "Installing the engine from $source_dir"
    if [ "$WITH_FALLBACKS" -eq 1 ]; then
        python -m pip install --quiet "$source_dir[fallbacks]"
    else
        python -m pip install --quiet "$source_dir"
    fi
}

maybe_install_native() {
    if [ "$WITH_TOOLS" -eq 0 ]; then
        log "Skipping native tools (--minimal)"
        return
    fi
    if [ "$(id -u)" -ne 0 ]; then
        warn "skipping native tools: re-run with sudo to install them"
        return
    fi
    install_native
}

main() {
    log "OSINT Correlation Engine installer"

    maybe_install_native
    install_engine

    # shellcheck disable=SC1091
    . "$VENV_DIR/bin/activate"
    log "Detected native tools"
    osint tools || warn "'osint tools' failed; check the install"

    cat <<EOF

Installed. Activate the environment and check your setup:

    source $VENV_DIR/bin/activate
    osint tools
    osint --help

Quick start:

    osint -w ~/ctf case new my-challenge
    osint -w ~/ctf scan ~/downloads/challenge-files --case my-challenge
    osint -w ~/ctf clues scan ./hint.txt --case my-challenge --record
    osint -w ~/ctf graph show --case my-challenge
    osint -w ~/ctf report --case my-challenge

EOF
}

main "$@"
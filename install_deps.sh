#!/usr/bin/env bash
# install_deps.sh - install recon-framework and the optional external tools it can drive.
#
# Everything here is optional: the passive built-in modules (dns_resolve, crtsh,
# leak_scanner) need only Python. Missing tools are reported and skipped at run time.
#
#   ./install_deps.sh            # Python package + apt tools + Go tools
#   ./install_deps.sh --no-go    # skip the Go toolchain and Go-based tools
#   ./install_deps.sh --wordlists  # also download SecLists (~1 GB) into ./wordlists
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOGDIR="${HERE}/logs"
mkdir -p "$LOGDIR"
LOGFILE="${LOGDIR}/install_$(date +%Y%m%d_%H%M%S).log"
exec > >(tee -a "$LOGFILE") 2>&1

WITH_GO=1
WITH_WORDLISTS=0
for arg in "$@"; do
    case "$arg" in
        --no-go) WITH_GO=0 ;;
        --wordlists) WITH_WORDLISTS=1 ;;
        -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

# Pinned versions of the Go tools (bump deliberately, then re-test).
SUBFINDER_VERSION="v2.17.0"
GITLEAKS_VERSION="v8.30.1"
AMASS_VERSION="latest"
TRUFFLEHOG_VERSION="latest"

SUDO=""
if [[ $EUID -ne 0 ]]; then SUDO="sudo"; fi

echo "[+] Installing the recon-framework Python package"
python3 -m pip install --upgrade "${HERE}"

if command -v apt-get >/dev/null 2>&1; then
    echo "[+] Installing apt packages (each one is optional)"
    $SUDO apt-get update
    # Package names differ between Debian/Ubuntu and Kali; install one at a time so a
    # package missing from this distribution does not abort the rest.
    for pkg in whois dnsutils nmap masscan whatweb snmp smtp-user-enum enum4linux-ng theharvester curl git; do
        if $SUDO apt-get install -y --no-install-recommends "$pkg"; then
            echo "    [ok] $pkg"
        else
            echo "    [--] $pkg not available from apt on this system; its module will be skipped"
        fi
    done
else
    echo "[!] apt-get not found; install whois, dig, nmap, etc. with your package manager"
fi

if [[ $WITH_GO -eq 1 ]]; then
    if ! command -v go >/dev/null 2>&1; then
        arch="$(uname -m)"
        case "$arch" in
            x86_64) goarch=amd64 ;;
            aarch64|arm64) goarch=arm64 ;;
            *) echo "[!] unsupported architecture $arch for the Go download; install Go manually"; exit 1 ;;
        esac
        go_version="$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -n1)"
        echo "[+] Installing ${go_version} (${goarch}) to /usr/local/go"
        curl -fsSL "https://go.dev/dl/${go_version}.linux-${goarch}.tar.gz" -o /tmp/go.tgz
        $SUDO rm -rf /usr/local/go
        $SUDO tar -C /usr/local -xzf /tmp/go.tgz
        rm -f /tmp/go.tgz
        export PATH="$PATH:/usr/local/go/bin"
        echo "[i] add /usr/local/go/bin and \$(go env GOPATH)/bin to your PATH"
    fi
    gopath="$(go env GOPATH)"
    export PATH="$PATH:${gopath}/bin"
    echo "[+] Installing Go tools"
    go install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}"
    go install "github.com/zricethezav/gitleaks/v8@${GITLEAKS_VERSION}"
    go install "github.com/owasp-amass/amass/v4/...@${AMASS_VERSION}" || echo "    [--] amass failed to build; amass_passive will be skipped"
    go install "github.com/trufflesecurity/trufflehog/v3@${TRUFFLEHOG_VERSION}" || echo "    [--] trufflehog failed to build; trufflehog will be skipped"
fi

if [[ $WITH_WORDLISTS -eq 1 && ! -d "${HERE}/wordlists/SecLists" ]]; then
    echo "[+] Downloading SecLists"
    mkdir -p "${HERE}/wordlists"
    git clone --depth 1 https://github.com/danielmiessler/SecLists.git "${HERE}/wordlists/SecLists"
fi

echo "[+] Done. Check what is available with: recon --list-modules"

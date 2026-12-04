#!/usr/bin/env bash
# Hardened Server Platform (HSP) — GPG-Signed Local APT Repository Builder (Staged Rings)
# Runs strictly on isolated hsp-build node; signing keys are NEVER committed to git or plain CI vars.
set -euo pipefail

REPO_ROOT="${1:-/srv/hsp-apt-repo}"
DEB_DIR="${2:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../dist" && pwd)}"
RING="${3:-pilot}"   # ci | internal | pilot | stable
GPG_KEY_ID="${HSP_GPG_KEY_ID:-}"

mkdir -p "$REPO_ROOT/dists/$RING/main/binary-amd64" "$REPO_ROOT/pool/main"

if ls "$DEB_DIR"/*.deb >/dev/null 2>&1; then
    cp -f "$DEB_DIR"/*.deb "$REPO_ROOT/pool/main/"
else
    echo "[HSP-REPO] No .deb files found in $DEB_DIR. Run 'make deb' first." >&2
    exit 1
fi

cd "$REPO_ROOT"
dpkg-scanpackages --arch amd64 pool/main > "dists/$RING/main/binary-amd64/Packages"
gzip -k -f "dists/$RING/main/binary-amd64/Packages"

apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="HSP" \
    -o APT::FTPArchive::Release::Label="Hardened Server Platform ($RING)" \
    -o APT::FTPArchive::Release::Suite="$RING" \
    -o APT::FTPArchive::Release::Codename="$RING" \
    -o APT::FTPArchive::Release::Architectures="amd64" \
    -o APT::FTPArchive::Release::Components="main" \
    release "dists/$RING" > "dists/$RING/Release"

if [[ -z "$GPG_KEY_ID" ]]; then
    echo "[HSP-REPO] Generating isolated lab GPG signing key (never use lab keys for commercial GA)..."
    gpg --batch --passphrase '' --quick-gen-key "HSP Lab Release Signing Key <release@hsp-project.local>" rsa4096 sign 1y || true
    GPG_KEY_ID=$(gpg --list-secret-keys --with-colons "release@hsp-project.local" | awk -F: '/^fpr:/ {print $10; exit}')
fi

gpg --batch --yes --default-key "$GPG_KEY_ID" -abs -o "dists/$RING/Release.gpg" "dists/$RING/Release"
gpg --batch --yes --default-key "$GPG_KEY_ID" --clearsign -o "dists/$RING/InRelease" "dists/$RING/Release"
gpg --armor --export "$GPG_KEY_ID" > "$REPO_ROOT/hsp-archive-keyring.asc"

echo "[HSP-REPO] Signed APT repository published at $REPO_ROOT (ring=$RING)"
echo "[HSP-REPO] Client verification: InRelease + Release.gpg + hsp-archive-keyring.asc ready."

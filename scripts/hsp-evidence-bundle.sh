#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Signed Per-Build Evidence Bundle Generator (17-item Bundle)
set -euo pipefail

ROLE="${1:-$(cat /etc/hsp/role 2>/dev/null || echo gw)}"
TS=$(date -u +"%Y%m%dT%H%M%SZ")
HOST=$(hostname)
OUT_BASE="/var/lib/hsp/evidence"
BUNDLE_DIR="$OUT_BASE/bundle-${HOST}-${ROLE}-${TS}"
mkdir -p "$BUNDLE_DIR"

echo "[HSP-EVIDENCE] Collecting 17-item audit evidence bundle at $BUNDLE_DIR..."

# 1-9. Run C11 hsp-ctl compliance verifier (OS, profile, pass/fail/exc, listening ports)
/usr/local/bin/hsp-ctl --role "$ROLE" --output "$BUNDLE_DIR/compliance-report.json" || true
cp -f "$BUNDLE_DIR/compliance-report.json" "$OUT_BASE/latest-compliance.json"

# 10. Installed package manifest
dpkg-query -W -f='${Package}=${Version} (${Architecture})\n' > "$BUNDLE_DIR/package-manifest.txt" 2>/dev/null || true

# 11. Listening port inventory
ss -tulnp > "$BUNDLE_DIR/listening-ports.txt" 2>/dev/null || true

# 12. Enabled service inventory
systemctl list-unit-files --state=enabled --no-pager > "$BUNDLE_DIR/enabled-services.txt" 2>/dev/null || true

# 13 & 15. SPDX 2.3 SBOM & SHA-256 provenance
bash /opt/hsp/build/sbom/generate-sbom.sh "$BUNDLE_DIR"

# 14. Security posture & exceptions copy
cp -f /etc/hsp/exceptions.json "$BUNDLE_DIR/exceptions.json" 2>/dev/null || true
aa-status > "$BUNDLE_DIR/apparmor-status.txt" 2>/dev/null || true
nft list ruleset > "$BUNDLE_DIR/nftables-ruleset.txt" 2>/dev/null || true
systemd-analyze security hsp-watch.service > "$BUNDLE_DIR/systemd-hardening-hsp-watch.txt" 2>/dev/null || true

# Redacted compliance summary via C11 hsp-collect
/usr/local/bin/hsp-collect --redact "$BUNDLE_DIR/compliance-report.json" "$BUNDLE_DIR/compliance-report.redacted.json"

# Compute cryptographic SHA-256 manifest of every file in bundle
(cd "$BUNDLE_DIR" && find . -maxdepth 1 -type f ! -name "SHA256SUMS" -exec sha256sum {} + > SHA256SUMS)

# Optional GPG detach-sign if release key exists
if gpg --list-secret-keys "release@hsp-project.local" >/dev/null 2>&1; then
    gpg --batch --yes --armor --detach-sign -o "$BUNDLE_DIR/SHA256SUMS.asc" "$BUNDLE_DIR/SHA256SUMS"
fi

echo "[HSP-EVIDENCE] Evidence bundle sealed: $BUNDLE_DIR"

#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Automated SPDX 2.3 SBOM & SHA-256 Provenance Generator
set -euo pipefail

OUT_DIR="${1:-/var/lib/hsp/evidence}"
mkdir -p "$OUT_DIR"

TS_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
HOST=$(hostname)
SBOM_FILE="$OUT_DIR/hsp-sbom.spdx.json"
PROV_FILE="$OUT_DIR/hsp-provenance.sha256.json"

python3 - "$SBOM_FILE" "$PROV_FILE" "$TS_UTC" "$HOST" <<'PYEOF'
import hashlib, json, os, subprocess, sys
from pathlib import Path

sbom_path, prov_path, ts_utc, host = sys.argv[1:5]

# Collect installed Debian packages via dpkg-query
pkgs = []
try:
    out = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\t${Status}\n"],
        text=True, stderr=subprocess.DEVNULL
    )
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and "installed" in parts[3]:
            pkgs.append({
                "SPDXID": f"SPDXRef-Package-{parts[0].replace('+','plus').replace('.','-').replace(':','-')}",
                "name": parts[0],
                "versionInfo": parts[1],
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "supplier": "Organization: Canonical / Ubuntu 24.04 LTS or HSP Local Repo",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:deb/ubuntu/{parts[0]}@{parts[1]}?arch={parts[2]}"
                }]
            })
except Exception:
    pass

sbom = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": f"HSP-Ubuntu-24.04-SBOM-{host}",
    "documentNamespace": f"https://hsp-project.local/spdx/{host}/{ts_utc}",
    "creationInfo": {
        "created": ts_utc,
        "creators": ["Tool: hsp-sbom-generator-1.0.0", "Organization: Hardened Server Platform (HSP)"],
        "comment": "Generated from dpkg-query; no formal SLSA certification claimed."
    },
    "packages": pkgs,
}
Path(sbom_path).write_text(json.dumps(sbom, indent=2), encoding="utf-8")

# Compute SHA-256 provenance of HSP C11 binaries and critical policy files
artifacts = []
for p in [
    "/usr/local/bin/hsp-ctl",
    "/usr/local/bin/hsp-watch",
    "/usr/local/bin/hsp-collect",
    "/usr/local/bin/hsp-ai-bridge",
    "/etc/hsp/control-catalogue.json",
    "/etc/nftables.conf",
    "/etc/sysctl.d/99-hsp-hardening.conf",
    sbom_path,
]:
    fp = Path(p)
    if fp.is_file():
        h = hashlib.sha256(fp.read_bytes()).hexdigest()
        artifacts.append({"path": p, "sha256": h, "size_bytes": fp.stat().st_size})

prov = {
    "product": "Hardened Server Platform (HSP)",
    "version": "1.0.0-rc1",
    "generated_utc": ts_utc,
    "host": host,
    "slsa_claim": "None (verifiable SHA-256 provenance manifest; formal SLSA level not claimed)",
    "artifacts": artifacts,
}
Path(prov_path).write_text(json.dumps(prov, indent=2), encoding="utf-8")
print(f"[HSP-SBOM] Wrote {len(pkgs)} packages to {sbom_path} and {len(artifacts)} hashes to {prov_path}")
PYEOF

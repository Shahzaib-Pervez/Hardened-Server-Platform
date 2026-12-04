#!/usr/bin/env bash
set -euo pipefail

# Sync updated scripts into /opt/hsp
cp -a /mnt/hgfs/OS_Project/management/status-ui/hsp_status_server.py /opt/hsp/management/status-ui/ 2>/dev/null || true

# Start the strictly read-only local Evidence & Status Dashboard on 127.0.0.1:8443
if ! pgrep -f "hsp_status_server.py" >/dev/null 2>&1; then
    nohup python3 /opt/hsp/management/status-ui/hsp_status_server.py --bind 127.0.0.1 --port 8443 >/var/log/hsp/status-ui.log 2>&1 &
    sleep 1
fi

VM_IP=$(hostname -I | awk '{print $1}')

echo "========================================================================"
echo " Hardened Server Platform (HSP) — LIVE RUNNING SERVICES"
echo "========================================================================"
echo " 1. Hardened HTTPS Web Gateway (Role A - Nginx TLS 1.2/1.3):"
echo "      https://127.0.0.1/          (or https://${VM_IP}/)"
echo "      https://127.0.0.1/healthz"
echo ""
echo " 2. Local Read-Only Evidence & Status Web Dashboard:"
echo "      http://127.0.0.1:8443/"
echo "      http://127.0.0.1:8443/api/status"
echo ""
echo " 3. Live HTTPS Reverse-Proxy Test:"
curl -ksS https://127.0.0.1/
echo ""
echo " 4. Live Read-Only Advisory AI Assistant (running as unprivileged 'hspai'):"
su -s /bin/sh hspai -c "/usr/local/bin/hsp-ai-bridge --mode evidence-explainer --input /var/lib/hsp/evidence/latest-compliance.json --offline"
echo "========================================================================"
echo " Open Firefox inside Ubuntu and visit:"
echo "   -> http://127.0.0.1:8443   (HSP Compliance & Integrity Dashboard)"
echo "   -> https://127.0.0.1       (Hardened Nginx TLS Web Gateway)"
echo "========================================================================"

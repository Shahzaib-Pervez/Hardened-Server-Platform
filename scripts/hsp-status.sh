#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Operator CLI Status Command
set -euo pipefail

ROLE=$(cat /etc/hsp/role 2>/dev/null || echo "unassigned")
REBOOT="No"
[[ -f /var/run/reboot-required ]] && REBOOT="YES (schedule maintenance window)"

echo "================================================================"
echo " Hardened Server Platform (HSP) v1.0.0-rc1 — Host Status"
echo "================================================================"
echo " Hostname        : $(hostname)"
echo " Role            : $ROLE"
echo " OS              : $(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '\"')"
echo " Kernel          : $(uname -r)"
echo " Reboot Required : $REBOOT"
echo " Disk Usage (/)  : $(df -h / | awk 'NR==2 {print $5 " used (" $4 " free)"}')"
echo " AppArmor        : $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo unknown)"
echo " Services        :"
for s in apparmor nftables auditd hsp-watch nginx hsp-backend postgresql hsp-collect hsp-status; do
    if systemctl list-unit-files "${s}.service" 2>/dev/null | grep -q "${s}.service"; then
        st=$(systemctl is-active "$s" 2>/dev/null || true)
        [[ -z "$st" ]] && st="inactive"
        printf "   - %-14s : %s\n" "$s" "$st"
    fi
done
if [[ -f /var/lib/hsp/evidence/latest-compliance.json ]]; then
    echo " Latest hsp-ctl  :"
    python3 - <<'PYEOF' || true
import json
d = json.load(open("/var/lib/hsp/evidence/latest-compliance.json"))
s = d["summary"]
print(f"   Gate={s['gate_result']} | Pass={s['pass']} Fail={s['fail']} MandFail={s['mandatory_failures']} Exc={s['exceptions']} Info={s.get('info',0)}")
for c in d.get("checks", []):
    if c.get("status") == "FAIL":
        print(f"   [FAIL] {c['id']} ({c['severity']}): {c['title']} -> observed: {c['observed']}")
PYEOF
fi
echo " Runbooks        : /opt/hsp/docs/runbooks/"
echo "================================================================"

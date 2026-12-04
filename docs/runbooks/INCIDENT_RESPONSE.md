# Incident Response Runbook — Hardened Server Platform (HSP)

Aligned with NIST SP 800-61 Rev. 3.

## 1. Severity Classification
- **S1 Critical:** Active compromise, unauthorized root/sudoers edit (`hsp-watch` CRITICAL alert), or production outage of a supported role.
- **S2 High:** AppArmor confinement violation on an exposed service, repeated unauthorized SSH probes on Management Net, or failed mandatory `hsp-ctl` control.
- **S3 Normal:** Non-critical configuration drift or expiring TLS certificate (<30 days).

## 2. Immediate Triage (First 15 Minutes)
1. **Preserve Evidence:** Do not reboot immediately. Capture `hsp-evidence-bundle.sh` and copy `/var/log/hsp/hsp-watch.jsonl`, `/var/log/auth.log`, and `/var/log/sudo.log` off-host to `hsp-mgmt`.
2. **Advisory Triage:** Run `hsp-ai-bridge --mode log-digest` on `hsp-mgmt` to summarize redacted tamper events. Never blindly apply AI suggestions.
3. **Contain:** Isolate compromised host by disconnecting its Application Network virtual NIC in VMware Workstation or tightening `nftables`, while preserving Management Network forensic access if safe.

## 3. Eradication & Recovery
1. Revoke potentially exposed admin SSH keys (`hsp-breakglass.sh revoke-user <user>`).
2. Rebuild the affected host from clean Ubuntu 24.04 LTS Autoinstall media rather than attempting in-place cleanup after a confirmed root compromise.
3. Restore verified application data using `BACKUP_AND_RESTORE.md` and pass 100% of `hsp-ctl` mandatory checks before reconnecting ingress traffic.

## 4. AppArmor Denial Triage Rule
- **NEVER** resolve a denial by running `aa-disable` or leaving a production profile in `aa-complain`.
- Inspect `dmesg | grep apparmor` and `ausearch -m AVC`. Distinguish workload misconfiguration from policy defect; add the narrowest required path rule, validate with `apparmor_parser -r -W`, and re-run `hsp-ctl`.

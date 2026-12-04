# Administrator, Identity & Access Control Guide

## 1. Access Control Model
- **No Root SSH:** `PermitRootLogin no` is enforced and verified by `hsp-ctl` (`HSP-SSH-001`).
- **Named Administrator Accounts:** Every human operator receives an individual account in `hspadmins` with an Ed25519 or FIDO2 (`sk-ssh-ed25519@openssh.com`) hardware key. Never share accounts or private keys.
- **Logged Least-Privilege Sudo:** `/etc/sudoers.d/99-hsp-sudo` enforces `use_pty`, `log_input`, `log_output`, and writes audit entries to `/var/log/sudo.log` and `/var/log/sudo-io/`.
- **Network Segmentation:** `nftables` allows SSH TCP 22 exclusively from the Management Network (`10.20.0.0/24` / host-only admin subnet).

## 2. Offline Break-Glass Procedure (When Identity Server or FIDO2 Key is Lost)
1. Provision a local console-only emergency user during onboarding:
   ```bash
   sudo bash /opt/hsp/scripts/hsp-breakglass.sh init-breakglass
   ```
2. Because `hsp-breakglass` is **not** a member of `hspadmins`, SSH access is permanently denied; it works **only** on the physical or VMware local console.
3. Seal the 24+ character random password in an offline tamper-evident envelope or physical safe outside the host.
4. After any emergency break-glass use, perform mandatory post-use audit & rotate the password:
   ```bash
   sudo bash /opt/hsp/scripts/hsp-breakglass.sh audit-breakglass
   ```

## 3. Employee Offboarding & SSH Key Revocation
Immediately lock the account, archive/revoke `authorized_keys`, and terminate active sessions:
```bash
sudo bash /opt/hsp/scripts/hsp-breakglass.sh revoke-user <username>
```

## 4. Advisory AI Security Assistant (`hsp-ai-bridge`)
Run strictly as unprivileged user `hspai` on `hsp-mgmt`:
```bash
sudo -u hspai /usr/local/bin/hsp-ai-bridge --mode evidence-explainer --input /var/lib/hsp/evidence/latest-compliance.json --offline
sudo -u hspai /usr/local/bin/hsp-ai-bridge --mode apparmor-triage --input /tmp/aa-denial.log --offline
```
Every output is automatically PII-redacted, logged to `/var/log/hsp/ai-advisory.jsonl`, and bannered `"AI-generated, verify before use"`. All proposed configuration diffs are tagged `[draft, not applied]` and require human review + `hsp-ctl` verification before application.

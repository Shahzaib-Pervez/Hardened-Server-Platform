# Setting up HSP on a New Laptop or Device

Pick the path that matches your machine.

## Path A — Machine already running Ubuntu 24.04 / 26.04 (physical, VM, or WSL2 with systemd not recommended)

1. Install git and clone:
   ```bash
   sudo apt-get update && sudo apt-get install -y git
   git clone https://github.com/Shahzaib-Pervez/Hardened-Server-Platform.git
   cd Hardened-Server-Platform
   ```
2. Install a role (needs internet; takes a few minutes; compiles and tests the C11 binaries):
   ```bash
   sudo bash scripts/install-hsp.sh --role gw      # Role A: web gateway (default demo)
   # or: --role mgmt | --role db | --role build
   ```
   Add `--skip-apt` to re-run quickly when packages are already installed.
3. Start everything and print URLs (re-run after every reboot):
   ```bash
   sudo hsp-start
   ```
4. Verify:
   ```bash
   hsp-status
   sudo bash /opt/hsp/tests/integration/run_integration_tests.sh gw   # expect PASS=16 | FAIL=0
   ```
5. Open `http://127.0.0.1:8443` (dashboard) and `https://127.0.0.1` (gateway, accept the self-signed cert).

> **Safety:** the baseline disables SSH password login and root login. Install your SSH public key (or work from the local console) before running the installer over SSH, or you may lock yourself out.

The project is installed to `/opt/hsp`; the clone can be deleted afterwards. To update, `git pull` then re-run `install-hsp.sh --role <role> --skip-apt`.

## Path B — Windows laptop with VMware Workstation (build the whole lab)

Requirements: VMware Workstation 17+, virtualization enabled in BIOS, ~8 GB RAM free, ~20 GB disk, internet.

1. Install Git for Windows (<https://git-scm.com>) and clone:
   ```powershell
   git clone https://github.com/Shahzaib-Pervez/Hardened-Server-Platform.git
   cd Hardened-Server-Platform
   ```
2. Generate the four VMs and Autoinstall seed ISOs (downloads the Ubuntu Server ISO, ~2.6 GB, and opens VMware):
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\vmware\setup-vmware-lab.ps1 -DownloadUbuntuIso -LaunchVMware
   # or with an ISO you already have:
   .\vmware\setup-vmware-lab.ps1 -UbuntuIsoPath "C:\path\to\ubuntu-24.04.x-live-server-amd64.iso" -LaunchVMware
   ```
   If VMware is installed in a non-default folder, pass `-VMwareDir "D:\...\VMware Workstation"`. The seed ISO step uses the `mkisofs.exe` bundled with VMware Workstation.
3. Power on `vmware\vms\hsp-gw\hsp-gw.vmx`. At the Ubuntu boot menu press `e`, append `autoinstall` to the `linux` line, then `Ctrl+X`. The unattended install takes ~10–15 minutes and reboots.
4. Log in as `hspadmin` with the lab password `ChangeMe-HSP-2026!` on the VM console (change it with `passwd`), then run:
   ```bash
   sudo hsp-start
   ```

### Alternative: install by hand inside a fresh Ubuntu VM
Create a normal Ubuntu VM in VMware, then follow Path A inside it (use `git clone`; no shared folders needed).

## Day-to-day commands

| Task | Command |
|---|---|
| Start / heal everything, print URLs | `sudo hsp-start` |
| Host status and compliance summary | `hsp-status` |
| Compliance check (JSON) | `sudo hsp-ctl --role gw --output /var/lib/hsp/evidence/latest-compliance.json` |
| Verify hash-chain ledger | `sudo hsp-collect --store /var/lib/hsp/evidence --verify-chain` |
| AI malware scan | `echo "<suspicious text>" \| sudo -u hspai hsp-ai-bridge --mode malware-scan --input - --offline` |
| AI spam/phishing scan | `echo "<text>" \| sudo -u hspai hsp-ai-bridge --mode spam-detect --input - --offline` |
| Full acceptance tests | `sudo bash /opt/hsp/tests/integration/run_integration_tests.sh gw` |
| Encrypted backup | `sudo bash /opt/hsp/scripts/hsp-backup.sh gw /var/backups/hsp` |
| Verify a backup | `sudo bash /opt/hsp/scripts/hsp-restore.sh <file>.enc --verify-only` |
| Break-glass / revoke user | `sudo bash /opt/hsp/scripts/hsp-breakglass.sh <init-breakglass\|revoke-user NAME\|audit-breakglass>` |
| Regenerate the demo PDF (Windows) | `python docs\build_demo_pdf.py` |

## Troubleshooting

- **`apt-get update` fails on `file:/cdrom`:** the installer removes stale CD-ROM sources automatically; re-run it.
- **`hsp-ctl` shows `HSP-KERN-004` FAIL after a reboot:** Ubuntu's `apport` reset `fs.suid_dumpable`; `sudo hsp-start` fixes and the installer disables `apport`.
- **`HSP-MAC-002` FAIL (complain-mode profiles):** `sudo aa-enforce /etc/apparmor.d/*` (also done by `hsp-start`).
- **`hsp-start: command not found`:** run `sudo bash scripts/install-hsp.sh --role gw --skip-apt` once from the clone.
- **Nginx fails after editing AppArmor profile:** check `sudo journalctl -u nginx` and `sudo dmesg | grep apparmor`; add the narrowest rule, never `aa-disable`.
- **VMware shared folder `Transport endpoint is not connected`:** `sudo umount -l /mnt/hgfs` then remount, or simply use `git clone` instead.

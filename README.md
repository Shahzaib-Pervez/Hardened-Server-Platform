# Hardened Server Platform (HSP) v1.0.0-rc1

> **Assurance statement:** HSP provides *measured hardening against HSP Baseline 1.0* (tested against and mapped to selected controls of the CIS Ubuntu Linux Benchmark and NIST SP 800-53 Rev. 5). It is **not** a custom kernel or Linux fork. Formal CIS/ISO certification, FIPS 140-3 validation, SLSA certification and immunity from compromise are **not** claimed.

**Authors:** Shahzaib Pervez (241392) · Eyad Arshad (241464)
**Base OS:** Ubuntu Server / Desktop LTS 24.04 or 26.04 (x86_64) · **Language:** ISO C11 (POSIX/Linux APIs, no kernel modules)

HSP is a role-based, reproducible, auditable Ubuntu server platform made of four hardened C11 tools, enforcing AppArmor profiles, default-deny `nftables` policies, a hardened Nginx TLS gateway, a SHA-256 hash-chained evidence ledger and a read-only AI security assistant (malware/spam detection, log triage, prompt-injection defence).

---

## Run it on a new laptop / device (quick start)

See the full guide: **[docs/install/NEW_DEVICE_SETUP.md](docs/install/NEW_DEVICE_SETUP.md)**. Short version, on any Ubuntu 24.04/26.04 machine or VM:

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/Shahzaib-Pervez/Hardened-Server-Platform.git
cd Hardened-Server-Platform

# Install the Web Gateway role (builds + tests the C binaries, configures everything)
sudo bash scripts/install-hsp.sh --role gw

# Start / re-start everything and print URLs (works after every reboot)
sudo hsp-start

# Prove it works: 16 acceptance gates
sudo bash /opt/hsp/tests/integration/run_integration_tests.sh gw
```

Then open in a browser on that machine:

- Dashboard v2 (compliance, hash-chain ledger, AI malware/spam analyzer): `http://127.0.0.1:8443` — opens with a ~8 s cinematic computation intro (3D rotating tesseract, holographic **Made by Shahzaib Pervez & Eyad Arshad** signature plaque, live SHA-256 digest engine, 31-control kernel verification matrix, oscilloscope trace, and "ACCESS GRANTED" warp) plus a live computation scanner on AI analyses and a permanent creator signature footer. Plays once per browser session; click **SKIP**, press any key, or use **Replay Computation Intro** / `?intro=1`. Honours *reduced motion*.
- Hardened HTTPS gateway (accept the self-signed lab certificate): `https://127.0.0.1`

Other roles: `--role mgmt`, `--role db`, `--role build`.

---

## Components

| Component | Purpose |
|---|---|
| `src/hsp-ctl` | Verifies 31 live baseline controls (sysctl, AppArmor, SSH, sudo, nftables, ports); JSON report; exit code 0 = PASS |
| `src/hsp-watch` | Real-time file-integrity daemon (`inotify` + `epoll`), drops privileges, JSON alerts |
| `src/hsp-collect` | OpenSSL SHA-256 evidence collector, PII redactor, hash-chained ledger (`--verify-chain`) |
| `src/hsp-ai-bridge` | Read-only advisory AI: `malware-scan`, `spam-detect`, `log-digest`, `apparmor-triage`, `remediation-draft`, `evidence-explainer`, `runbook-qa` |
| `policy/` | AppArmor profiles, per-role nftables rules, hardened systemd units |
| `profiles/` | Baseline catalogue, sysctl/sshd/sudoers/auditd configs, role configs (gw, db, mgmt) |
| `management/status-ui` | Read-only Dashboard v2 |
| `scripts/` | `install-hsp.sh`, `hsp-start.sh`, backup/restore, break-glass, evidence bundle |
| `build/` | Autoinstall profiles, `.deb` packager, signed APT repo builder, SPDX SBOM |
| `vmware/` | PowerShell scripts that generate the VMware Workstation lab (VMs + seed ISOs) |
| `docs/` | Threat model, runbooks, install guides, demo PDF generator |

## Roles (one server, one primary trust role)

| Role | Hostname | Exposure |
|---|---|---|
| A – Web Gateway | `hsp-gw` | TCP 80/443; SSH from management network only |
| B – Database | `hsp-db` | PostgreSQL 5432 from private VLAN only |
| C – Management | `hsp-mgmt` | Management network only: collector, AI, dashboard, backups |
| Builder | `hsp-build` | Isolated: builds, signed APT repo, SBOM |

## Documentation

- [New device setup](docs/install/NEW_DEVICE_SETUP.md) · [VMware + Ubuntu install](docs/install/VMWARE_AND_UBUNTU_INSTALL.md)
- [Threat model](docs/threat-model/THREAT_MODEL.md) · [Admin & access](docs/admin/ADMIN_AND_ACCESS_GUIDE.md)
- Runbooks: [backup/restore](docs/runbooks/BACKUP_AND_RESTORE.md), [incident response](docs/runbooks/INCIDENT_RESPONSE.md), [updates/rollback](docs/runbooks/UPDATES_AND_ROLLBACK.md), [Urdu quick-start](docs/runbooks/URDU_OPERATOR_QUICKSTART.md)
- [Release gate scorecard](docs/support/RELEASE_GATE_SCORECARD.md) · [Security policy](SECURITY.md)
- Full project guide & demo playbook (PDF): [HSP_Complete_Project_Guide_and_Live_Demo.pdf](HSP_Complete_Project_Guide_and_Live_Demo.pdf)

## Security notes

- Default lab console password for the Autoinstall profiles is `ChangeMe-HSP-2026!` and the SSH key in `build/autoinstall/*/user-data` is a placeholder. **Change both before any real deployment.** SSH password login is disabled by the baseline.
- This is a prototype / production-style engineering release; independent external assessment is required before any commercial claim.

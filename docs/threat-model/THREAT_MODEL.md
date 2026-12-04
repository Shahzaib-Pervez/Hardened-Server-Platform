# Threat Model & Trust Boundaries — Hardened Server Platform (HSP)

## 1. Security Principle: One Server, One Primary Trust Role
Co-locating public web applications, identity providers, databases, monitoring, and backup targets on a single server concentrates unrelated trust domains. HSP enforces strict separation across four virtual machines/nodes:

1. **Untrusted Public Edge (`hsp-gw` — Role A):** Exposes only TCP 80/443 to the Application Network. Terminates TLS 1.2/1.3 and proxies to private backend services. SSH is strictly blocked on the Application interface and allowed only from the Management Network.
2. **Private Data Tier (`hsp-db` — Role B):** Zero public ingress. Accepts PostgreSQL TLS (`scram-sha-256`, non-superuser only) exclusively from the private App/GW VLAN (`TCP 5432`) and SSH from Management Network.
3. **Management Bastion & Collector (`hsp-mgmt` — Role C):** Management Network only. Hosts `hsp-collect`, rsyslog TLS aggregation (`6514`), read-only `hsp-status` viewer (`127.0.0.1:8443`), encrypted backup target, and the isolated read-only `hsp-ai-bridge`.
4. **Isolated Build Node (`hsp-build`):** Compiles hardened C11 binaries, runs ASan/UBSan/Valgrind gates, builds `.deb` packages, signs the lab APT repository (`InRelease`), and publishes SPDX 2.3 SBOMs. Production signing keys are never stored in plain CI variables or source control.

## 2. STRIDE Threat Matrix & Implemented Mitigations

| Threat Category | Attack Scenario | HSP Mitigation & Verification |
|---|---|---|
| **Spoofing** | SSH brute-force or root credential stuffing from public network | `PermitRootLogin no`, `PasswordAuthentication no`, Ed25519/FIDO2 keys, `nftables` restricts SSH to Mgmt Net (`hsp-ctl` `HSP-SSH-001/002`, `HSP-NET-001`). |
| **Tampering** | Unauthorized edit to `/etc/sudoers`, `/etc/shadow`, `sshd_config`, `nftables.conf`, or AppArmor profiles | `auditd` watch rules + real-time C11 `hsp-watch` (`inotify`/`epoll`) emitting CRITICAL JSON alerts forwarded to `hsp-mgmt` + SHA-256 manifests (`hsp-collect`). |
| **Repudiation** | Admin claims they did not run a privileged command or break-glass session | Named admin accounts (`hspadmins`), zero shared accounts, `sudo` I/O logging (`/var/log/sudo.log`, `/var/log/sudo-io/`), off-host TLS rsyslog, and `hsp-breakglass.sh audit-breakglass`. |
| **Information Disclosure** | PII, IPs, SSH keys, or Bearer tokens sent to an external LLM API; SUID core dumps | `hsp-collect` & `hsp-ai-bridge` enforce mandatory POSIX `regex.h` redaction BEFORE outbound calls; `fs.suid_dumpable=0`, `kptr_restrict=2`, `dmesg_restrict=1`. |
| **Denial of Service** | SYN flood, HTTP request flood, disk exhaustion | `net.ipv4.tcp_syncookies=1`, Nginx `limit_req`/`limit_conn`, systemd `MemoryLimit`/`TasksMax`, LVM partition monitoring in `hsp-status`. |
| **Elevation of Privilege** | Memory corruption in C security tools; Nginx compromise escaping to host; AI prompt injection executing commands | Hardened GCC flags (`-fPIE`, Full RELRO, `-fstack-protector-strong`, `_FORTIFY_SOURCE=2`), ASan/UBSan/Valgrind CI gates, non-root privilege drop, AppArmor enforcing profiles, systemd `ProtectSystem=strict`, and strictly read-only `hsp-ai-bridge` with prompt-injection blocklist. |

## 3. Explicit Out-of-Scope & Residual Risks
- Physical host/hypervisor compromise outside UEFI Secure Boot + customer-escrowed LUKS2 recovery.
- Vulnerabilities inside customer-deployed web applications behind `hsp-gw`.
- Supply-chain compromise of upstream Ubuntu packages prior to Canonical signing.

# Security Policy & Vulnerability Disclosure — Hardened Server Platform (HSP)

## Supported Versions

| Release Line | Base OS | Status | Security Support |
|---|---|---|---|
| `1.0.x` (HSP Baseline 1.0) | Ubuntu Server 24.04 LTS (x86_64) | Engineering / Pilot Release | Maintained by HSP team (business-hours triage) |
| Upstream Ubuntu 24.04 LTS | Canonical LTS | Upstream OS lifecycle | Controlled by Canonical (not an HSP vendor guarantee) |

> **Honest Assurance Statement:** HSP reports *measured hardening against HSP Baseline 1.0 (tested against and mapped to selected controls from CIS Ubuntu Linux 24.04 LTS Benchmark and NIST SP 800-53)*. HSP does **not** claim FIPS 140-3 validation, formal CIS/ISO 27001 certification, SLSA certification, or immunity from compromise.

## Reporting a Vulnerability

Please report suspected vulnerabilities in HSP C binaries, AppArmor profiles, nftables policies, Autoinstall scripts, or packaging responsibly:

- **Security Contact:** `security@hsp-project.local` (replace with verified organization domain before public GA)
- **Expected Acknowledgment:** Within 2 business days
- **Triage & Remediation Targets:**
  - **S1 Critical** (remote code execution, privilege escalation, auth bypass): Triage within 24 hours; target patch advisory once verified through CI/Pilot gates.
  - **S2 High** (AppArmor bypass, firewall policy leak, memory safety flaw in C tooling): Triage within 48 hours.
  - **S3 Medium / Low:** Evaluated for next scheduled maintenance release.

## Coordinated Disclosure & Authorized Testing

- Do not test against systems you are not explicitly authorized to assess.
- External penetration testing requires written scope, permitted dates, source IP allowlist, data-handling rules, and an emergency stop contact.
- Never submit private keys, customer logs, or unredacted PII in vulnerability reports.

## Release Blocker Policy

No release may be promoted to `stable` if:
- Any unresolved S1 Critical security finding exists;
- Any mandatory `hsp-ctl` baseline control fails without an authorized, expiring exception;
- Any ASan/UBSan or Valgrind memory error occurs in `hsp-ctl`, `hsp-watch`, `hsp-collect`, or `hsp-ai-bridge`;
- GPG signature verification or SPDX SBOM generation fails;
- Clean-VM installation or clean-VM backup restore fails.

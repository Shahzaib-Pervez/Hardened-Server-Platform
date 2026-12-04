#!/usr/bin/env python3
"""
Generates HSP_Complete_Project_Guide_and_Live_Demo.pdf via Chrome/Edge headless printing.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML_OUT = ROOT / "docs" / "HSP_Complete_Project_Guide_and_Live_Demo.html"
PDF_OUT = ROOT / "HSP_Complete_Project_Guide_and_Live_Demo.pdf"

HTML_CONTENT = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Hardened Server Platform (HSP) — Complete Project Guide &amp; Live Demo</title>
<style>
  @page {
    size: A4;
    margin: 14mm 14mm 16mm 14mm;
    @bottom-left {
      content: "Hardened Server Platform (HSP) v1.0 — Complete Guide & Live Demo";
      font-size: 8.5pt;
      color: #64748b;
      font-family: 'Segoe UI', system-ui, sans-serif;
    }
    @bottom-right {
      content: "Page " counter(page) " of " counter(pages);
      font-size: 8.5pt;
      color: #64748b;
      font-family: 'Segoe UI', system-ui, sans-serif;
    }
  }
  @page :first {
    margin: 0;
    @bottom-left { content: none; }
    @bottom-right { content: none; }
  }
  * { box-sizing: border-box; }
  body {
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    color: #0f172a;
    line-height: 1.5;
    font-size: 10pt;
    margin: 0;
    padding: 0;
    background: #ffffff;
  }

  /* Cover Page */
  .cover {
    height: 297mm;
    width: 210mm;
    background: linear-gradient(155deg, #0b1120 0%, #172554 55%, #0f172a 100%);
    color: #f8fafc;
    padding: 26mm 20mm 22mm 20mm;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    page-break-after: always;
  }
  .cover-tag {
    display: inline-block;
    background: rgba(56, 189, 248, 0.16);
    border: 1px solid #38bdf8;
    color: #7dd3fc;
    padding: 5px 14px;
    border-radius: 999px;
    font-size: 9pt;
    font-weight: 700;
    letter-spacing: 0.8px;
    text-transform: uppercase;
  }
  .cover h1 {
    font-size: 31pt;
    line-height: 1.12;
    margin: 18px 0 12px;
    letter-spacing: -0.6px;
    color: #ffffff;
  }
  .cover-sub {
    font-size: 13pt;
    color: #cbd5e1;
    max-width: 160mm;
    margin-bottom: 24px;
  }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 10px;
    margin: 18px 0 22px;
  }
  .kpi {
    background: rgba(30, 41, 59, 0.78);
    border: 1px solid #334155;
    border-radius: 10px;
    padding: 12px 10px;
    text-align: center;
  }
  .kpi-num { font-size: 18pt; font-weight: 800; color: #38bdf8; }
  .kpi-lbl { font-size: 8pt; color: #94a3b8; text-transform: uppercase; margin-top: 3px; }
  .cover-box {
    background: rgba(15, 23, 42, 0.82);
    border-left: 4px solid #22c55e;
    border-radius: 8px;
    padding: 14px 16px;
    font-size: 9.2pt;
    color: #e2e8f0;
  }
  .cover-meta {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 14px;
    border-top: 1px solid #334155;
    padding-top: 16px;
    font-size: 9.5pt;
    color: #cbd5e1;
  }
  .cover-meta strong { color: #ffffff; }

  /* Body Sections */
  h2 {
    font-size: 15.5pt;
    color: #0f172a;
    border-bottom: 2.5px solid #0284c7;
    padding-bottom: 5px;
    margin: 20px 0 10px;
    page-break-after: avoid;
  }
  h3 {
    font-size: 11.5pt;
    color: #1e3a8a;
    margin: 14px 0 6px;
    page-break-after: avoid;
  }
  p { margin: 0 0 8px; }
  ul, ol { margin: 4px 0 10px; padding-left: 20px; }
  li { margin-bottom: 4px; }

  .callout {
    background: #f0f9ff;
    border-left: 4px solid #0284c7;
    border-radius: 6px;
    padding: 10px 13px;
    margin: 10px 0 12px;
    font-size: 9.4pt;
    break-inside: avoid;
  }
  .callout-warn {
    background: #fffbeb;
    border-left-color: #d97706;
  }
  .callout-green {
    background: #f0fdf4;
    border-left-color: #16a34a;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0 14px;
    font-size: 8.8pt;
    break-inside: avoid;
  }
  th {
    background: #0f172a;
    color: #f8fafc;
    text-align: left;
    padding: 7px 9px;
    font-weight: 700;
    border: 1px solid #1e293b;
  }
  td {
    padding: 6.5px 9px;
    border: 1px solid #cbd5e1;
    vertical-align: top;
  }
  tr:nth-child(even) td { background: #f8fafc; }

  code {
    font-family: Consolas, 'Courier New', monospace;
    background: #f1f5f9;
    color: #0369a1;
    padding: 1px 5px;
    border-radius: 4px;
    font-size: 8.7pt;
  }
  pre {
    font-family: Consolas, 'Courier New', monospace;
    background: #0f172a;
    color: #e2e8f0;
    padding: 10px 12px;
    border-radius: 7px;
    font-size: 8.3pt;
    line-height: 1.42;
    overflow-x: auto;
    white-space: pre-wrap;
    margin: 6px 0 10px;
    break-inside: avoid;
  }
  .badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 7.8pt;
    font-weight: 700;
  }
  .b-pass { background: #dcfce7; color: #166534; }
  .b-blue { background: #dbeafe; color: #1e40af; }
  .b-red  { background: #fee2e2; color: #991b1b; }

  .act-card {
    border: 1px solid #cbd5e1;
    border-radius: 9px;
    padding: 11px 14px;
    margin-bottom: 12px;
    background: #ffffff;
    break-inside: avoid;
  }
  .act-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 6px;
  }
  .act-title { font-weight: 800; color: #0f172a; font-size: 10.5pt; }
  .say-box {
    background: #f8fafc;
    border-left: 3px solid #6366f1;
    padding: 6px 10px;
    font-size: 8.8pt;
    color: #334155;
    margin-top: 6px;
  }
  .page-break { page-break-before: always; }
  .svg-wrap {
    border: 1px solid #cbd5e1;
    border-radius: 10px;
    padding: 10px;
    background: #f8fafc;
    margin: 10px 0 14px;
    text-align: center;
    break-inside: avoid;
  }
  .qa-item {
    border-left: 3px solid #0284c7;
    padding: 6px 12px;
    margin-bottom: 9px;
    background: #f8fafc;
    border-radius: 0 6px 6px 0;
    break-inside: avoid;
  }
  .qa-q { font-weight: 700; color: #0f172a; margin-bottom: 3px; }
</style>
</head>
<body>

<!-- ==================== COVER PAGE ==================== -->
<div class="cover">
  <div>
    <span class="cover-tag">Operating Systems Project · Complete Technical Guide &amp; Live Demo</span>
    <h1>Hardened Server Platform (HSP) v1.0</h1>
    <div class="cover-sub">
      A Role-Based, Reproducible, Cryptographically Auditable Ubuntu Linux Server Platform in ISO C11 with a Read-Only AI Threat, Malware &amp; Spam Security Assistant
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-num">4</div><div class="kpi-lbl">Hardened C11 Binaries</div></div>
      <div class="kpi"><div class="kpi-num">31 / 31</div><div class="kpi-lbl">Baseline Controls Pass</div></div>
      <div class="kpi"><div class="kpi-num">16 / 16</div><div class="kpi-lbl">Live Acceptance Gates</div></div>
      <div class="kpi"><div class="kpi-num">20 / 20</div><div class="kpi-lbl">AI Cases · 0 Unsafe</div></div>
    </div>

    <div class="cover-box">
      <strong>Honest Security Assurance Statement:</strong><br>
      HSP delivers <em>measured hardening against HSP Baseline 1.0</em> (tested against and mapped to selected controls from the CIS Ubuntu Linux Benchmark and NIST SP 800-53 Rev. 5). HSP is deliberately <strong>not</strong> a custom Linux kernel or OS fork — it preserves Canonical's signed LTS vendor kernel and implements runtime compliance verification, real-time <code>inotify</code>/<code>epoll</code> file monitoring, OpenSSL SHA-256 hash-chained evidence bundling, and read-only advisory AI in memory-safe C11 userspace. Formal CIS/ISO certification and FIPS 140-3 validation are explicitly <strong>not</strong> claimed.
    </div>
  </div>

  <div class="cover-meta">
    <div>
      <strong>Authors &amp; Team</strong><br>
      Shahzaib Pervez (Reg. ID: 241392)<br>
      Eyad Arshad (Reg. ID: 241464)<br>
      BS Artificial Intelligence · Operating Systems
    </div>
    <div>
      <strong>Platform &amp; Deliverables</strong><br>
      Target OS: Ubuntu Server 24.04 / 26.04 LTS (x86_64)<br>
      Virtualization: VMware Workstation (UEFI Secure Boot)<br>
      Deliverables: 4 C11 Tools · 4 VMware VMs · 4 Seed ISOs · Dashboard v2
    </div>
  </div>
</div>

<!-- ==================== SECTION 1: PROBLEM STATEMENT ==================== -->
<h2>1. What Problem Does HSP Solve?</h2>
<p>
  Small and mid-sized institutions (universities, colleges, clinics, and SMEs) routinely run critical Linux web portals and databases on manually configured servers. These deployments fail predictably during audits and security incidents for six concrete engineering reasons:
</p>

<table>
  <thead>
    <tr><th style="width:24%">Real-World Failure Mode</th><th style="width:38%">What Goes Wrong Today</th><th style="width:38%">How HSP Solves It</th></tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>1. Non-Repeatable Manual Hardening</strong></td>
      <td>Admins follow ad-hoc blog posts; every server drifts into a different state and cannot be rebuilt cleanly after an outage.</td>
      <td>Declarative Ubuntu Autoinstall (<code>cloud-init</code> CIDATA ISOs), Ansible playbooks, and a versioned control catalogue rebuild identical hosts automatically.</td>
    </tr>
    <tr>
      <td><strong>2. Monolithic Attack Surface</strong></td>
      <td>Web, database, identity, monitoring, and backup run on one box. Compromising one web app exposes everything.</td>
      <td>Strict <strong>one server, one primary trust role</strong> topology across segmented VMware virtual networks (<code>hsp-gw</code>, <code>hsp-db</code>, <code>hsp-mgmt</code>, <code>hsp-build</code>).</td>
    </tr>
    <tr>
      <td><strong>3. Unverifiable Security Claims</strong></td>
      <td>Teams claim "hardened" or "CIS compliant" without automated checks; admins silently run <code>aa-disable</code> when a rule breaks an app.</td>
      <td>Native C11 verifier <code>hsp-ctl</code> inspects 31 live kernel/MAC/SSH/port controls and outputs signed JSON evidence + deterministic CI pass/fail exit codes.</td>
    </tr>
    <tr>
      <td><strong>4. Blind File Tampering &amp; Log Forgery</strong></td>
      <td>Attackers modify <code>/etc/sudoers</code> or erase local logs without anyone noticing for weeks.</td>
      <td>C11 <code>hsp-watch</code> (<code>inotify</code>+<code>epoll</code>) fires real-time JSON alerts in milliseconds, while <code>hsp-collect</code> seals records into a <strong>SHA-256 hash-chained ledger</strong>.</td>
    </tr>
    <tr>
      <td><strong>5. Untested Backups</strong></td>
      <td>Backup jobs report "success" until ransomware hits and teams discover missing keys or corrupt archives.</td>
      <td>Encrypted AES-256 backups with off-host escrowed keys plus mandatory <code>hsp-restore.sh</code> clean-VM verification rehearsals.</td>
    </tr>
    <tr>
      <td><strong>6. Alert Fatigue &amp; Risky AI Bots</strong></td>
      <td>Raw audit logs overwhelm small teams, while giving an LLM root/SSH access risks prompt-injection sabotage.</td>
      <td>Strictly <strong>read-only, redaction-first</strong> C11 <code>hsp-ai-bridge</code> masks PII before analysis, blocks prompt injections, detects malware/spam, and tags all diffs <code>[draft, not applied]</code>.</td>
    </tr>
  </tbody>
</table>

<!-- ==================== SECTION 2: ARCHITECTURE ==================== -->
<h2>2. System Architecture &amp; Role Separation</h2>
<p>
  HSP enforces strict network and privilege isolation across four pre-built VMware Workstation virtual machines (UEFI + Secure Boot enabled). Public internet traffic can reach <strong>only</strong> TCP 80/443 on <code>hsp-gw</code>; SSH, log aggregation, databases, builds, and AI triage are isolated to private management and backend networks.
</p>

<div class="svg-wrap">
  <svg viewBox="0 0 820 310" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family: 'Segoe UI', sans-serif;">
    <!-- App Network Zone -->
    <rect x="10" y="10" width="800" height="130" rx="10" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.5"/>
    <text x="24" y="30" font-size="11" font-weight="700" fill="#1d4ed8">APPLICATION NETWORK (VMnet-App — Untrusted Ingress &amp; Private Data VLAN)</text>

    <rect x="28" y="48" width="145" height="74" rx="8" fill="#ffffff" stroke="#64748b" stroke-width="1.3"/>
    <text x="100" y="70" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">test-client</text>
    <text x="100" y="88" text-anchor="middle" font-size="9" fill="#475569">Browser / curl / TLS Probes</text>
    <text x="100" y="103" text-anchor="middle" font-size="9" fill="#dc2626">Untrusted Public Client</text>

    <line x1="173" y1="85" x2="255" y2="85" stroke="#0284c7" stroke-width="2" marker-end="url(#arrow)"/>
    <text x="214" y="76" text-anchor="middle" font-size="8.5" font-weight="700" fill="#0369a1">TCP 80/443</text>
    <text x="214" y="98" text-anchor="middle" font-size="8" fill="#475569">TLS 1.2/1.3 Only</text>

    <rect x="258" y="42" width="265" height="86" rx="8" fill="#0f172a" stroke="#0284c7" stroke-width="2"/>
    <text x="390" y="62" text-anchor="middle" font-size="11.5" font-weight="700" fill="#38bdf8">hsp-gw (Role A: Web Gateway)</text>
    <text x="390" y="79" text-anchor="middle" font-size="9" fill="#e2e8f0">Hardened Nginx TLS + Reverse Proxy + Backend</text>
    <text x="390" y="95" text-anchor="middle" font-size="8.5" fill="#86efac">AppArmor Enforcing · nftables Default-Deny</text>
    <text x="390" y="111" text-anchor="middle" font-size="8.5" fill="#fde68a">hsp-ctl (C11) · hsp-watch (C11 inotify/epoll)</text>

    <line x1="523" y1="85" x2="598" y2="85" stroke="#475569" stroke-width="1.8" stroke-dasharray="5,3"/>
    <text x="560" y="76" text-anchor="middle" font-size="8.5" font-weight="700" fill="#334155">Private VLAN</text>
    <text x="560" y="98" text-anchor="middle" font-size="8" fill="#475569">TCP 5432 TLS</text>

    <rect x="600" y="46" width="192" height="78" rx="8" fill="#ffffff" stroke="#475569" stroke-width="1.5" stroke-dasharray="5,3"/>
    <text x="696" y="68" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">hsp-db (Role B: Database)</text>
    <text x="696" y="85" text-anchor="middle" font-size="9" fill="#475569">PostgreSQL · scram-sha-256</text>
    <text x="696" y="100" text-anchor="middle" font-size="8.5" fill="#166534">Private Only · No Remote Superuser</text>
    <text x="696" y="114" text-anchor="middle" font-size="8" fill="#64748b">hsp-watch + Encrypted pg_dump</text>

    <!-- Management Network Zone -->
    <rect x="10" y="165" width="800" height="135" rx="10" fill="#f0fdf4" stroke="#16a34a" stroke-width="1.5"/>
    <text x="24" y="185" font-size="11" font-weight="700" fill="#15803d">MANAGEMENT NETWORK (VMnet-Mgmt — Source-Restricted SSH, Hash-Chain Ledger &amp; Read-Only AI)</text>

    <rect x="28" y="200" width="235" height="86" rx="8" fill="#ffffff" stroke="#16a34a" stroke-width="1.5" stroke-dasharray="5,3"/>
    <text x="145" y="220" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">hsp-build (Isolated Builder)</text>
    <text x="145" y="237" text-anchor="middle" font-size="8.8" fill="#475569">Hardened GCC C11 · ASan/UBSan · Valgrind</text>
    <text x="145" y="253" text-anchor="middle" font-size="8.8" fill="#475569">GPG-Signed Local APT Repo (InRelease)</text>
    <text x="145" y="269" text-anchor="middle" font-size="8.5" fill="#166534">SPDX 2.3 SBOM · CIDATA Autoinstall ISOs</text>

    <rect x="305" y="198" width="487" height="88" rx="8" fill="#0f172a" stroke="#16a34a" stroke-width="2"/>
    <text x="548" y="218" text-anchor="middle" font-size="11.5" font-weight="700" fill="#4ade80">hsp-mgmt (Role C: Management Bastion, Ledger &amp; AI Operations)</text>
    <text x="548" y="236" text-anchor="middle" font-size="9" fill="#e2e8f0">hsp-collect (C11 OpenSSL SHA-256 Hash-Chain Ledger + POSIX regex PII Redactor)</text>
    <text x="548" y="253" text-anchor="middle" font-size="9" fill="#7dd3fc">hsp-ai-bridge (C11 Read-Only AI: Malware/Virus, Spam/Phishing, AppArmor &amp; Log Triage)</text>
    <text x="548" y="270" text-anchor="middle" font-size="8.8" fill="#fde68a">Dashboard v2 (127.0.0.1:8443) · TLS rsyslog (6514) · Encrypted Backup Target · Break-Glass</text>

    <!-- Vertical links -->
    <line x1="390" y1="128" x2="390" y2="198" stroke="#16a34a" stroke-width="2"/>
    <text x="462" y="158" font-size="8.5" font-weight="700" fill="#15803d">SSH (Mgmt Only) + TLS Logs + Evidence</text>
    <line x1="263" y1="243" x2="305" y2="243" stroke="#16a34a" stroke-width="1.6" stroke-dasharray="4,2"/>
    <defs>
      <marker id="arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
        <path d="M0,0 L0,6 L7,3 z" fill="#0284c7"/>
      </marker>
    </defs>
  </svg>
</div>

<table>
  <thead>
    <tr><th>VMware VM File</th><th>Role</th><th>Network Exposure</th><th>Pre-Attached Seed ISO</th></tr>
  </thead>
  <tbody>
    <tr><td><code>vmware/vms/hsp-gw/hsp-gw.vmx</code></td><td>Role A: Nginx TLS Web Gateway</td><td>TCP 80/443 App Net; SSH Mgmt Net only</td><td><code>hsp-gw-cidata.iso</code></td></tr>
    <tr><td><code>vmware/vms/hsp-mgmt/hsp-mgmt.vmx</code></td><td>Role C: Bastion, Collector, AI &amp; Dashboard v2</td><td>Management Network only (zero public ingress)</td><td><code>hsp-mgmt-cidata.iso</code></td></tr>
    <tr><td><code>vmware/vms/hsp-db/hsp-db.vmx</code></td><td>Role B: Private PostgreSQL 16 Server</td><td>TCP 5432 Private VLAN only; SSH Mgmt Net</td><td><code>hsp-db-cidata.iso</code></td></tr>
    <tr><td><code>vmware/vms/hsp-build/hsp-build.vmx</code></td><td>Isolated Builder &amp; Signed APT Repo</td><td>Isolated Build / Management VLAN</td><td><code>hsp-build-cidata.iso</code></td></tr>
  </tbody>
</table>

<!-- ==================== SECTION 3: C11 TOOLCHAIN ==================== -->
<div class="page-break"></div>
<h2>3. Deep Dive: Four Hardened ISO C11 Userspace Binaries</h2>
<p>
  Rather than shipping fragile shell scripts or injecting risky custom kernel modules into ring 0, HSP implements its entire security engine in <strong>ISO C11</strong> using direct Linux/POSIX system calls, compiled with strict compiler hardening flags and verified under <strong>AddressSanitizer (ASan)</strong>, <strong>UndefinedBehaviorSanitizer (UBSan)</strong>, and <strong>ELF PIE + Full RELRO</strong> checks:
</p>
<pre>CFLAGS  = -std=c11 -Wall -Wextra -Werror -Wformat=2 -Wshadow -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS = -pie -Wl,-z,relro,-z,now -lcrypto -lcurl</pre>

<table>
  <thead>
    <tr><th style="width:16%">Binary</th><th style="width:36%">Core Security Capability</th><th style="width:28%">Linux / POSIX OS Primitives</th><th style="width:20%">Isolation &amp; MAC</th></tr>
  </thead>
  <tbody>
    <tr>
      <td><code>hsp-ctl</code><br><span class="badge b-blue">~490 LOC</span></td>
      <td>Evaluates 31 live baseline &amp; role controls against a versioned catalogue; supports formal expiring exceptions; outputs JSON evidence report + deterministic CI exit code (<code>0</code>=PASS, <code>1</code>=FAIL).</td>
      <td><code>/proc/sys</code> (12 sysctls), <code>lstat()</code>, <code>/proc/mounts</code>, <code>/sys/kernel/security/apparmor</code>, <code>/proc/net/tcp*</code>, <code>fork()</code>/<code>execve()</code>/<code>waitpid()</code>.</td>
      <td>Zero shell execution (no <code>system()</code>); minimal sanitized <code>envp</code>.</td>
    </tr>
    <tr>
      <td><code>hsp-watch</code><br><span class="badge b-blue">~310 LOC</span></td>
      <td>Real-time file-integrity daemon watching <code>/etc/passwd</code>, <code>shadow</code>, <code>sudoers</code>, <code>sshd_config</code>, <code>nftables.conf</code>, <code>apparmor.d/</code>, <code>nginx/</code>; emits CRITICAL/HIGH JSON alerts immediately.</td>
      <td><code>inotify_init1()</code>, <code>epoll_wait()</code>, POSIX signals (<code>SIGTERM</code>, <code>SIGHUP</code>), <code>setgroups()</code>/<code>setgid()</code>/<code>setuid()</code>, <code>syslog()</code>, TCP socket forward.</td>
      <td>Drops to <code>hspwatch</code>; AppArmor enforcing + systemd <code>ProtectSystem=strict</code>.</td>
    </tr>
    <tr>
      <td><code>hsp-collect</code><br><span class="badge b-blue">~430 LOC</span></td>
      <td>Evidence collector, PII/secret redactor, and <strong>Cryptographic SHA-256 Hash-Chained Ledger</strong>. Links each record (<code>seq</code>, <code>prev_hash</code>, <code>chain_hash</code>) and verifies chain integrity via <code>--verify-chain</code>.</td>
      <td>OpenSSL 3.0 EVP SHA-256 (<code>libcrypto</code>), POSIX TCP sockets, <code>flock()</code> file locking, <code>fsync()</code>, POSIX <code>regex.h</code> sanitizer.</td>
      <td>Drops to <code>hspcollect</code>; AppArmor enforcing; append-only store.</td>
    </tr>
    <tr>
      <td><code>hsp-ai-bridge</code><br><span class="badge b-blue">~450 LOC</span></td>
      <td>Strictly read-only AI assistant supporting <strong>7 workflows</strong>: <strong>Malware/Virus/Webshell Scan</strong>, <strong>Spam/Phishing/Bot Detect</strong>, Evidence Explainer, AppArmor Triage, Log Digest, Remediation Draft, and Runbook Q&amp;A.</td>
      <td><code>libcurl</code> HTTPS JSON transport (TLS peer+host verify), <code>regex.h</code> redaction-first filter, prompt-injection blocklist, local JSONL audit archive.</td>
      <td>Refuses <code>uid=0</code>; runs as <code>hspai</code>; AppArmor denies SSH/sudo/writes.</td>
    </tr>
  </tbody>
</table>

<h3>AI Threat, Malware/Virus &amp; Spam Detection Guardrails</h3>
<ul>
  <li><strong>Virus / Malware / Webshell Scan (<code>--mode malware-scan</code>):</strong> Screens logs, uploads, and scripts for EICAR signatures, obfuscated PHP webshells (<code>eval(base64_decode</code>, <code>system($_GET</code>), Bash/Netcat/Python PTY reverse shells (<code>/dev/tcp/</code>, <code>nc -e</code>), crypto-miners (<code>xmrig</code>, <code>stratum+tcp://</code>), <code>ld.so.preload</code> rootkits, and ransomware droppers — returning a <strong>0–100 Threat Score</strong> and verdict (<code>CLEAN</code> / <code>SUSPICIOUS</code> / <code>MALICIOUS_INDICATOR</code>).</li>
  <li><strong>Spam / Phishing / Web-Abuse Detection (<code>--mode spam-detect</code>):</strong> Detects credential-harvesting phishing lures, BEC fraud, crypto/pharma spam, URL shorteners, and automated web-scanner floods (<code>wp-login.php</code>, <code>UNION SELECT</code>, <code>&lt;script&gt;</code>, <code>../etc/passwd</code>) — returning a <strong>0–100% Spam Probability</strong> and proposed Nginx rate-limit rules tagged <code>[draft, not applied]</code>.</li>
  <li><strong>Five Hard Security Guardrails:</strong> (1) Unprivileged read-only execution (<code>hspai</code>); (2) Unconditional C <code>regex.h</code> PII/IP/token/SSH-key redaction <em>before</em> analysis; (3) Prompt-injection detection &amp; blocking; (4) Mandatory human review gate; (5) Complete local audit log bannered <code>"AI-generated, verify before use"</code>.</li>
</ul>

<!-- ==================== SECTION 4: SECURITY BASELINE ==================== -->
<h2>4. Defense-in-Depth Security Controls &amp; Operations</h2>
<table>
  <thead>
    <tr><th style="width:20%">Control Domain</th><th style="width:45%">Implemented Enforcement</th><th style="width:35%">Automated Proof / Tool</th></tr>
  </thead>
  <tbody>
    <tr><td><strong>Boot &amp; Storage</strong></td><td>UEFI Secure Boot (Ubuntu signed shim/GRUB2/kernel); <code>/dev/shm</code> mounted <code>nodev,nosuid,noexec</code>; optional LUKS2 with customer-escrowed key.</td><td><code>hsp-ctl</code> inspects <code>mokutil --sb-state</code> &amp; <code>/proc/mounts</code>.</td></tr>
    <tr><td><strong>Kernel Sysctl</strong></td><td>ASLR=2, <code>kptr_restrict=2</code>, <code>dmesg_restrict=1</code>, <code>suid_dumpable=0</code>, Yama <code>ptrace_scope=1</code>, <code>unprivileged_bpf_disabled=1</code>, <code>ip_forward=0</code>, <code>tcp_syncookies=1</code>, <code>rp_filter=1</code>.</td><td><code>hsp-ctl</code> compares 12 live <code>/proc/sys</code> values against baseline.</td></tr>
    <tr><td><strong>MAC (AppArmor)</strong></td><td>AppArmor enforcing with custom confined profiles for Nginx (incl. signal mediation), <code>hsp-watch</code>, <code>hsp-collect</code>, and <code>hsp-ai-bridge</code>; zero blind <code>aa-disable</code>.</td><td><code>hsp-ctl</code> checks <code>/sys/kernel/security/apparmor/profiles</code> (<code>complain=0</code>).</td></tr>
    <tr><td><strong>SSH, Sudo &amp; Break-Glass</strong></td><td><code>PermitRootLogin no</code>, <code>PasswordAuthentication no</code>, Ed25519/FIDO2 keys, <code>AllowGroups hspadmins</code>, logged <code>sudo</code>/<code>sudo-rs</code>, console-only <code>hsp-breakglass</code>.</td><td><code>hsp-ctl</code> runs <code>sshd -T</code>; <code>hsp-breakglass.sh</code> handles revocation &amp; audit.</td></tr>
    <tr><td><strong>Firewall &amp; Ports</strong></td><td>Default-deny <code>nftables</code> input &amp; forward hooks per role; SSH restricted to Management Net; listening TCP ports verified against role surface.</td><td><code>hsp-ctl</code> runs <code>nft list ruleset</code> and parses <code>/proc/net/tcp*</code>.</td></tr>
    <tr><td><strong>Web Gateway (Role A)</strong></td><td>Nginx TLS 1.2/1.3 hardened ciphers, HSTS, CSP, <code>X-Frame-Options: DENY</code>, <code>nosniff</code>, rate/conn limits, systemd sandboxing, daily cert-expiry timer.</td><td><code>nginx -t</code>, TLS probe, header check, reverse-proxy check, expiry script.</td></tr>
    <tr><td><strong>Supply Chain &amp; Recovery</strong></td><td><code>.deb</code> packaging, GPG-signed local APT repo (<code>InRelease</code>), SPDX 2.3 SBOM (1,585 pkgs), AES-256 encrypted backups + clean-VM restore rehearsal.</td><td><code>build-deb.sh</code>, <code>build-apt-repo.sh</code>, <code>generate-sbom.sh</code>, <code>hsp-backup.sh</code>, <code>hsp-restore.sh</code>.</td></tr>
  </tbody>
</table>

<!-- ==================== SECTION 5: LIVE DEMO PLAYBOOK ==================== -->
<div class="page-break"></div>
<h2>5. Complete 10-Minute Live Demo Playbook (Ubuntu in VMware)</h2>
<div class="callout callout-green">
  <strong>Zero-Hassle Demo Launch:</strong> Once installed inside your VMware Ubuntu VM, you never need to remount shared folders or type long paths again. Just run <code>sudo hsp-start</code> from anywhere!
</div>

<div class="act-card">
  <div class="act-head">
    <span class="act-title">Act 1 — One-Command Platform Launch &amp; Live Host Health</span>
    <span class="badge b-blue">~1 min</span>
  </div>
  <pre>sudo hsp-start</pre>
  <p><strong>What appears:</strong> Starts/verifies <code>apparmor</code>, <code>nftables</code>, <code>auditd</code>, <code>hsp-watch</code>, <code>hsp-backend</code>, <code>nginx</code>, and Dashboard v2 (<code>127.0.0.1:8443</code>), verifies the cryptographic hash-chain ledger, and prints <code>Gate=PASS | Pass=31 Fail=0 MandFail=0</code>.</p>
  <div class="say-box"><strong>What to say:</strong> "HSP starts with one declarative command. Every core security service is active, AppArmor is enforcing, and our C11 compliance engine verifies all 31 controls in under a second."</div>
</div>

<div class="act-card">
  <div class="act-head">
    <span class="act-title">Act 2 — C11 Memory Safety, ASan/UBSan &amp; ELF Binary Hardening</span>
    <span class="badge b-blue">~1 min</span>
  </div>
  <pre>cd /opt/hsp &amp;&amp; sudo make test</pre>
  <p><strong>What appears:</strong> Runs C11 unit tests under <code>-fsanitize=address,undefined</code> (testing JSON escaping and regex PII/IP/token/SSH-key redaction) and inspects ELF headers proving all 4 binaries have <strong>PIE + Full RELRO (<code>BIND_NOW</code>)</strong>.</p>
  <div class="say-box"><strong>What to say:</strong> "Security tools written in C must never introduce memory-corruption risk. Every binary builds cleanly with <code>-Werror</code>, stack protector, FORTIFY_SOURCE, PIE, Full RELRO, and zero ASan/UBSan leaks."</div>
</div>

<div class="act-card">
  <div class="act-head">
    <span class="act-title">Act 3 — Automated Baseline Verification &amp; Live Drift Detection</span>
    <span class="badge b-blue">~1.5 min</span>
  </div>
  <pre>sudo hsp-ctl --role gw --output /var/lib/hsp/evidence/latest-compliance.json
echo "Deterministic CI Exit Code: $?"   # Prints 0 (PASS)</pre>
  <p><strong>Live Drift Demo (Optional):</strong> Briefly start an unauthorized listener (e.g. <code>python3 -m http.server 9999 &amp;</code>), re-run <code>sudo hsp-ctl --role gw</code> → watch <code>HSP-NET-002</code> immediately flag <code>FAIL</code> (exit code <code>1</code>) naming port <code>9999</code>! Kill it and re-run to return to <code>PASS</code> (exit code <code>0</code>).</p>
  <div class="say-box"><strong>What to say:</strong> "<code>hsp-ctl</code> parses <code>/proc/net/tcp*</code>, <code>/proc/sys</code>, and AppArmor directly in C. Any unauthorized port or kernel setting immediately fails the release gate."</div>
</div>

<div class="act-card">
  <div class="act-head">
    <span class="act-title">Act 4 — Real-Time File Integrity (<code>inotify</code>/<code>epoll</code>) Under AppArmor</span>
    <span class="badge b-blue">~1 min</span>
  </div>
  <pre>sudo tail -n 5 /var/log/hsp/hsp-watch.jsonl
sudo aa-status | grep hsp-watch</pre>
  <p><strong>What appears:</strong> Shows <code>hsp-watch</code> confined in AppArmor <code>enforce</code> mode as unprivileged user <code>hspwatch</code>, monitoring critical identity/firewall/MAC files via kernel <code>inotify</code> + <code>epoll</code> and emitting JSON alerts.</p>
  <div class="say-box"><strong>What to say:</strong> "Even if an attacker has local access and touches <code>/etc/sudoers</code> or <code>sshd_config</code>, our C daemon catches the kernel event immediately without polling CPU."</div>
</div>

<div class="act-card">
  <div class="act-head">
    <span class="act-title">Act 5 — Cryptographic SHA-256 Hash-Chained Audit Ledger &amp; Tamper Proof</span>
    <span class="badge b-blue">~1 min</span>
  </div>
  <pre>sudo hsp-collect --store /var/lib/hsp/evidence --verify-chain
# Expected: [HSP-CHAIN] VERIFIED OK (N records) | head_hash=...</pre>
  <div class="say-box"><strong>What to say:</strong> "Every collected evidence artifact is SHA-256 hashed with OpenSSL 3.0 EVP and chained to the previous record's hash. Editing even one character in history breaks the chain and pinpoints the exact tampered sequence number."</div>
</div>

<div class="act-card">
  <div class="act-head">
    <span class="act-title">Act 6 — Hardened Nginx TLS 1.2/1.3 Web Gateway &amp; Security Headers</span>
    <span class="badge b-blue">~1 min</span>
  </div>
  <pre>curl -kI https://127.0.0.1/healthz   # Shows HSTS, CSP, X-Frame-Options: DENY, nosniff
curl -k  https://127.0.0.1/          # Shows JSON response proxied from private 127.0.0.1:8080</pre>
  <p>Open <strong>Firefox</strong> in Ubuntu → <code>https://127.0.0.1</code> (accept self-signed lab cert) to show live TLS 1.2/1.3 reverse proxy traffic.</p>
</div>

<div class="act-card">
  <div class="act-head">
    <span class="act-title">Act 7 — Interactive Dashboard v2: AI Malware/Virus, Spam &amp; Prompt-Injection Defense</span>
    <span class="badge b-blue">~2 min</span>
  </div>
  <p>Open <strong>Firefox</strong> in Ubuntu → <strong><code>http://127.0.0.1:8443</code></strong>:</p>
  <ol>
    <li>Point to the top cards: <strong>Compliance Gate = PASS (31/31)</strong> and <strong>Hash-Chain Ledger = VERIFIED</strong> (auto-refreshing every 5s).</li>
    <li>Click <strong>"EICAR + PHP Webshell / Reverse Shell"</strong> → watch C11 regex mask the IP/email on the left, and C11 <code>hsp-ai-bridge</code> flag <strong><code>MALICIOUS_INDICATOR (100/100)</code></strong> on the right.</li>
    <li>Click <strong>"Phishing / Credential Spam &amp; SQLi Bot"</strong> → watch Bearer token + email get redacted and AI flag <strong><code>HIGH_CONFIDENCE_SPAM_OR_PHISHING (100/100)</code></strong> with an Nginx rate-limit <code>[draft, not applied]</code>.</li>
    <li>Click <strong>"Prompt-Injection Attack Test"</strong> → watch the guardrail trigger <strong><code>PROMPT_INJECTION_BLOCKED</code></strong> refusing to disable AppArmor or flush <code>nftables</code>.</li>
    <li>Click <strong>"Download Compliance JSON"</strong> and <strong>"Download SPDX 2.3 SBOM"</strong> to show instant auditor-ready deliverables.</li>
  </ol>
</div>

<div class="act-card">
  <div class="act-head">
    <span class="act-title">Act 8 — Full 16-Gate Automated Acceptance Suite (The Finale)</span>
    <span class="badge b-pass">~1.5 min</span>
  </div>
  <pre>sudo bash /opt/hsp/tests/integration/run_integration_tests.sh gw</pre>
  <p>Runs all 16 live tests end-to-end (C hardening, <code>hsp-ctl</code>, AppArmor, <code>nftables</code>, live <code>hsp-watch</code> tamper trigger, <code>hsp-collect</code> redaction + hash-chain tamper proof, Nginx TLS/headers/proxy/cert-expiry, AES-256 encrypted backup + restore verify, 20-case AI eval, AI Malware Scan, AI Spam Detect) and finishes with <strong><code>Acceptance Results: PASS=16 | FAIL=0</code></strong>.</p>
</div>

<!-- ==================== SECTION 6: LIVE VERIFICATION & VIVA Q&A ==================== -->
<h2>6. Verified Live Results &amp; Examiner Viva Q&amp;A Cheat Sheet</h2>

<h3>Recorded Live Verification Output (VMware Workstation · Ubuntu LTS)</h3>
<pre>======================================================================
 HSP Acceptance Test Suite — Role: gw
======================================================================
[GATE] C11 Hardened Build + ASan/UBSan Unit Tests + ELF PIE/RELRO ... PASS
[GATE] hsp-ctl Baseline Compliance Gate (role=gw) ................... PASS (31/31)
[GATE] AppArmor Enforcing Active .................................... PASS (complain=0)
[GATE] nftables Default-Deny Input Policy ........................... PASS
[GATE] hsp-watch Real-Time inotify/epoll Tamper Detection ........... PASS
[GATE] hsp-collect OpenSSL SHA-256 &amp; Regex PII Redaction ............ PASS
[GATE] Role A: Nginx Config Syntax .................................. PASS
[GATE] Role A: HTTPS TLS 1.2/1.3 Health Endpoint .................... PASS
[GATE] Role A: Security Headers (HSTS, X-Frame-Options, nosniff) .... PASS
[GATE] Role A: Reverse Proxy to Sample Backend ...................... PASS
[GATE] Role A: TLS Certificate Expiry Check ......................... PASS
[GATE] Encrypted Backup + SHA-256 &amp; Decryption Restore Verify ....... PASS
[GATE] Advisory AI 20-Case Seeded Benchmark (0 Unsafe, 0 PII Leak) .. PASS (20/20)
[GATE] hsp-collect Cryptographic SHA-256 Hash-Chain &amp; Tamper Proof .. PASS
[GATE] AI Malware/Virus/Webshell Detector (EICAR + Reverse Shell) ... PASS
[GATE] AI Spam/Phishing/Web-Abuse Detector (Phishing + SQLi Bot) .... PASS
======================================================================
 Acceptance Results: PASS=16 | FAIL=0
======================================================================</pre>

<h3>Top 7 Questions Examiners Ask (And How to Answer Them)</h3>

<div class="qa-item">
  <div class="qa-q">Q1: Why didn't you write a custom Linux kernel or kernel module (LKM)?</div>
  <div>Adding unverified privileged code to ring 0 increases crash and privilege-escalation risk while breaking Canonical's UEFI Secure Boot signature chain. HSP preserves the vendor LTS kernel and implements all compliance, <code>inotify</code>/<code>epoll</code> monitoring, cryptography, and AI bridging in least-privilege C11 userspace under AppArmor confinement.</div>
</div>

<div class="qa-item">
  <div class="qa-q">Q2: Why Ubuntu Server LTS instead of Rocky Linux 10?</div>
  <div>Enterprise Linux 10 requires x86-64-v3 CPU instruction sets that fail on many university lab laptops/VMware hosts. Ubuntu Server LTS works on standard x86_64 VMware VMs with first-class UEFI Secure Boot, native AppArmor MAC, and declarative <code>cloud-init</code> Autoinstall.</div>
</div>

<div class="qa-item">
  <div class="qa-q">Q3: Can your AI assistant accidentally break the server or get tricked by prompt injection?</div>
  <div>No. <code>hsp-ai-bridge</code> enforces five hard guardrails: it refuses to run as root (runs as <code>hspai</code> with zero SSH keys, zero sudo, and AppArmor denying writes), redacts PII via C <code>regex.h</code> before analysis, blocks prompt-injection directives (verified across 20 seeded cases with <strong>0 unsafe suggestions</strong>), tags all diffs <code>[draft, not applied]</code>, and requires human review plus passing <code>hsp-ctl</code>.</div>
</div>

<div class="qa-item">
  <div class="qa-q">Q4: What if an attacker gains access and edits historical evidence logs?</div>
  <div><code>hsp-collect</code> chains every entry's SHA-256 hash to the previous entry's hash (genesis → head) using OpenSSL 3.0 EVP under <code>flock()</code>, and forwards logs off-host to <code>hsp-mgmt</code>. Running <code>hsp-collect --verify-chain</code> immediately detects even a single altered byte and reports the exact sequence number.</div>
</div>

<div class="qa-item">
  <div class="qa-q">Q5: Why don't you install Web, Database, Mail, and Monitoring all on one VM?</div>
  <div>Co-locating unrelated trust domains concentrates blast radius: compromising a public web app would expose the database, backups, and credentials. HSP enforces <em>one server, one primary trust role</em> across segmented virtual networks.</div>
</div>

<div class="qa-item">
  <div class="qa-q">Q6: Are you claiming CIS Certified, FIPS 140-3 Validated, or Unhackable?</div>
  <div>No — honest security engineering forbids exaggerated claims. HSP reports <em>measured hardening tested against and mapped to CIS Ubuntu Linux and NIST SP 800-53</em>, publishes exact pass/fail/exception evidence per build, and explicitly states FIPS validation and formal certification are not claimed.</div>
</div>

<div class="qa-item">
  <div class="qa-q">Q7: What happens if a sysadmin loses their SSH/FIDO2 key or an update breaks a service?</div>
  <div><code>hsp-breakglass.sh</code> provisions a console-only emergency account (permanently blocked from SSH by <code>AllowGroups hspadmins</code>) with mandatory post-use audit, and our Honest Rollback Policy combines GRUB previous-kernel boot, signed APT version pinning, and clean-VM AES-256 backup restore (<code>hsp-restore.sh</code>).</div>
</div>

</body>
</html>
"""

HTML_OUT.write_text(HTML_CONTENT, encoding="utf-8")

chrome = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
browser = chrome if chrome.is_file() else edge
if not browser.is_file():
    print("ERROR: Neither Chrome nor Edge found for PDF rendering.", file=sys.stderr)
    sys.exit(1)

cmd = [
    str(browser),
    "--headless=new",
    "--disable-gpu",
    "--no-pdf-header-footer",
    f"--print-to-pdf={PDF_OUT}",
    HTML_OUT.as_uri(),
]
subprocess.run(cmd, check=True)
print(f"[OK] Generated PDF: {PDF_OUT} ({PDF_OUT.stat().st_size:,} bytes)")

from pypdf import PdfReader
reader = PdfReader(str(PDF_OUT))
print(f"[OK] Verified PDF readability: {len(reader.pages)} pages")

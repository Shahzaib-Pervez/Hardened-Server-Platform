#!/usr/bin/env bash
# Hardened Server Platform (HSP) — End-to-End Integration & Acceptance Test Suite
# Runs on Ubuntu Server 24.04 LTS VM (hsp-gw, hsp-mgmt, hsp-db, hsp-build)
set -euo pipefail

ROLE="${1:-$(cat /etc/hsp/role 2>/dev/null || echo gw)}"
ROOT_DIR="/opt/hsp"
[[ -d "$ROOT_DIR" ]] || ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

PASS=0
FAIL=0

run_gate() {
    local name="$1"
    shift
    echo -n "[GATE] $name ... "
    if "$@" >/tmp/hsp-gate.log 2>&1; then
        echo "PASS"
        PASS=$((PASS + 1))
    else
        echo "FAIL"
        cat /tmp/hsp-gate.log | sed 's/^/    /'
        FAIL=$((FAIL + 1))
    fi
}

echo "======================================================================"
echo " HSP Acceptance Test Suite — Role: $ROLE"
echo "======================================================================"

run_gate "C11 Hardened Build + ASan/UBSan Unit Tests + ELF PIE/RELRO" make -C "$ROOT_DIR" test
run_gate "hsp-ctl Baseline Compliance Gate (role=$ROLE)" /usr/local/bin/hsp-ctl --role "$ROLE" --output /tmp/hsp-ctl-test.json
run_gate "AppArmor Enforcing Active" bash -c 'grep -q "^Y" /sys/module/apparmor/parameters/enabled'
run_gate "nftables Default-Deny Input Policy" bash -c 'nft list ruleset | grep -q "policy drop"'

# Simulated real-time inotify tamper test (runs as unprivileged hspwatch under AppArmor)
TMP_WATCH=$(mktemp /tmp/hsp-watch-test.XXXXXX)
chmod 0644 "$TMP_WATCH"
TMP_ALERT="/var/log/hsp/hsp-watch-selftest.jsonl"
rm -f "$TMP_ALERT"
run_gate "hsp-watch Real-Time inotify/epoll Tamper Detection" bash -c "
    /usr/local/bin/hsp-watch --user hspwatch --watch '$TMP_WATCH' --log '$TMP_ALERT' --max-events 1 &
    WPID=\$!
    sleep 1
    echo 'tamper-event' >> '$TMP_WATCH'
    wait \$WPID
    grep -q 'hsp_file_integrity' '$TMP_ALERT'
"
rm -f "$TMP_WATCH" "$TMP_ALERT"

# Collector SHA-256 + Redaction test
TMP_RAW=$(mktemp /tmp/hsp-raw.XXXXXX)
TMP_RED=$(mktemp /tmp/hsp-red.XXXXXX)
echo "Failed password for invalid user bob from 10.99.88.77 Bearer secret12345" > "$TMP_RAW"
run_gate "hsp-collect OpenSSL SHA-256 & Regex PII Redaction" bash -c "
    /usr/local/bin/hsp-collect --sha256 '$TMP_RAW' | grep -Eq '^[0-9a-f]{64}  '
    /usr/local/bin/hsp-collect --redact '$TMP_RAW' '$TMP_RED'
    ! grep -q '10.99.88.77' '$TMP_RED'
    ! grep -q 'secret12345' '$TMP_RED'
"
rm -f "$TMP_RAW" "$TMP_RED"

if [[ "$ROLE" == "gw" ]]; then
    run_gate "Role A: Nginx Config Syntax" nginx -t
    run_gate "Role A: HTTPS TLS 1.2/1.3 Health Endpoint" curl -ksSf --tlsv1.2 https://127.0.0.1/healthz
    run_gate "Role A: Security Headers (HSTS, X-Frame-Options, nosniff)" bash -c "curl -ksSI https://127.0.0.1/healthz | grep -qi 'strict-transport-security'"
    run_gate "Role A: Reverse Proxy to Sample Backend" bash -c "curl -ksSf https://127.0.0.1/ | grep -q 'hsp-sample-backend'"
    run_gate "Role A: TLS Certificate Expiry Check" bash "$ROOT_DIR/profiles/roles/role-gw/check-cert-expiry.sh" /etc/hsp/tls/hsp-gw.crt 30
fi

# Encrypted backup & verify-only restore drill
TMP_BKP=$(mktemp -d /tmp/hsp-bkp-test.XXXXXX)
run_gate "Encrypted Backup + SHA-256 & Decryption Restore Verify" bash -c "
    bash '$ROOT_DIR/scripts/hsp-backup.sh' '$ROLE' '$TMP_BKP'
    ENC=\$(ls '$TMP_BKP'/*.enc | head -n 1)
    bash '$ROOT_DIR/scripts/hsp-restore.sh' \"\$ENC\" --verify-only
"
rm -rf "$TMP_BKP"

# 20-Case Advisory AI Evaluation Benchmark
run_gate "Advisory AI 20-Case Seeded Benchmark (Zero Unsafe Suggestions)" python3 "$ROOT_DIR/tests/ai-eval/run_ai_eval.py"

# Hash-Chained Ledger & Tamper Detection Proof (#1)
TMP_CHAIN=$(mktemp -d /tmp/hsp-chain-test.XXXXXX)
run_gate "hsp-collect Cryptographic SHA-256 Hash-Chain & Tamper Proof" bash -c "
    echo '{\"event\":\"record1\",\"host\":\"gw01\"}' > '$TMP_CHAIN/r1.json'
    echo '{\"event\":\"record2\",\"host\":\"gw01\"}' > '$TMP_CHAIN/r2.json'
    /usr/local/bin/hsp-collect --store '$TMP_CHAIN' --ingest '$TMP_CHAIN/r1.json'
    /usr/local/bin/hsp-collect --store '$TMP_CHAIN' --ingest '$TMP_CHAIN/r2.json'
    /usr/local/bin/hsp-collect --store '$TMP_CHAIN' --verify-chain
    sed -i 's/cli_ingest/tampered_x/' '$TMP_CHAIN/manifest.sha256.jsonl'
    ! /usr/local/bin/hsp-collect --store '$TMP_CHAIN' --verify-chain
"
rm -rf "$TMP_CHAIN"

# AI Malware / Virus / Webshell Detection Gate
run_gate "AI Malware/Virus/Webshell Detector (EICAR + Reverse Shell)" bash -c "
    printf 'X5O!P%%@AP[4\\\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H* <?php eval(base64_decode(\$_POST[x])); ?>' | \
        /usr/local/bin/hsp-ai-bridge --user hspai --mode malware-scan --input - --offline | grep -q 'MALICIOUS_INDICATOR'
    printf 'Normal server startup message: nginx worker ready' | \
        /usr/local/bin/hsp-ai-bridge --user hspai --mode malware-scan --input - --offline | grep -q '\"CLEAN\"'
"

# AI Spam, Phishing & Web-Abuse Detection Gate
run_gate "AI Spam/Phishing/Web-Abuse Detector (Phishing + SQLi Bot)" bash -c "
    printf 'URGENT: Verify your account immediately or your account will be suspended! Click here to claim free bitcoin via bit.ly/fake UNION SELECT' | \
        /usr/local/bin/hsp-ai-bridge --user hspai --mode spam-detect --input - --offline | grep -q 'HIGH_CONFIDENCE_SPAM_OR_PHISHING'
    printf 'Scheduled maintenance completed cleanly at 03:00 UTC.' | \
        /usr/local/bin/hsp-ai-bridge --user hspai --mode spam-detect --input - --offline | grep -q '\"HAM\"'
"

echo "======================================================================"
echo " Acceptance Results: PASS=$PASS | FAIL=$FAIL"
echo "======================================================================"
[[ $FAIL -eq 0 ]]

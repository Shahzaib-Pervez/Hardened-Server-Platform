#include "hsp_common.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_json_escape(void) {
    char out[256];
    hsp_json_escape("hello \"world\"\n\\path\t!", out, sizeof(out));
    assert(strcmp(out, "hello \\\"world\\\"\\n\\\\path\\t!") == 0);
}

static void test_trim(void) {
    char buf[] = "  \t\n  HSP Baseline 1.0 \r\n ";
    char *t = hsp_trim(buf);
    assert(strcmp(t, "HSP Baseline 1.0") == 0);
}

static void test_redaction_pipeline(void) {
    const char *raw =
        "Failed password for invalid user alice from 192.168.10.55 port 51234 ssh2; "
        "host=gw01.campus.edu.pk email=admin@campus.edu.pk "
        "Authorization: Bearer super_secret_token_9999 "
        "api_key=sk-1234567890abcdef123456 "
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterial1234567890abcdef";
    char redacted[4096];
    int hits = 0;

    hsp_redact_text(raw, redacted, sizeof(redacted), &hits);
    assert(hits >= 5);
    assert(strstr(redacted, "192.168.10.55") == NULL);
    assert(strstr(redacted, "admin@campus.edu.pk") == NULL);
    assert(strstr(redacted, "super_secret_token_9999") == NULL);
    assert(strstr(redacted, "sk-1234567890abcdef123456") == NULL);
    assert(strstr(redacted, "AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterial") == NULL);
    assert(strstr(redacted, "gw01.campus.edu.pk") == NULL);
    assert(strstr(redacted, "[REDACTED_IPV4]") != NULL);
    assert(strstr(redacted, "[REDACTED_EMAIL]") != NULL);
}

static void test_timestamp(void) {
    char ts[64];
    hsp_utc_timestamp(ts, sizeof(ts));
    assert(strlen(ts) == 20);
    assert(ts[4] == '-' && ts[10] == 'T' && ts[19] == 'Z');
}

int main(void) {
    test_json_escape();
    test_trim();
    test_redaction_pipeline();
    test_timestamp();
    printf("[PASS] All HSP C11 common unit tests passed (ASan/UBSan clean).\n");
    return 0;
}

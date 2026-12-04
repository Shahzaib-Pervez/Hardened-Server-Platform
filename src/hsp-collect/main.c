#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "hsp_common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#define GENESIS_HASH "0000000000000000000000000000000000000000000000000000000000000000"

static volatile sig_atomic_t g_running = 1;

static void handle_sig(int sig) {
    (void)sig;
    g_running = 0;
}

/* OpenSSL 3.0 EVP SHA-256 digest computation */
static int compute_sha256_bytes(const unsigned char *data, size_t len, char hex_out[65]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    int ok = (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
              EVP_DigestUpdate(ctx, data, len) == 1 &&
              EVP_DigestFinal_ex(ctx, hash, &hash_len) == 1);
    EVP_MD_CTX_free(ctx);

    if (!ok || hash_len != 32) return -1;
    for (unsigned int i = 0; i < hash_len; ++i) {
        snprintf(hex_out + (i * 2), 3, "%02x", hash[i]);
    }
    hex_out[64] = '\0';
    return 0;
}

static int compute_sha256_file(const char *path, char hex_out[65]) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fclose(fp);
        return -1;
    }

    int rc = -1;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1) {
        unsigned char buf[8192];
        size_t n;
        bool err = false;
        while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
            if (EVP_DigestUpdate(ctx, buf, n) != 1) {
                err = true;
                break;
            }
        }
        if (!err && !ferror(fp)) {
            unsigned char hash[EVP_MAX_MD_SIZE];
            unsigned int hash_len = 0;
            if (EVP_DigestFinal_ex(ctx, hash, &hash_len) == 1 && hash_len == 32) {
                for (unsigned int i = 0; i < hash_len; ++i) {
                    snprintf(hex_out + (i * 2), 3, "%02x", hash[i]);
                }
                hex_out[64] = '\0';
                rc = 0;
            }
        }
    }
    EVP_MD_CTX_free(ctx);
    fclose(fp);
    return rc;
}

/* Extract a JSON string value for key ("key":"value") from a single JSONL line */
static bool extract_json_str(const char *line, const char *key, char *out, size_t out_len) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(line, pat);
    if (!p) return false;
    p += strlen(pat);
    const char *end = strchr(p, '\"');
    if (!end) return false;
    size_t n = (size_t)(end - p);
    if (n >= out_len) n = out_len - 1;
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

static bool extract_json_u64(const char *line, const char *key, uint64_t *val_out) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(line, pat);
    if (!p) return false;
    p += strlen(pat);
    char *endp = NULL;
    unsigned long long v = strtoull(p, &endp, 10);
    if (endp == p) return false;
    *val_out = (uint64_t)v;
    return true;
}

/* Compute deterministic chain hash: SHA256(seq|ts|source|raw_sha256|redacted_sha256|prev_hash) */
static int compute_chain_hash(uint64_t seq, const char *ts, const char *source,
                              const char *raw_hash, const char *red_hash,
                              const char *prev_hash, char chain_out[65]) {
    char preimage[512];
    int n = snprintf(preimage, sizeof(preimage), "%llu|%s|%s|%s|%s|%s",
                     (unsigned long long)seq, ts, source, raw_hash, red_hash, prev_hash);
    if (n <= 0 || (size_t)n >= sizeof(preimage)) return -1;
    return compute_sha256_bytes((const unsigned char *)preimage, (size_t)n, chain_out);
}

/* Read the last entry's seq & chain_hash from manifest.sha256.jsonl (called under flock) */
static void read_chain_tip(const char *manifest_path, uint64_t *last_seq, char prev_hash[65]) {
    *last_seq = 0;
    snprintf(prev_hash, 65, "%s", GENESIS_HASH);

    FILE *fp = fopen(manifest_path, "r");
    if (!fp) return;

    char *line = malloc(12288);
    if (!line) {
        fclose(fp);
        return;
    }

    char last_line[12288] = {0};
    while (fgets(line, 12288, fp) != NULL) {
        if (line[0] == '{') {
            snprintf(last_line, sizeof(last_line), "%s", line);
        }
    }
    fclose(fp);
    free(line);

    if (last_line[0] == '{') {
        uint64_t s = 0;
        char ch[65] = {0};
        if (extract_json_u64(last_line, "seq", &s) &&
            extract_json_str(last_line, "chain_hash", ch, sizeof(ch)) &&
            strlen(ch) == 64) {
            *last_seq = s;
            snprintf(prev_hash, 65, "%s", ch);
        }
    }
}

/* Verify full cryptographic hash-chain integrity of manifest.sha256.jsonl */
static int verify_chain_cli(const char *store_dir, bool json_out) {
    char manifest_path[HSP_MAX_PATH];
    snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.sha256.jsonl", store_dir);

    FILE *fp = fopen(manifest_path, "r");
    if (!fp) {
        if (json_out) {
            printf("{\"verified\":true,\"records\":0,\"status\":\"EMPTY\",\"head_hash\":\"%s\",\"message\":\"No ledger entries yet.\"}\n",
                   GENESIS_HASH);
        } else {
            printf("[HSP-CHAIN] Ledger empty (0 entries) at %s\n", manifest_path);
        }
        return HSP_EXIT_OK;
    }

    char *line = malloc(12288);
    if (!line) {
        fclose(fp);
        return HSP_EXIT_RUNTIME_ERROR;
    }

    char expected_prev[65];
    snprintf(expected_prev, sizeof(expected_prev), "%s", GENESIS_HASH);
    uint64_t expected_seq = 1;
    uint64_t verified_count = 0;
    bool ok = true;
    char err_msg[256] = "All hash-chain links verified cleanly from genesis.";
    uint64_t line_no = 0;

    while (fgets(line, 12288, fp) != NULL) {
        line_no++;
        if (line[0] == '\n' || line[0] == '\0') continue;

        uint64_t seq = 0;
        char ts[64] = {0}, src[64] = {0}, raw_h[65] = {0}, red_h[65] = {0};
        char prev_h[65] = {0}, stored_chain[65] = {0}, recomputed[65] = {0};

        if (!extract_json_u64(line, "seq", &seq) ||
            !extract_json_str(line, "timestamp_utc", ts, sizeof(ts)) ||
            !extract_json_str(line, "source", src, sizeof(src)) ||
            !extract_json_str(line, "raw_sha256", raw_h, sizeof(raw_h)) ||
            !extract_json_str(line, "redacted_sha256", red_h, sizeof(red_h)) ||
            !extract_json_str(line, "prev_hash", prev_h, sizeof(prev_h)) ||
            !extract_json_str(line, "chain_hash", stored_chain, sizeof(stored_chain))) {
            ok = false;
            snprintf(err_msg, sizeof(err_msg), "TAMPER/CORRUPT: Malformed ledger record at line %llu",
                     (unsigned long long)line_no);
            break;
        }

        if (seq != expected_seq) {
            ok = false;
            snprintf(err_msg, sizeof(err_msg), "TAMPER: Sequence gap/reorder at line %llu (expected seq=%llu, got seq=%llu)",
                     (unsigned long long)line_no, (unsigned long long)expected_seq, (unsigned long long)seq);
            break;
        }

        if (strcmp(prev_h, expected_prev) != 0) {
            ok = false;
            snprintf(err_msg, sizeof(err_msg), "TAMPER: Broken prev_hash link at seq=%llu (line %llu)",
                     (unsigned long long)seq, (unsigned long long)line_no);
            break;
        }

        if (compute_chain_hash(seq, ts, src, raw_h, red_h, prev_h, recomputed) != 0 ||
            strcmp(recomputed, stored_chain) != 0) {
            ok = false;
            snprintf(err_msg, sizeof(err_msg), "TAMPER: Cryptographic SHA-256 chain_hash mismatch at seq=%llu (line %llu)",
                     (unsigned long long)seq, (unsigned long long)line_no);
            break;
        }

        snprintf(expected_prev, sizeof(expected_prev), "%s", stored_chain);
        expected_seq++;
        verified_count++;
    }

    fclose(fp);
    free(line);

    if (json_out) {
        char esc_msg[512];
        hsp_json_escape(err_msg, esc_msg, sizeof(esc_msg));
        printf("{\"verified\":%s,\"records\":%llu,\"status\":\"%s\",\"head_hash\":\"%s\",\"message\":\"%s\"}\n",
               ok ? "true" : "false",
               (unsigned long long)verified_count,
               ok ? "VERIFIED" : "TAMPER_DETECTED",
               expected_prev,
               esc_msg);
    } else {
        if (ok) {
            printf("[HSP-CHAIN] VERIFIED OK (%llu records) | head_hash=%s\n",
                   (unsigned long long)verified_count, expected_prev);
        } else {
            fprintf(stderr, "[HSP-CHAIN] %s\n", err_msg);
        }
    }
    return ok ? HSP_EXIT_OK : HSP_EXIT_FAIL_MANDATORY;
}

/* Append-only hash-chained evidence store with flock() concurrency protection */
static int store_evidence_payload(const char *store_dir, const char *source_tag,
                                  const char *payload, size_t payload_len) {
    char ts[64];
    hsp_utc_timestamp(ts, sizeof(ts));

    char raw_hash[65];
    if (compute_sha256_bytes((const unsigned char *)payload, payload_len, raw_hash) != 0) {
        return -1;
    }

    size_t red_cap = payload_len + 4096;
    char *redacted = malloc(red_cap);
    if (!redacted) return -1;

    int red_hits = 0;
    size_t red_len = hsp_redact_text(payload, redacted, red_cap, &red_hits);

    char red_hash[65];
    if (compute_sha256_bytes((const unsigned char *)redacted, red_len, red_hash) != 0) {
        free(redacted);
        return -1;
    }

    char raw_path[HSP_MAX_PATH];
    char red_path[HSP_MAX_PATH];
    char manifest_path[HSP_MAX_PATH];

    snprintf(raw_path, sizeof(raw_path), "%s/%s_%.12s.raw.json", store_dir, source_tag, raw_hash);
    snprintf(red_path, sizeof(red_path), "%s/%s_%.12s.redacted.json", store_dir, source_tag, raw_hash);
    snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.sha256.jsonl", store_dir);

    int rfd = open(raw_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
    if (rfd >= 0) {
        ssize_t wr = write(rfd, payload, payload_len);
        (void)wr;
        close(rfd);
    }

    int pfd = open(red_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    if (pfd >= 0) {
        ssize_t wr = write(pfd, redacted, red_len);
        (void)wr;
        close(pfd);
    }
    free(redacted);

    int mfd = open(manifest_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (mfd < 0) return -1;

    if (flock(mfd, LOCK_EX) == 0) {
        uint64_t last_seq = 0;
        char prev_hash[65];
        char chain_hash[65];
        read_chain_tip(manifest_path, &last_seq, prev_hash);
        uint64_t next_seq = last_seq + 1;

        if (compute_chain_hash(next_seq, ts, source_tag, raw_hash, red_hash, prev_hash, chain_hash) == 0) {
            char entry[9600];
            int elen = snprintf(entry, sizeof(entry),
                                "{\"seq\":%llu,\"timestamp_utc\":\"%s\",\"source\":\"%s\","
                                "\"raw_sha256\":\"%s\",\"redacted_sha256\":\"%s\","
                                "\"prev_hash\":\"%s\",\"chain_hash\":\"%s\","
                                "\"redactions_applied\":%d,\"raw_file\":\"%s\",\"redacted_file\":\"%s\"}\n",
                                (unsigned long long)next_seq, ts, source_tag,
                                raw_hash, red_hash, prev_hash, chain_hash,
                                red_hits, raw_path, red_path);
            if (elen > 0) {
                size_t to_write = ((size_t)elen < sizeof(entry)) ? (size_t)elen : (sizeof(entry) - 1);
                ssize_t wr = write(mfd, entry, to_write);
                (void)wr;
            }
            fsync(mfd);
        }
        flock(mfd, LOCK_UN);
    }
    close(mfd);
    return 0;
}

static int run_tcp_listener(const char *bind_ip, uint16_t port, const char *store_dir) {
    int sfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0) return -1;

    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
        close(sfd);
        return -1;
    }

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(sfd, 16) != 0) {
        close(sfd);
        return -1;
    }

    syslog(LOG_INFO, "hsp-collect %s listening on %s:%u (hash-chained store=%s)",
           HSP_VERSION, bind_ip, (unsigned)port, store_dir);

    while (g_running) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int cfd = accept(sfd, (struct sockaddr *)&peer, &plen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }

        struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        char *buf = malloc(HSP_MAX_BUF);
        if (buf) {
            size_t total = 0;
            while (total < HSP_MAX_BUF - 1) {
                ssize_t n = recv(cfd, buf + total, (HSP_MAX_BUF - 1) - total, 0);
                if (n <= 0) break;
                total += (size_t)n;
            }
            buf[total] = '\0';
            if (total > 0) {
                store_evidence_payload(store_dir, "net_ingest", buf, total);
            }
            free(buf);
        }
        close(cfd);
    }

    close(sfd);
    return 0;
}

static int ingest_file_cli(const char *input_path, const char *store_dir) {
    FILE *fp = fopen(input_path, "rb");
    if (!fp) {
        fprintf(stderr, "hsp-collect: cannot open %s: %s\n", input_path, strerror(errno));
        return HSP_EXIT_RUNTIME_ERROR;
    }
    char *buf = malloc(HSP_MAX_BUF);
    if (!buf) {
        fclose(fp);
        return HSP_EXIT_RUNTIME_ERROR;
    }
    size_t n = fread(buf, 1, HSP_MAX_BUF - 1, fp);
    buf[n] = '\0';
    fclose(fp);

    int rc = store_evidence_payload(store_dir, "cli_ingest", buf, n);
    free(buf);
    if (rc != 0) {
        fprintf(stderr, "hsp-collect: failed to store evidence in %s\n", store_dir);
        return HSP_EXIT_RUNTIME_ERROR;
    }
    printf("hsp-collect: stored, redacted & hash-chained %zu bytes into %s\n", n, store_dir);
    return HSP_EXIT_OK;
}

static int redact_file_cli(const char *in_path, const char *out_path) {
    FILE *fp = fopen(in_path, "rb");
    if (!fp) {
        fprintf(stderr, "hsp-collect: cannot open %s: %s\n", in_path, strerror(errno));
        return HSP_EXIT_RUNTIME_ERROR;
    }
    char *in_buf = malloc(HSP_MAX_BUF);
    char *out_buf = malloc(HSP_MAX_BUF + 4096);
    if (!in_buf || !out_buf) {
        free(in_buf);
        free(out_buf);
        fclose(fp);
        return HSP_EXIT_RUNTIME_ERROR;
    }
    size_t n = fread(in_buf, 1, HSP_MAX_BUF - 1, fp);
    in_buf[n] = '\0';
    fclose(fp);

    int hits = 0;
    size_t out_len = hsp_redact_text(in_buf, out_buf, HSP_MAX_BUF + 4096, &hits);

    FILE *ofp = (strcmp(out_path, "-") == 0) ? stdout : fopen(out_path, "wb");
    if (!ofp) {
        free(in_buf);
        free(out_buf);
        return HSP_EXIT_RUNTIME_ERROR;
    }
    fwrite(out_buf, 1, out_len, ofp);
    if (ofp != stdout) fclose(ofp);

    fprintf(stderr, "hsp-collect: redaction complete (%d patterns masked)\n", hits);
    free(in_buf);
    free(out_buf);
    return HSP_EXIT_OK;
}

static void print_usage(void) {
    fprintf(stderr,
            "Usage: hsp-collect [OPTIONS]\n"
            "  --listen <ip:port>          Run TCP evidence collector daemon (e.g. 10.20.0.10:9443)\n"
            "  --store <dir>               Append-only hash-chained store (default: /var/lib/hsp/evidence)\n"
            "  --ingest <file>             Ingest, SHA-256 hash-chain, redact, and archive a file\n"
            "  --verify-chain [--json]     Verify cryptographic SHA-256 chain integrity from genesis\n"
            "  --redact <in> <out|->       Apply regex PII/secret redactor to file\n"
            "  --sha256 <file>             Compute OpenSSL EVP SHA-256 digest of file\n"
            "  --user <username>           Drop privileges to unprivileged user (e.g. hspcollect)\n"
            "  --version                   Print version and exit\n");
}

int main(int argc, char **argv) {
    const char *store_dir = "/var/lib/hsp/evidence";
    const char *listen_arg = NULL;
    const char *ingest_path = NULL;
    const char *redact_in = NULL;
    const char *redact_out = NULL;
    const char *sha_path = NULL;
    const char *drop_user = NULL;
    bool verify_chain = false;
    bool json_out = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("hsp-collect %s (OpenSSL EVP SHA-256 hash-chained collector & PII redactor)\n", HSP_VERSION);
            return HSP_EXIT_OK;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return HSP_EXIT_OK;
        } else if (strcmp(argv[i], "--store") == 0 && i + 1 < argc) {
            store_dir = argv[++i];
        } else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            listen_arg = argv[++i];
        } else if (strcmp(argv[i], "--ingest") == 0 && i + 1 < argc) {
            ingest_path = argv[++i];
        } else if (strcmp(argv[i], "--verify-chain") == 0) {
            verify_chain = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (strcmp(argv[i], "--redact") == 0 && i + 2 < argc) {
            redact_in = argv[++i];
            redact_out = argv[++i];
        } else if (strcmp(argv[i], "--sha256") == 0 && i + 1 < argc) {
            sha_path = argv[++i];
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            drop_user = argv[++i];
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage();
            return HSP_EXIT_USAGE_ERROR;
        }
    }

    if (verify_chain) {
        return verify_chain_cli(store_dir, json_out);
    }

    if (sha_path) {
        char hex[65];
        if (compute_sha256_file(sha_path, hex) != 0) {
            fprintf(stderr, "hsp-collect: sha256 failed for %s\n", sha_path);
            return HSP_EXIT_RUNTIME_ERROR;
        }
        printf("%s  %s\n", hex, sha_path);
        return HSP_EXIT_OK;
    }

    if (redact_in && redact_out) {
        return redact_file_cli(redact_in, redact_out);
    }

    if (ingest_path) {
        mkdir(store_dir, 0750);
        return ingest_file_cli(ingest_path, store_dir);
    }

    if (listen_arg) {
        mkdir(store_dir, 0750);
        if (drop_user && hsp_drop_privileges(drop_user) != 0) {
            fprintf(stderr, "hsp-collect: privilege drop to %s failed\n", drop_user);
            return HSP_EXIT_RUNTIME_ERROR;
        }
        const char *colon = strchr(listen_arg, ':');
        if (!colon) {
            fprintf(stderr, "Invalid --listen format; expected ip:port\n");
            return HSP_EXIT_USAGE_ERROR;
        }
        char ip[128] = {0};
        size_t ilen = (size_t)(colon - listen_arg);
        if (ilen >= sizeof(ip)) return HSP_EXIT_USAGE_ERROR;
        memcpy(ip, listen_arg, ilen);
        uint16_t port = (uint16_t)atoi(colon + 1);

        openlog("hsp-collect", LOG_PID | LOG_NDELAY, LOG_DAEMON);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = handle_sig;
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);

        int rc = run_tcp_listener(ip, port, store_dir);
        closelog();
        return (rc == 0) ? HSP_EXIT_OK : HSP_EXIT_RUNTIME_ERROR;
    }

    print_usage();
    return HSP_EXIT_USAGE_ERROR;
}

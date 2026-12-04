#ifndef HSP_COMMON_H
#define HSP_COMMON_H

#define _POSIX_C_SOURCE 200809L

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define HSP_VERSION          "1.0.0-rc1"
#define HSP_PROFILE_NAME     "HSP-Ubuntu-24.04-Baseline"
#define HSP_PROFILE_VERSION  "1.0.0"
#define HSP_RELEASE_LABEL    "Prototype / Production-Style Engineering Release"
#define HSP_MAX_PATH         4096
#define HSP_MAX_LINE         4096
#define HSP_MAX_BUF          65536

/* Deterministic exit codes for hsp-ctl and CI gates */
#define HSP_EXIT_OK              0
#define HSP_EXIT_FAIL_MANDATORY  1
#define HSP_EXIT_FAIL_WARNING    2
#define HSP_EXIT_USAGE_ERROR     64
#define HSP_EXIT_RUNTIME_ERROR   70

/* Format current UTC timestamp as ISO-8601 (YYYY-MM-DDTHH:MM:SSZ) */
void hsp_utc_timestamp(char *buf, size_t len);

/* JSON-escape src into dst; returns number of bytes written (excluding NUL) */
size_t hsp_json_escape(const char *src, char *dst, size_t dst_len);

/* Trim leading and trailing ASCII whitespace in place */
char *hsp_trim(char *s);

/* Read entire small text file (e.g. /proc or /sys entry) into buf; returns bytes read or -1 */
ssize_t hsp_read_file_small(const char *path, char *buf, size_t buf_len);

/* Safe subprocess runner using fork()/execve()/waitpid() (no shell injection).
 * argv[0] must be absolute executable path. Captures stdout into out_buf (optional).
 * Returns child exit code (>= 0) or -1 on error. */
int hsp_exec_capture(const char *const argv[], char *out_buf, size_t out_len);

/* Drop privileges to named unprivileged user/group (setgid + setgroups + setuid) */
int hsp_drop_privileges(const char *username);

/* Check if a string contains a case-insensitive substring */
bool hsp_strcasestr_bool(const char *haystack, const char *needle);

/* Redact sensitive PII/secrets (IPv4, IPv6, emails, tokens, private keys, passwords, hostnames) */
size_t hsp_redact_text(const char *input, char *output, size_t output_len, int *redaction_count);

#endif /* HSP_COMMON_H */

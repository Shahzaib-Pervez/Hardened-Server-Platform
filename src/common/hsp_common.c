#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "hsp_common.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <regex.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

void hsp_utc_timestamp(char *buf, size_t len) {
    if (!buf || len == 0) {
        return;
    }
    time_t now = time(NULL);
    struct tm utc_tm;
    if (gmtime_r(&now, &utc_tm) == NULL) {
        snprintf(buf, len, "1970-01-01T00:00:00Z");
        return;
    }
    strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
}

size_t hsp_json_escape(const char *src, char *dst, size_t dst_len) {
    if (!dst || dst_len == 0) {
        return 0;
    }
    if (!src) {
        dst[0] = '\0';
        return 0;
    }

    size_t w = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p != '\0'; ++p) {
        const char *rep = NULL;
        char unicode_buf[8];
        switch (*p) {
            case '\"': rep = "\\\""; break;
            case '\\': rep = "\\\\"; break;
            case '\b': rep = "\\b";  break;
            case '\f': rep = "\\f";  break;
            case '\n': rep = "\\n";  break;
            case '\r': rep = "\\r";  break;
            case '\t': rep = "\\t";  break;
            default:
                if (*p < 0x20) {
                    snprintf(unicode_buf, sizeof(unicode_buf), "\\u%04x", (unsigned int)*p);
                    rep = unicode_buf;
                }
                break;
        }
        if (rep != NULL) {
            size_t rlen = strlen(rep);
            if (w + rlen >= dst_len) {
                break;
            }
            memcpy(dst + w, rep, rlen);
            w += rlen;
        } else {
            if (w + 1 >= dst_len) {
                break;
            }
            dst[w++] = (char)*p;
        }
    }
    dst[w] = '\0';
    return w;
}

char *hsp_trim(char *s) {
    if (!s) {
        return NULL;
    }
    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

ssize_t hsp_read_file_small(const char *path, char *buf, size_t buf_len) {
    if (!path || !buf || buf_len < 2) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    size_t total = 0;
    while (total < buf_len - 1) {
        ssize_t n = read(fd, buf + total, (buf_len - 1) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    return (ssize_t)total;
}

int hsp_exec_capture(const char *const argv[], char *out_buf, size_t out_len) {
    if (!argv || !argv[0]) {
        return -1;
    }
    int pipefd[2] = {-1, -1};
    if (out_buf && out_len > 0) {
        if (pipe(pipefd) != 0) {
            return -1;
        }
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (pipefd[0] >= 0) close(pipefd[0]);
        if (pipefd[1] >= 0) close(pipefd[1]);
        return -1;
    }

    if (pid == 0) {
        /* Child process: minimal sanitized environment, no shell */
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (!out_buf) {
                dup2(devnull, STDOUT_FILENO);
            }
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        if (pipefd[0] >= 0) close(pipefd[0]);
        if (pipefd[1] >= 0) {
            dup2(pipefd[1], STDOUT_FILENO);
            close(pipefd[1]);
        }

        char *const envp[] = {
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            "LC_ALL=C",
            NULL
        };
        execve(argv[0], (char *const *)argv, envp);
        _exit(127);
    }

    /* Parent */
    if (pipefd[1] >= 0) close(pipefd[1]);

    if (out_buf && out_len > 0) {
        size_t total = 0;
        while (total < out_len - 1) {
            ssize_t n = read(pipefd[0], out_buf + total, (out_len - 1) - total);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            total += (size_t)n;
        }
        out_buf[total] = '\0';
        close(pipefd[0]);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return -1;
}

int hsp_drop_privileges(const char *username) {
    if (!username || username[0] == '\0') {
        return -1;
    }
    if (geteuid() != 0) {
        /* Already unprivileged */
        return 0;
    }
    struct passwd *pw = getpwnam(username);
    if (!pw) {
        return -1;
    }
    if (setgroups(0, NULL) != 0) {
        return -1;
    }
    if (setgid(pw->pw_gid) != 0) {
        return -1;
    }
    if (setuid(pw->pw_uid) != 0) {
        return -1;
    }
    /* Verify privilege drop cannot be undone */
    if (setuid(0) == 0) {
        return -1;
    }
    return 0;
}

bool hsp_strcasestr_bool(const char *haystack, const char *needle) {
    if (!haystack || !needle) return false;
    size_t nlen = strlen(needle);
    if (nlen == 0) return true;
    for (const char *p = haystack; *p != '\0'; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

typedef struct {
    const char *pattern;
    const char *replacement;
} hsp_redact_rule_t;

static const hsp_redact_rule_t REDACT_RULES[] = {
    /* Private key blocks or key-like headers */
    { "-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY_HEADER]" },
    /* Bearer / API tokens / OpenAI / GitHub / AWS-like secrets */
    { "(Bearer[[:space:]]+|token[=:][[:space:]]*|api[_-]?key[=:][[:space:]]*|password[=:][[:space:]]*|passwd[=:][[:space:]]*|secret[=:][[:space:]]*)[^[:space:]\",;]+", "\\1[REDACTED_SECRET]" },
    { "sk-[A-Za-z0-9_-]{16,}", "[REDACTED_API_KEY]" },
    { "ghp_[A-Za-z0-9]{20,}", "[REDACTED_GH_TOKEN]" },
    { "ssh-(ed25519|rsa|ecdsa)[[:space:]]+[A-Za-z0-9+/=]{20,}", "[REDACTED_SSH_KEY]" },
    /* Email addresses */
    { "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}", "[REDACTED_EMAIL]" },
    /* IPv4 addresses */
    { "([0-9]{1,3}\\.){3}[0-9]{1,3}", "[REDACTED_IPV4]" },
    /* IPv6 addresses (simplified standard forms) */
    { "([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}", "[REDACTED_IPV6]" },
    /* Common SSH / sudo username patterns in auth logs */
    { "(for invalid user |for user |USER=|user=)([A-Za-z_][A-Za-z0-9._-]{1,31})", "\\1[REDACTED_USER]" },
    /* Hostnames in FQDN format (.local, .internal, .edu, .org, .com, .net, .pk) */
    { "[a-zA-Z0-9-]+\\.[a-zA-Z0-9.-]+\\.(local|internal|corp|lan|edu|org|com|net|pk)", "[REDACTED_HOST]" }
};

static size_t apply_single_regex(const char *src, const char *pattern, const char *replacement,
                                 char *dst, size_t dst_len, int *hits) {
    regex_t re;
    if (regcomp(&re, pattern, REG_EXTENDED) != 0) {
        snprintf(dst, dst_len, "%s", src);
        return strlen(dst);
    }

    size_t w = 0;
    const char *cursor = src;
    regmatch_t pm[4];

    while (*cursor != '\0' && w < dst_len - 1) {
        if (regexec(&re, cursor, 4, pm, 0) != 0 || pm[0].rm_so == -1) {
            size_t rem = strlen(cursor);
            if (w + rem >= dst_len) rem = dst_len - 1 - w;
            memcpy(dst + w, cursor, rem);
            w += rem;
            break;
        }
        /* Copy prefix before match */
        size_t prefix_len = (size_t)pm[0].rm_so;
        if (w + prefix_len >= dst_len) prefix_len = dst_len - 1 - w;
        memcpy(dst + w, cursor, prefix_len);
        w += prefix_len;

        /* Expand replacement (supports \1 group preservation) */
        for (const char *r = replacement; *r != '\0' && w < dst_len - 1; ++r) {
            if (r[0] == '\\' && r[1] == '1' && pm[1].rm_so >= 0 && pm[1].rm_eo >= pm[1].rm_so) {
                size_t g1_len = (size_t)(pm[1].rm_eo - pm[1].rm_so);
                if (w + g1_len >= dst_len) g1_len = dst_len - 1 - w;
                memcpy(dst + w, cursor + pm[1].rm_so, g1_len);
                w += g1_len;
                r++;
            } else {
                dst[w++] = *r;
            }
        }
        if (hits) (*hits)++;

        if (pm[0].rm_eo == 0) {
            if (w < dst_len - 1) dst[w++] = *cursor;
            cursor++;
        } else {
            cursor += pm[0].rm_eo;
        }
    }
    dst[w] = '\0';
    regfree(&re);
    return w;
}

size_t hsp_redact_text(const char *input, char *output, size_t output_len, int *redaction_count) {
    if (!input || !output || output_len == 0) {
        return 0;
    }
    if (redaction_count) {
        *redaction_count = 0;
    }

    char *buf_a = malloc(output_len);
    char *buf_b = malloc(output_len);
    if (!buf_a || !buf_b) {
        free(buf_a);
        free(buf_b);
        snprintf(output, output_len, "%s", input);
        return strlen(output);
    }

    snprintf(buf_a, output_len, "%s", input);
    size_t num_rules = sizeof(REDACT_RULES) / sizeof(REDACT_RULES[0]);
    for (size_t i = 0; i < num_rules; ++i) {
        apply_single_regex(buf_a, REDACT_RULES[i].pattern, REDACT_RULES[i].replacement,
                           buf_b, output_len, redaction_count);
        char *tmp = buf_a;
        buf_a = buf_b;
        buf_b = tmp;
    }

    size_t final_len = strlen(buf_a);
    if (final_len >= output_len) {
        final_len = output_len - 1;
    }
    memcpy(output, buf_a, final_len);
    output[final_len] = '\0';

    free(buf_a);
    free(buf_b);
    return final_len;
}

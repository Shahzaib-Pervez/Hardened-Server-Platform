#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "hsp_common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#define MAX_WATCHES     64
#define MAX_EVENTS      16
#define INOTIFY_BUF_LEN 8192

typedef struct {
    int wd;
    char path[256];
} watch_entry_t;

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_reload = 0;

static watch_entry_t g_watches[MAX_WATCHES];
static size_t g_watch_count = 0;

static const char *DEFAULT_WATCH_PATHS[] = {
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d",
    "/etc/nftables.conf",
    "/etc/apparmor.d",
    "/etc/nginx",
    "/etc/audit/rules.d"
};

static void handle_signal(int sig) {
    if (sig == SIGTERM || sig == SIGINT) {
        g_running = 0;
    } else if (sig == SIGHUP) {
        g_reload = 1;
    }
}

static const char *lookup_watch_path(int wd) {
    for (size_t i = 0; i < g_watch_count; ++i) {
        if (g_watches[i].wd == wd) {
            return g_watches[i].path;
        }
    }
    return "unknown";
}

static void format_mask(uint32_t mask, char *buf, size_t len) {
    buf[0] = '\0';
    struct { uint32_t bit; const char *name; } flags[] = {
        { IN_MODIFY,        "MODIFY" },
        { IN_ATTRIB,        "ATTRIB" },
        { IN_CLOSE_WRITE,   "CLOSE_WRITE" },
        { IN_MOVED_FROM,    "MOVED_FROM" },
        { IN_MOVED_TO,      "MOVED_TO" },
        { IN_CREATE,        "CREATE" },
        { IN_DELETE,        "DELETE" },
        { IN_DELETE_SELF,   "DELETE_SELF" },
        { IN_MOVE_SELF,     "MOVE_SELF" }
    };
    size_t n = sizeof(flags) / sizeof(flags[0]);
    for (size_t i = 0; i < n; ++i) {
        if (mask & flags[i].bit) {
            if (buf[0] != '\0' && strlen(buf) + 1 < len) {
                strcat(buf, "|");
            }
            if (strlen(buf) + strlen(flags[i].name) < len - 1) {
                strcat(buf, flags[i].name);
            }
        }
    }
    if (buf[0] == '\0') {
        snprintf(buf, len, "OTHER(0x%x)", mask);
    }
}

static void forward_to_collector(const char *collector_host, uint16_t collector_port,
                                 const char *json_payload) {
    if (!collector_host || collector_host[0] == '\0' || collector_port == 0) {
        return;
    }
    int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0) return;

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(collector_port);
    if (inet_pton(AF_INET, collector_host, &addr.sin_addr) == 1) {
        if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            size_t len = strlen(json_payload);
            ssize_t ignored = send(sock, json_payload, len, MSG_NOSIGNAL);
            (void)ignored;
            ignored = send(sock, "\n", 1, MSG_NOSIGNAL);
            (void)ignored;
        }
    }
    close(sock);
}

static void emit_alert(const char *path, const char *filename, uint32_t mask,
                       const char *alert_log_path, const char *collector_host,
                       uint16_t collector_port) {
    char ts[64], mask_str[128], full_path[512];
    hsp_utc_timestamp(ts, sizeof(ts));
    format_mask(mask, mask_str, sizeof(mask_str));

    if (filename && filename[0] != '\0') {
        snprintf(full_path, sizeof(full_path), "%s/%s", path, filename);
    } else {
        snprintf(full_path, sizeof(full_path), "%s", path);
    }

    char esc_path[1024], hostname[128] = "unknown";
    if (gethostname(hostname, sizeof(hostname) - 1) != 0) {
        snprintf(hostname, sizeof(hostname), "unknown");
    }
    hsp_json_escape(full_path, esc_path, sizeof(esc_path));

    const char *severity = "HIGH";
    if (strstr(full_path, "sudoers") || strstr(full_path, "shadow") ||
        strstr(full_path, "sshd_config") || strstr(full_path, "nftables") ||
        strstr(full_path, "apparmor")) {
        severity = "CRITICAL";
    }

    char json_line[2048];
    snprintf(json_line, sizeof(json_line),
             "{\"event\":\"hsp_file_integrity\",\"timestamp_utc\":\"%s\","
             "\"host\":\"%s\",\"severity\":\"%s\",\"path\":\"%s\",\"mask\":\"%s\"}",
             ts, hostname, severity, esc_path, mask_str);

    syslog(LOG_WARNING, "%s", json_line);

    if (alert_log_path && alert_log_path[0] != '\0') {
        int fd = open(alert_log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
        if (fd >= 0) {
            ssize_t w1 = write(fd, json_line, strlen(json_line));
            ssize_t w2 = write(fd, "\n", 1);
            (void)w1;
            (void)w2;
            close(fd);
        }
    }

    forward_to_collector(collector_host, collector_port, json_line);
}

static void register_watch(int ifd, const char *path) {
    if (g_watch_count >= MAX_WATCHES) return;
    if (access(path, F_OK) != 0) return;

    uint32_t mask = IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE |
                    IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE |
                    IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF;
    int wd = inotify_add_watch(ifd, path, mask);
    if (wd < 0) {
        syslog(LOG_ERR, "hsp-watch: inotify_add_watch failed for %s: %s", path, strerror(errno));
        return;
    }
    g_watches[g_watch_count].wd = wd;
    snprintf(g_watches[g_watch_count].path, sizeof(g_watches[g_watch_count].path), "%s", path);
    g_watch_count++;
}

static void load_default_watches(int ifd, const char *extra_path) {
    g_watch_count = 0;
    size_t n = sizeof(DEFAULT_WATCH_PATHS) / sizeof(DEFAULT_WATCH_PATHS[0]);
    for (size_t i = 0; i < n; ++i) {
        register_watch(ifd, DEFAULT_WATCH_PATHS[i]);
    }
    if (extra_path && extra_path[0] != '\0') {
        register_watch(ifd, extra_path);
    }
}

static void print_usage(void) {
    fprintf(stderr,
            "Usage: hsp-watch [OPTIONS]\n"
            "  --watch <path>            Additional file/directory to monitor\n"
            "  --log <path>              Append JSON alerts to local log file\n"
            "  --collector <ip:port>     Forward JSON alerts to hsp-collect\n"
            "  --user <username>         Drop privileges to unprivileged user (e.g. hspwatch)\n"
            "  --max-events <N>          Exit cleanly after N events (for automated testing)\n"
            "  --version                 Print version and exit\n");
}

int main(int argc, char **argv) {
    const char *extra_watch = NULL;
    const char *alert_log = "/var/log/hsp/hsp-watch.jsonl";
    const char *drop_user = NULL;
    char collector_host[128] = {0};
    uint16_t collector_port = 0;
    int max_events = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("hsp-watch %s (inotify/epoll real-time integrity daemon)\n", HSP_VERSION);
            return HSP_EXIT_OK;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return HSP_EXIT_OK;
        } else if (strcmp(argv[i], "--watch") == 0 && i + 1 < argc) {
            extra_watch = argv[++i];
        } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            alert_log = argv[++i];
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            drop_user = argv[++i];
        } else if (strcmp(argv[i], "--max-events") == 0 && i + 1 < argc) {
            max_events = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--collector") == 0 && i + 1 < argc) {
            const char *arg = argv[++i];
            const char *colon = strchr(arg, ':');
            if (colon) {
                size_t hlen = (size_t)(colon - arg);
                if (hlen < sizeof(collector_host)) {
                    memcpy(collector_host, arg, hlen);
                    collector_host[hlen] = '\0';
                    collector_port = (uint16_t)atoi(colon + 1);
                }
            }
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage();
            return HSP_EXIT_USAGE_ERROR;
        }
    }

    openlog("hsp-watch", LOG_PID | LOG_NDELAY, LOG_AUTHPRIV);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) {
        syslog(LOG_ERR, "hsp-watch: inotify_init1 failed: %s", strerror(errno));
        closelog();
        return HSP_EXIT_RUNTIME_ERROR;
    }

    load_default_watches(ifd, extra_watch);

    /* Drop privileges after registering kernel inotify descriptors */
    if (drop_user && drop_user[0] != '\0') {
        if (hsp_drop_privileges(drop_user) != 0) {
            syslog(LOG_ERR, "hsp-watch: failed to drop privileges to %s", drop_user);
            close(ifd);
            closelog();
            return HSP_EXIT_RUNTIME_ERROR;
        }
    }

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        syslog(LOG_ERR, "hsp-watch: epoll_create1 failed: %s", strerror(errno));
        close(ifd);
        closelog();
        return HSP_EXIT_RUNTIME_ERROR;
    }

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = ifd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, ifd, &ev) != 0) {
        syslog(LOG_ERR, "hsp-watch: epoll_ctl failed: %s", strerror(errno));
        close(epfd);
        close(ifd);
        closelog();
        return HSP_EXIT_RUNTIME_ERROR;
    }

    syslog(LOG_INFO, "hsp-watch %s started: monitoring %zu critical paths (uid=%u)",
           HSP_VERSION, g_watch_count, (unsigned)getuid());

    struct epoll_event events[MAX_EVENTS];
    alignas(struct inotify_event) char buf[INOTIFY_BUF_LEN];
    int processed = 0;

    while (g_running) {
        if (g_reload) {
            g_reload = 0;
            syslog(LOG_INFO, "hsp-watch: received SIGHUP; reloading watch descriptors");
            for (size_t i = 0; i < g_watch_count; ++i) {
                inotify_rm_watch(ifd, g_watches[i].wd);
            }
            load_default_watches(ifd, extra_watch);
        }

        int nfds = epoll_wait(epfd, events, MAX_EVENTS, 1000);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            syslog(LOG_ERR, "hsp-watch: epoll_wait error: %s", strerror(errno));
            break;
        }

        for (int i = 0; i < nfds; ++i) {
            if (events[i].data.fd != ifd) continue;
            for (;;) {
                ssize_t len = read(ifd, buf, sizeof(buf));
                if (len < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    break;
                }
                if (len == 0) break;

                ssize_t offset = 0;
                while (offset < len) {
                    const struct inotify_event *ie = (const struct inotify_event *)(buf + offset);
                    const char *base_path = lookup_watch_path(ie->wd);
                    const char *fname = (ie->len > 0) ? ie->name : NULL;
                    emit_alert(base_path, fname, ie->mask, alert_log, collector_host, collector_port);
                    processed++;
                    offset += (ssize_t)(sizeof(struct inotify_event) + ie->len);
                    if (max_events > 0 && processed >= max_events) {
                        g_running = 0;
                        break;
                    }
                }
            }
        }
    }

    syslog(LOG_INFO, "hsp-watch: shutting down cleanly after %d events", processed);
    close(epfd);
    close(ifd);
    closelog();
    return HSP_EXIT_OK;
}

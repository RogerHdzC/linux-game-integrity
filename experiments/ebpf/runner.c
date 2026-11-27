/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "core.h"
#include "sensor_bytes.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t interrupted;
static void on_signal(int sig) { interrupted = sig; }

static int output(const char *line, size_t length)
{
    while (length && !interrupted) {
        ssize_t n = write(STDOUT_FILENO, line, length);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        line += n;
        length -= (size_t)n;
    }
    return length ? -1 : 0;
}

struct stream {
    uint64_t expected;
    uint64_t consumed;
    unsigned char seen[(LGI_MAX_COUNT + 7) / 8];
    bool valid;
};

static int event_received(void *context, void *data, size_t size)
{
    struct stream *stream = context;
    if (!lgi_valid_event(data, size, stream->expected))
        goto fail;
    struct lgi_event event;
    memcpy(&event, data, sizeof(event));
    uint64_t index = event.sequence - 1;
    if (stream->seen[index / 8] & (1U << (index % 8)))
        goto fail;
    stream->seen[index / 8] |= (unsigned char)(1U << (index % 8));
    char line[256];
    int n = snprintf(line, sizeof(line),
                     "{\"version\":1,\"type\":\"event\",\"kind\":\"getpid\","
                     "\"monotonicNs\":%" PRIu64 ",\"sequence\":%" PRIu64 "}\n",
                     (uint64_t)event.monotonic_ns, (uint64_t)event.sequence);
    if (n < 0 || (size_t)n >= sizeof(line) || output(line, (size_t)n) != 0)
        goto fail;
    stream->consumed++;
    return 0;
fail:
    stream->valid = false;
    return -EIO;
}

/* libbpf diagnostics can include addresses and paths; emit only our error codes. */
static int quiet_libbpf(enum libbpf_print_level level, const char *format, va_list args)
{
    (void)level;
    (void)format;
    (void)args;
    return 0;
}

static int dedicated_cgroup(const char *path, uint64_t *id)
{
    const char prefix[] = "/sys/fs/cgroup/lgi-ebpf-";
    if (strncmp(path, prefix, sizeof(prefix) - 1) != 0)
        return -1;
    const char *suffix = path + sizeof(prefix) - 1;
    if (!*suffix || strspn(suffix, "abcdefghijklmnopqrstuvwxyz0123456789-") != strlen(suffix))
        return -1;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct statfs fs;
    if (fstatfs(fd, &fs) != 0 || fs.f_type != CGROUP2_SUPER_MAGIC)
        goto fail;
    int procs = openat(fd, "cgroup.procs", O_RDONLY | O_CLOEXEC);
    char byte;
    if (procs < 0)
        goto fail;
    ssize_t n = read(procs, &byte, 1);
    close(procs);
    if (n != 0)
        goto fail;
    int scan_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (scan_fd < 0)
        goto fail;
    DIR *dir = fdopendir(scan_fd);
    if (!dir) {
        close(scan_fd);
        goto fail;
    }
    bool leaf = true;
    struct dirent *entry;
    for (;;) {
        errno = 0;
        entry = readdir(dir);
        if (!entry) {
            if (errno)
                leaf = false;
            break;
        }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
            continue;
        struct stat st;
        if (fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || S_ISDIR(st.st_mode))
            leaf = false;
    }
    if (closedir(dir) != 0)
        leaf = false;
    if (!leaf)
        goto fail;
    union {
        struct file_handle handle;
        unsigned char storage[sizeof(struct file_handle) + sizeof(uint64_t)];
    } handle = {0};
    handle.handle.handle_bytes = sizeof(uint64_t);
    int mount_id;
    if (name_to_handle_at(fd, "", &handle.handle, &mount_id, AT_EMPTY_PATH) != 0 ||
        handle.handle.handle_bytes != sizeof(uint64_t))
        goto fail;
    memcpy(id, handle.handle.f_handle, sizeof(*id));
    if (!*id)
        goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}

static int move_child(int cgroup, pid_t child)
{
    int fd = openat(cgroup, "cgroup.procs", O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char pid[32];
    int length = snprintf(pid, sizeof(pid), "%ld", (long)child);
    ssize_t n = write(fd, pid, (size_t)length);
    close(fd);
    return n == length ? 0 : -1;
}

static void child_main(int gate, int result_fd, uid_t uid, gid_t gid,
                       pid_t parent, uint64_t count, uint64_t interval)
{
    struct __user_cap_header_struct cap_header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct caps[2] = {{0}, {0}};
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent ||
        setgroups(0, NULL) != 0 || setgid(gid) != 0 || setuid(uid) != 0 ||
        syscall(SYS_capset, &cap_header, caps) != 0 ||
        prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        _exit(1);
    if (write(result_fd, "r", 1) != 1)
        _exit(1);
    char start;
    if (read(gate, &start, 1) != 1)
        _exit(1);
    close(gate);
    struct lgi_workload_result result;
    int rc = lgi_workload(count, interval, &result);
    if (write(result_fd, &result, sizeof(result)) != sizeof(result))
        rc = -1;
    close(result_fd);
    _exit(rc ? 1 : 0);
}

static int usage(void)
{
    fputs("Usage: lgi-runner CGROUP COUNT INTERVAL_US UID GID MODE\n"
          "MODE: observe, baseline, outside, or saturation\n"
          "Owner-executed lab runner; no automatic privilege elevation.\n", stderr);
    return 2;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--help")) {
        usage();
        return 0;
    }
    uint64_t count, interval, uid, gid;
    if (argc != 7 || !lgi_parse_number(argv[2], 1, LGI_MAX_COUNT, &count) ||
        !lgi_parse_number(argv[3], 0, 100000, &interval) ||
        !lgi_parse_number(argv[4], 1, UINT32_MAX - 1, &uid) ||
        !lgi_parse_number(argv[5], 1, UINT32_MAX - 1, &gid))
        return usage();
    bool baseline = !strcmp(argv[6], "baseline");
    bool outside = !strcmp(argv[6], "outside");
    bool saturation = !strcmp(argv[6], "saturation");
    if (!baseline && !outside && !saturation && strcmp(argv[6], "observe"))
        return usage();
    if (geteuid() != 0) {
        fputs("Owner must explicitly invoke this runner with lab privileges.\n", stderr);
        return 1;
    }
    struct sigaction action = {.sa_handler = on_signal};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL) ||
        sigaction(SIGALRM, &action, NULL))
        return 1;
    signal(SIGPIPE, SIG_IGN);
    alarm(60);
    uint64_t cgroup_id;
    int cgroup = dedicated_cgroup(argv[1], &cgroup_id);
    if (cgroup < 0) {
        fputs("Dedicated empty cgroup v2 leaf unavailable.\n", stderr);
        return 1;
    }
    int gate[2] = {-1, -1}, result_pipe[2] = {-1, -1};
    struct bpf_object *object = NULL;
    struct bpf_link *link = NULL;
    struct ring_buffer *ring = NULL;
    struct stream stream = {.expected = count, .valid = true};
    struct lgi_counters counters = {0};
    struct lgi_workload_result workload = {0};
    struct rusage child_usage = {0}, collector_usage = {0};
    pid_t child = -1;
    bool reaped = false, workload_ok = false, detached = baseline;
    int rc = 1, child_status = 0, counts_fd = -1;
    const char *error = "setup_failed";
    if (pipe2(gate, O_CLOEXEC) || pipe2(result_pipe, O_CLOEXEC))
        goto cleanup;
    pid_t parent = getpid();
    /* Fork before creating any BPF descriptors; child never inherits a sensor. */
    child = fork();
    if (child < 0)
        goto cleanup;
    if (!child) {
        close(gate[1]);
        close(result_pipe[0]);
        close(cgroup);
        child_main(gate[0], result_pipe[1], (uid_t)uid, (gid_t)gid,
                   parent, count, interval);
    }
    close(gate[0]);
    gate[0] = -1;
    close(result_pipe[1]);
    result_pipe[1] = -1;
    if (!outside && move_child(cgroup, child) != 0) {
        error = "cgroup_move_failed";
        goto cleanup;
    }
    char ready;
    if (read(result_pipe[0], &ready, 1) != 1 || ready != 'r') {
        error = "workload_privilege_drop_failed";
        goto cleanup;
    }
    if (!baseline) {
        libbpf_set_print(quiet_libbpf);
        object = bpf_object__open_mem(sensor_bytes, sizeof(sensor_bytes), NULL);
        if (!object || libbpf_get_error(object)) {
            object = NULL;
            error = "object_open_failed";
            goto cleanup;
        }
        if (bpf_object__load(object)) {
            error = "load_failed";
            goto cleanup;
        }
        int selection_fd = bpf_object__find_map_fd_by_name(object, "selection");
        counts_fd = bpf_object__find_map_fd_by_name(object, "counters");
        int events_fd = bpf_object__find_map_fd_by_name(object, "events");
        uint32_t zero = 0;
        if (selection_fd < 0 || counts_fd < 0 || events_fd < 0 ||
            bpf_map_update_elem(selection_fd, &zero, &cgroup_id, BPF_ANY))
            goto cleanup;
        ring = ring_buffer__new(events_fd, event_received, &stream, NULL);
        struct bpf_program *program = bpf_object__find_program_by_name(object, "observe");
        if (!ring || !program)
            goto cleanup;
        link = bpf_program__attach_raw_tracepoint(program, "sys_enter");
        if (!link || libbpf_get_error(link)) {
            link = NULL;
            error = "attach_failed";
            goto cleanup;
        }
    }
    if (write(gate[1], "s", 1) != 1)
        goto cleanup;
    close(gate[1]);
    gate[1] = -1;
    uint64_t start = lgi_now();
    while (!interrupted) {
        pid_t finished = wait4(child, &child_status, WNOHANG, &child_usage);
        if (finished == child) {
            reaped = true;
            break;
        }
        if (finished < 0 || lgi_now() - start > 30000000000ULL) {
            error = "workload_failed_or_timed_out";
            goto cleanup;
        }
        if (ring && !saturation) {
            if (ring_buffer__poll(ring, 10) < 0) {
                error = "collection_failed";
                goto cleanup;
            }
        } else {
            usleep(10000);
        }
    }
    if (interrupted) {
        error = "interrupted";
        goto cleanup;
    }
    if (read(result_pipe[0], &workload, sizeof(workload)) != sizeof(workload)) {
        error = "missing_workload_result";
        goto cleanup;
    }
    workload_ok = WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0 &&
                  workload.completed == count && workload.elapsed_ns != 0;
    error = "incomplete_collection";
cleanup:
    if (child > 0 && !reaped) {
        kill(child, SIGKILL);
        while (wait4(child, &child_status, 0, &child_usage) < 0 && errno == EINTR) {}
    }
    if (link) {
        detached = bpf_link__destroy(link) == 0;
        link = NULL;
    }
    if (ring && stream.valid && !interrupted) {
        int drained;
        do {
            drained = ring_buffer__consume(ring);
        } while (drained > 0 && !interrupted);
        if (drained < 0)
            stream.valid = false;
    }
    uint32_t zero = 0;
    bool counts_ok = counts_fd >= 0 && bpf_map_lookup_elem(counts_fd, &zero, &counters) == 0;
    uint64_t expected = outside ? 0 : count;
    bool complete = !baseline && detached && counts_ok && !interrupted &&
                    lgi_reconciled(&counters, stream.consumed, expected,
                                   workload_ok, stream.valid);
    if (baseline && workload_ok && !interrupted)
        rc = 0;
    if (complete)
        rc = 0;
    ring_buffer__free(ring);
    bpf_object__close(object);
    close(cgroup);
    for (unsigned i = 0; i < 2; i++) {
        if (gate[i] >= 0) close(gate[i]);
        if (result_pipe[i] >= 0) close(result_pipe[i]);
    }
    getrusage(RUSAGE_SELF, &collector_usage);
    char summary[1024];
    int length = snprintf(summary, sizeof(summary),
        "{\"version\":1,\"type\":\"summary\",\"mode\":\"%s\",\"stimulus\":\"synthetic\","
        "\"workloadCount\":%" PRIu64 ",\"intervalUs\":%" PRIu64 ","
        "\"expected\":%" PRIu64 ",\"attempted\":%" PRIu64 ",\"submitted\":%" PRIu64 ","
        "\"reservationFailed\":%" PRIu64 ",\"consumed\":%" PRIu64 ","
        "\"workloadCompleted\":%s,\"collectionComplete\":%s,\"detached\":%s,"
        "\"workloadElapsedNs\":%" PRIu64 ",\"collectorMaxRssKiB\":%ld,"
        "\"collectorCpuUs\":%ld,\"workloadCpuUs\":%ld}\n",
        argv[6], count, interval, expected, (uint64_t)counters.attempted, (uint64_t)counters.submitted,
        (uint64_t)counters.reservation_failed, stream.consumed,
        workload_ok ? "true" : "false", complete ? "true" : "false",
        detached ? "true" : "false", workload.elapsed_ns, collector_usage.ru_maxrss,
        collector_usage.ru_utime.tv_sec * 1000000L + collector_usage.ru_utime.tv_usec +
        collector_usage.ru_stime.tv_sec * 1000000L + collector_usage.ru_stime.tv_usec,
        child_usage.ru_utime.tv_sec * 1000000L + child_usage.ru_utime.tv_usec +
        child_usage.ru_stime.tv_sec * 1000000L + child_usage.ru_stime.tv_usec);
    if (length < 0 || (size_t)length >= sizeof(summary) || output(summary, (size_t)length))
        rc = 1;
    if (rc)
        fprintf(stderr, "Experiment failed: %s. No completeness claim.\n", error);
    alarm(0);
    return interrupted ? 3 : rc;
}

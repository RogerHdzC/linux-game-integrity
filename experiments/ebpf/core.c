/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "core.h"
#include <errno.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if !defined(__x86_64__) || defined(__ILP32__)
#error "This experiment requires native x86-64"
#endif
_Static_assert(SYS_getpid == LGI_SYS_GETPID, "Unexpected syscall ABI");

bool lgi_parse_number(const char *text, uint64_t min, uint64_t max, uint64_t *out)
{
    uint64_t n = 0;
    if (!text || !*text)
        return false;
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p < '0' || *p > '9' || n > max / 10 ||
            (n == max / 10 && (uint64_t)(*p - '0') > max % 10))
            return false;
        n = n * 10 + (*p - '0');
    }
    if (n < min)
        return false;
    *out = n;
    return true;
}

bool lgi_reconciled(const struct lgi_counters *c, uint64_t consumed,
                    uint64_t expected, bool workload_ok, bool stream_ok)
{
    return workload_ok && stream_ok && c->attempted == expected &&
           c->submitted <= c->attempted &&
           c->reservation_failed == c->attempted - c->submitted &&
           consumed == c->submitted && c->reservation_failed == 0;
}

bool lgi_valid_event(const void *data, size_t size, uint64_t expected)
{
    struct lgi_event e;
    if (size != sizeof(e))
        return false;
    memcpy(&e, data, sizeof(e));
    return e.version == LGI_VERSION && e.kind == LGI_GETPID &&
           e.monotonic_ns != 0 && e.sequence > 0 && e.sequence <= expected;
}

uint64_t lgi_now(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0)
        return 0;
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

int lgi_workload(uint64_t count, uint64_t interval_us,
                 struct lgi_workload_result *result)
{
    memset(result, 0, sizeof(*result));
    uint64_t start = lgi_now();
    if (!start)
        return -1;
    for (uint64_t i = 0; i < count; i++) {
        if (lgi_now() - start >= 30000000000ULL || syscall(SYS_getpid) <= 0)
            return -1;
        result->completed++;
        if (interval_us && i + 1 < count) {
            struct timespec delay = {.tv_sec = 0,
                                    .tv_nsec = (long)interval_us * 1000};
            if (nanosleep(&delay, NULL) != 0)
                return -1;
        }
    }
    result->elapsed_ns = lgi_now() - start;
    return 0;
}

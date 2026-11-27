/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "protocol.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} selection SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct lgi_counters);
} counters SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, LGI_RING_BYTES);
} events SEC(".maps");

SEC("raw_tracepoint/sys_enter")
int observe(struct bpf_raw_tracepoint_args *ctx)
{
    __u32 zero = 0;
    __u64 *target = bpf_map_lookup_elem(&selection, &zero);
    if (!target || !*target || bpf_get_current_cgroup_id() != *target)
        return 0;
    /* The syscall number is tracepoint metadata; no arguments are inspected. */
    if (ctx->args[1] != LGI_SYS_GETPID)
        return 0;
    struct lgi_counters *counts = bpf_map_lookup_elem(&counters, &zero);
    if (!counts)
        return 0;
    __u64 sequence = __sync_fetch_and_add(&counts->attempted, 1) + 1;
    struct lgi_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        __sync_fetch_and_add(&counts->reservation_failed, 1);
        return 0;
    }
    event->version = LGI_VERSION;
    event->kind = LGI_GETPID;
    event->monotonic_ns = bpf_ktime_get_ns();
    event->sequence = sequence;
    bpf_ringbuf_submit(event, 0);
    __sync_fetch_and_add(&counts->submitted, 1);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";

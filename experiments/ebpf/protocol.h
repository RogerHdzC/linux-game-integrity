/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef LGI_EBPF_PROTOCOL_H
#define LGI_EBPF_PROTOCOL_H
#include <linux/types.h>

#define LGI_VERSION 1
#define LGI_GETPID 1
#define LGI_RING_BYTES (1U << 20)
#define LGI_MAX_COUNT 1000000U
/* Initial experiment supports the native x86-64 syscall ABI only. */
#define LGI_SYS_GETPID 39

struct lgi_event {
    __u32 version;
    __u32 kind;
    __u64 monotonic_ns;
    __u64 sequence;
};
struct lgi_counters {
    __u64 attempted;
    __u64 submitted;
    __u64 reservation_failed;
};
_Static_assert(sizeof(struct lgi_event) == 24, "Unexpected event ABI");
#endif

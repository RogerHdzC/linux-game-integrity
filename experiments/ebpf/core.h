/* SPDX-License-Identifier: Apache-2.0 */
#ifndef LGI_EBPF_CORE_H
#define LGI_EBPF_CORE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "protocol.h"

struct lgi_workload_result {
    uint64_t completed;
    uint64_t elapsed_ns;
};
bool lgi_parse_number(const char *text, uint64_t min, uint64_t max, uint64_t *out);
bool lgi_reconciled(const struct lgi_counters *c, uint64_t consumed,
                    uint64_t expected, bool workload_ok, bool stream_ok);
bool lgi_valid_event(const void *data, size_t size, uint64_t expected);
uint64_t lgi_now(void);
int lgi_workload(uint64_t count, uint64_t interval_us,
                 struct lgi_workload_result *result);
#endif

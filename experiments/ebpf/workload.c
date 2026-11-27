/* SPDX-License-Identifier: Apache-2.0 */
#include "core.h"
#include <inttypes.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    uint64_t count, interval;
    if (argc != 3 || !lgi_parse_number(argv[1], 1, LGI_MAX_COUNT, &count) ||
        !lgi_parse_number(argv[2], 0, 100000, &interval)) {
        fputs("Usage: lgi-workload COUNT INTERVAL_US\n", stderr);
        return 2;
    }
    struct lgi_workload_result result;
    if (lgi_workload(count, interval, &result) != 0)
        return 1;
    if (printf("{\"version\":1,\"type\":\"workload\",\"stimulus\":\"synthetic\","
               "\"completed\":%" PRIu64 ",\"elapsedNs\":%" PRIu64 "}\n",
               result.completed, result.elapsed_ns) < 0 || fflush(stdout) != 0)
        return 1;
    return 0;
}

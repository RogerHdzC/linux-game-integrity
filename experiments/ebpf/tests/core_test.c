/* SPDX-License-Identifier: Apache-2.0 */
#include "core.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    /* Synthetic counter snapshots: never hardware evidence. */
    struct lgi_counters c = {1000, 1000, 0};
    assert(lgi_reconciled(&c, 1000, 1000, true, true));
    assert(!lgi_reconciled(&c, 999, 1000, true, true));
    assert(!lgi_reconciled(&c, 1000, 1000, false, true));
    assert(!lgi_reconciled(&c, 1000, 1000, true, false));
    assert(!lgi_reconciled(&c, 1000, 999, true, true));
    c.submitted = 900;
    c.reservation_failed = 100;
    assert(!lgi_reconciled(&c, 900, 1000, true, true));
    c = (struct lgi_counters){0, 0, 0};
    assert(lgi_reconciled(&c, 0, 0, true, true));
    c = (struct lgi_counters){0, 1, UINT64_MAX};
    assert(!lgi_reconciled(&c, 1, 0, true, true));
    struct lgi_event event = {1, LGI_GETPID, 1, 1};
    assert(lgi_valid_event(&event, sizeof(event), 1000));
    for (size_t i = 0; i < sizeof(event); i++)
        assert(!lgi_valid_event(&event, i, 1000));
    assert(!lgi_valid_event(&event, sizeof(event) + 1, 1000));
    event.version = 2;
    assert(!lgi_valid_event(&event, sizeof(event), 1000));
    event = (struct lgi_event){1, 2, 1, 1};
    assert(!lgi_valid_event(&event, sizeof(event), 1000));
    event = (struct lgi_event){1, LGI_GETPID, 0, 1};
    assert(!lgi_valid_event(&event, sizeof(event), 1000));
    event = (struct lgi_event){1, LGI_GETPID, 1, 0};
    assert(!lgi_valid_event(&event, sizeof(event), 1000));
    event.sequence = 1001;
    assert(!lgi_valid_event(&event, sizeof(event), 1000));
    uint64_t number;
    const char *invalid[] = {"", "-1", "+1", " 1", "1\n", "1x", "1000001",
                             "18446744073709551616000"};
    for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
        assert(!lgi_parse_number(invalid[i], 1, LGI_MAX_COUNT, &number));
    assert(lgi_parse_number("1000000", 1, LGI_MAX_COUNT, &number));
    assert(number == LGI_MAX_COUNT);
    puts("Synthetic reconciliation, event validation and bounds checks passed.");
    return 0;
}

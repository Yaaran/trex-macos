/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <poll.h>
#include <unistd.h>
#include <rte_dev.h>

struct trex_removal_hooks {
    int (*reset_terminal)(void);
};

/*
 * A PCIPass mapping is permanently lost on sleep or unplug. Even a normal
 * port stop or EAL cleanup can touch the old registers. This callback runs
 * on a system queue, so do not wait for workers or take stdio locks here.
 * The supervisor and the bridge detect our exit and discard the old queue.
 */
static inline void
trex_device_event(const char *name, enum rte_dev_event_type event, void *arg)
{
    (void)name;
    if (event != RTE_DEV_EVENT_REMOVE)
        return;
    const struct trex_removal_hooks *hooks = (const struct trex_removal_hooks *)arg;
    if (hooks != NULL)
        hooks->reset_terminal();
    static const char message[] = "TRex: device removed or system sleeping; restart after recovery\n";
    struct pollfd err = {STDERR_FILENO, POLLOUT, 0};
    if (poll(&err, 1, 0) == 1 && (err.revents & POLLOUT))
        (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    _exit(3);
}

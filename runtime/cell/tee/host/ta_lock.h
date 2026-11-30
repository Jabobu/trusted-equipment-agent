/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef TA_LOCK_H
#define TA_LOCK_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <time.h>
#include <unistd.h>

#ifndef TA_LOCK_PATH
#define TA_LOCK_PATH "/dev/tee0"
#endif

/* Exit 75 means that another TA client held the lock for ten seconds. */
enum { TA_LOCK_TIMEOUT_EXIT = 75 };

static int ta_lock(void)
{
    struct timespec now, deadline, wake;
    int fd = open(TA_LOCK_PATH, O_RDWR | O_CLOEXEC);
    int error;

    if (fd < 0) {
        perror("TA lock open");
        return 1;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &deadline)) goto failed;
    deadline.tv_sec += 10;

    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now)) goto failed;
        if (now.tv_sec > deadline.tv_sec ||
            (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) {
            fprintf(stderr, "TA lock timed out after 10 seconds\n");
            close(fd);
            return TA_LOCK_TIMEOUT_EXIT;
        }
        /* The open descriptor keeps the lock until the process exits. */
        if (!flock(fd, LOCK_EX | LOCK_NB)) return 0;
        if (errno != EWOULDBLOCK && errno != EINTR) goto failed;

        wake = now;
        wake.tv_nsec += 100000000;
        if (wake.tv_nsec >= 1000000000) {
            wake.tv_sec++;
            wake.tv_nsec -= 1000000000;
        }
        if (wake.tv_sec > deadline.tv_sec ||
            (wake.tv_sec == deadline.tv_sec && wake.tv_nsec > deadline.tv_nsec))
            wake = deadline;
        error = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &wake, NULL);
        if (error && error != EINTR) {
            errno = error;
            goto failed;
        }
    }

failed:
    perror("TA lock");
    close(fd);
    return 1;
}

#endif

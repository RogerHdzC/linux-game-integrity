/* SPDX-License-Identifier: Apache-2.0 */
/* Test the actual collector callback with explicitly synthetic events. */
#define main lgi_runner_entrypoint
#include "../runner.c"
#undef main
#include <assert.h>

int main(int argc, char **argv)
{
    assert(argc == 2);
    struct stream stream = {.expected = 2, .valid = true};
    struct lgi_event event = {1, LGI_GETPID, 1, 1};
    if (!strcmp(argv[1], "output-failure")) {
        int full = open("/dev/full", O_WRONLY);
        assert(full >= 0 && dup2(full, STDOUT_FILENO) >= 0);
        close(full);
        assert(event_received(&stream, &event, sizeof(event)) < 0);
        assert(!stream.valid && stream.consumed == 0);
    } else if (!strcmp(argv[1], "blocked-output")) {
        int pipefd[2];
        assert(pipe(pipefd) == 0);
        assert(fcntl(pipefd[1], F_SETFL, O_NONBLOCK) == 0);
        char fill[4096] = {0};
        while (write(pipefd[1], fill, sizeof(fill)) > 0) {}
        assert(errno == EAGAIN);
        assert(fcntl(pipefd[1], F_SETFL, 0) == 0);
        assert(dup2(pipefd[1], STDOUT_FILENO) >= 0);
        close(pipefd[1]);
        struct sigaction action = {.sa_handler = on_signal};
        sigemptyset(&action.sa_mask);
        assert(sigaction(SIGALRM, &action, NULL) == 0);
        alarm(1);
        assert(event_received(&stream, &event, sizeof(event)) < 0);
        assert(interrupted == SIGALRM && !stream.valid && stream.consumed == 0);
        alarm(0);
        close(pipefd[0]);
    } else if (!strcmp(argv[1], "duplicate")) {
        assert(event_received(&stream, &event, sizeof(event)) == 0);
        assert(event_received(&stream, &event, sizeof(event)) < 0);
        assert(!stream.valid && stream.consumed == 1);
    } else {
        assert(event_received(&stream, &event, sizeof(event) - 1) < 0);
        assert(!stream.valid && stream.consumed == 0);
    }
    return 0;
}

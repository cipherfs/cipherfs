#define FUSE_USE_VERSION 312
#include "dispatcher.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

struct fixture {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    unsigned int calls, next, active, peak, completed;
    unsigned int seen[64];
    int body_started, metadata_done, terminal_error, idle;
};

static int receive_request(struct fuse_session *session, struct fuse_buf *buffer)
{
    struct fixture *test = (struct fixture *)session;
    if (test->idle) {
        struct timespec delay = {.tv_nsec = 250000000};
        nanosleep(&delay, NULL);
        return 0;
    }
    if (test->calls++ == 0)
        return -EINTR;
    if (test->next == 64)
        return test->terminal_error;
    if (buffer->mem == NULL) {
        buffer->mem = malloc(2 * sizeof(uint32_t));
        assert(buffer->mem != NULL);
        buffer->mem_size = 2 * sizeof(uint32_t);
    }
    uint32_t *payload = buffer->mem;
    payload[0] = test->next++;
    payload[1] = payload[0] ^ UINT32_C(0x51510000);
    buffer->size = 2 * sizeof(uint32_t);
    buffer->flags = 0;
    return (int)buffer->size;
}

static void process_request(struct fuse_session *session, const struct fuse_buf *buffer)
{
    struct fixture *test = (struct fixture *)session;
    const uint32_t *payload = buffer->mem;
    unsigned int id = payload[0];
    assert(id < 64);
    pthread_mutex_lock(&test->lock);
    ++test->active;
    if (test->active > test->peak)
        test->peak = test->active;
    // A blocked content callback must allow metadata to complete. EOF may
    // already have arrived: queued callbacks must still drain before return.
    if (id == 0) {
        test->body_started = 1;
        pthread_cond_broadcast(&test->changed);
        while (!test->metadata_done)
            pthread_cond_wait(&test->changed, &test->lock);
    } else if (id == 1) {
        while (!test->body_started)
            pthread_cond_wait(&test->changed, &test->lock);
        test->metadata_done = 1;
        pthread_cond_broadcast(&test->changed);
    }
    assert(payload[0] == id && payload[1] == (id ^ UINT32_C(0x51510000)));
    assert(test->seen[id]++ == 0);
    ++test->completed;
    --test->active;
    pthread_mutex_unlock(&test->lock);
}

static int not_exited(struct fuse_session *session)
{
    (void)session;
    return 0;
}

static void exercise(int terminal_error, int idle)
{
    struct fixture test = {
        .lock = PTHREAD_MUTEX_INITIALIZER,
        .changed = PTHREAD_COND_INITIALIZER,
        .terminal_error = terminal_error,
        .idle = idle,
    };
    const struct cipherfs_dispatch_api api = {
        .receive = receive_request, .process = process_request, .exited = not_exited,
    };
    struct timespec before, after;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &before);
    int result = cipherfs_dispatch_loop((struct fuse_session *)&test, &api);
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &after);
    assert(result == terminal_error);
    if (idle) {
        double cpu_s = (double)(after.tv_sec - before.tv_sec)
            + (double)(after.tv_nsec - before.tv_nsec) / 1000000000.0;
        assert(cpu_s < 0.1);
        assert(test.completed == 0);
        printf("idle_cpu_s=%.6f\n", cpu_s);
    } else {
        assert(test.completed == 64);
        assert(test.peak >= 2 && test.peak <= 8);
        for (unsigned int i = 0; i < 64; ++i)
            assert(test.seen[i] == 1);
        printf("completed=%u peak_workers=%u terminal_error=%d\n",
               test.completed, test.peak, terminal_error);
    }
    pthread_cond_destroy(&test.changed);
    pthread_mutex_destroy(&test.lock);
}

int main(void)
{
    exercise(0, 0);
    exercise(-EIO, 0);
    exercise(0, 1);
    return 0;
}

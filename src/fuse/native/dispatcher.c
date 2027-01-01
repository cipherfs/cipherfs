#define FUSE_USE_VERSION 312
#include "dispatcher.h"
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

#define DISPATCH_WORKERS 8

enum slot_state { SLOT_FREE, SLOT_RECEIVING, SLOT_READY, SLOT_RUNNING };
struct dispatch_slot {
    struct fuse_buf buffer;
    enum slot_state state;
};
struct dispatcher {
    struct fuse_session *session;
    const struct cipherfs_dispatch_api *api;
    pthread_mutex_t lock;
    pthread_cond_t work;
    pthread_cond_t space;
    int stopping;
    struct dispatch_slot slots[DISPATCH_WORKERS];
    struct dispatch_slot *ready[DISPATCH_WORKERS];
    unsigned int head, tail, queued;
};

static struct dispatch_slot *find_slot(struct dispatcher *pool, enum slot_state state)
{
    for (unsigned int i = 0; i < DISPATCH_WORKERS; ++i)
        if (pool->slots[i].state == state)
            return &pool->slots[i];
    return NULL;
}

static void *dispatch_worker(void *argument)
{
    struct dispatcher *pool = argument;
    pthread_mutex_lock(&pool->lock);
    for (;;) {
        while (pool->queued == 0 && !pool->stopping)
            pthread_cond_wait(&pool->work, &pool->lock);
        if (pool->queued == 0)
            break;
        struct dispatch_slot *slot = pool->ready[pool->head];
        pool->head = (pool->head + 1) % DISPATCH_WORKERS;
        --pool->queued;
        slot->state = SLOT_RUNNING;
        pthread_mutex_unlock(&pool->lock);
        pool->api->process(pool->session, &slot->buffer);
        pthread_mutex_lock(&pool->lock);
        slot->state = SLOT_FREE;
        pthread_cond_signal(&pool->space);
    }
    pthread_mutex_unlock(&pool->lock);
    return NULL;
}

int cipherfs_dispatch_loop(struct fuse_session *session, const struct cipherfs_dispatch_api *api)
{
    struct dispatcher pool = {.session = session, .api = api};
    pthread_t threads[DISPATCH_WORKERS];
    unsigned int started = 0;
    int result = pthread_mutex_init(&pool.lock, NULL);
    if (result != 0)
        return -result;
    result = pthread_cond_init(&pool.work, NULL);
    if (result != 0) {
        pthread_mutex_destroy(&pool.lock);
        return -result;
    }
    result = pthread_cond_init(&pool.space, NULL);
    if (result != 0) {
        pthread_cond_destroy(&pool.work);
        pthread_mutex_destroy(&pool.lock);
        return -result;
    }
    for (; started < DISPATCH_WORKERS; ++started) {
        result = pthread_create(&threads[started], NULL, dispatch_worker, &pool);
        if (result != 0) {
            result = -result;
            goto finish;
        }
    }
    result = 0;
    while (!api->exited(session)) {
        pthread_mutex_lock(&pool.lock);
        struct dispatch_slot *slot;
        while ((slot = find_slot(&pool, SLOT_FREE)) == NULL && !api->exited(session)) {
            // Shutdown can arrive while all callbacks are blocked. Periodically
            // check the session without adding a polling thread or a busy loop.
            struct timespec deadline;
            if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
                result = -errno;
                break;
            }
            deadline.tv_nsec += 100000000;
            if (deadline.tv_nsec >= 1000000000) {
                deadline.tv_sec += 1;
                deadline.tv_nsec -= 1000000000;
            }
            int waited = pthread_cond_timedwait(&pool.space, &pool.lock, &deadline);
            if (waited != 0 && waited != ETIMEDOUT) {
                result = -waited;
                break;
            }
        }
        if (result != 0 || api->exited(session)) {
            pthread_mutex_unlock(&pool.lock);
            break;
        }
        slot->state = SLOT_RECEIVING;
        pthread_mutex_unlock(&pool.lock);

        // Only this thread receives transport frames. A buffer belongs to one
        // slot until its callback finishes; at most eight frames are retained.
        int received = api->receive(session, &slot->buffer);
        pthread_mutex_lock(&pool.lock);
        if (received <= 0) {
            slot->state = SLOT_FREE;
            pthread_mutex_unlock(&pool.lock);
            if (received == -EINTR)
                continue;
            result = received;
            break;
        }
        // Splice is disabled during INIT: only memory-backed requests can be
        // transferred from the receiving thread to a worker on FUSE-T.
        if ((slot->buffer.flags & FUSE_BUF_IS_FD) != 0) {
            slot->state = SLOT_FREE;
            pthread_mutex_unlock(&pool.lock);
            result = -EOPNOTSUPP;
            break;
        }
        slot->state = SLOT_READY;
        pool.ready[pool.tail] = slot;
        pool.tail = (pool.tail + 1) % DISPATCH_WORKERS;
        ++pool.queued;
        pthread_cond_signal(&pool.work);
        pthread_mutex_unlock(&pool.lock);
    }
finish:
    pthread_mutex_lock(&pool.lock);
    pool.stopping = 1;
    pthread_cond_broadcast(&pool.work);
    pthread_mutex_unlock(&pool.lock);
    // Drain admitted callbacks before Rust drops their context. Do not cancel
    // a thread across Rust locks, audit scopes or authenticated content pins.
    for (unsigned int i = 0; i < started; ++i)
        pthread_join(threads[i], NULL);
    for (unsigned int i = 0; i < DISPATCH_WORKERS; ++i)
        free(pool.slots[i].buffer.mem);
    pthread_cond_destroy(&pool.space);
    pthread_cond_destroy(&pool.work);
    pthread_mutex_destroy(&pool.lock);
    return result;
}

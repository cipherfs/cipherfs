#ifndef CIPHERFS_NATIVE_DISPATCHER_H
#define CIPHERFS_NATIVE_DISPATCHER_H
#include <fuse_lowlevel.h>

struct cipherfs_dispatch_api {
    int (*receive)(struct fuse_session *, struct fuse_buf *);
    void (*process)(struct fuse_session *, const struct fuse_buf *);
    int (*exited)(struct fuse_session *);
};

int cipherfs_dispatch_loop(struct fuse_session *, const struct cipherfs_dispatch_api *);
#endif

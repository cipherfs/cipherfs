#ifndef CIPHERFS_NATIVE_BRIDGE_H
#define CIPHERFS_NATIVE_BRIDGE_H
#include <stdint.h>
#include <stddef.h>
struct cipherfs_attr {
    uint64_t inode, size_bytes, blocks;
    int64_t modified_unix_secs;
    uint64_t changed_unix_secs;
    uint32_t modified_nanoseconds, changed_nanoseconds, mode, link_count, uid, gid;
};
struct cipherfs_space {
    uint64_t block_size_bytes, total_blocks, free_blocks, available_blocks, total_inodes, free_inodes;
};
typedef int (*cipherfs_emit)(void *, const char *, const struct cipherfs_attr *, int64_t);
struct cipherfs_call {
    uint32_t operation;
    int32_t flags;
    const char *path, *second_path;
    unsigned char *data;
    size_t data_len_bytes;
    int64_t offset_bytes;
    uint64_t file_handle;
    struct cipherfs_attr *attr;
    uint64_t argument, second_argument;
    cipherfs_emit emit;
    void *emit_context;
    uint32_t caller_observed, caller_uid, caller_gid, caller_pid;
    struct cipherfs_space *space;
};
int64_t cipherfs_native_call(void *, struct cipherfs_call *);
int cipherfs_native_mount_status(const char *);
void *cipherfs_native_create(void *, const char *, const char *, int, char *, size_t);
int cipherfs_native_mount(void *, int *, int *);
int cipherfs_native_loop(void *);
int cipherfs_native_mounted(void *);
void cipherfs_native_stop(void *);
void cipherfs_native_cleanup(void *);
void cipherfs_native_destroy(void *);
void cipherfs_native_error(char *, size_t);
#endif

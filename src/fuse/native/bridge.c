#define FUSE_USE_VERSION 312
#include <fuse.h>
#include "bridge.h"
#include "dispatcher.h"
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/statvfs.h>
#include <sys/socket.h>
#include <pthread.h>
#include <stdarg.h>

/* libfuse owns all platform layouts and transport framing. This boundary uses
 * only our fixed private structures, never Rust replicas of a FUSE wire ABI. */
struct native_api {
    struct fuse *(*new_31)(struct fuse_args *, const struct fuse_operations *,
                         size_t, struct libfuse_version *, void *);
    int (*mount)(struct fuse *, const char *);
    struct cipherfs_dispatch_api dispatch;
    void (*unmount)(struct fuse *);
    void (*destroy)(struct fuse *);
    void (*exit)(struct fuse *);
    struct fuse_context *(*context)(void);
    struct fuse_session *(*session)(struct fuse *);
    int (*session_fd)(struct fuse_session *);
    void (*free_args)(struct fuse_args *);
    void (*set_log_func)(fuse_log_func_t);
};
static struct native_api api;
static void *library;
static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;
static char last_error[512];
static void native_log(enum fuse_log_level level, const char *format, va_list arguments)
{
    if (level <= FUSE_LOG_WARNING) {
        pthread_mutex_lock(&log_lock);
        vsnprintf(last_error, sizeof(last_error), format, arguments);
        pthread_mutex_unlock(&log_lock);
    }
}
void cipherfs_native_error(char *error, size_t length)
{
    pthread_mutex_lock(&log_lock);
    snprintf(error, length, "%s", last_error);
    pthread_mutex_unlock(&log_lock);
}

struct native_handle {
    struct fuse *fuse;
    void *rust_context;
    char *mountpoint;
    int mounted;
};

static int load_api(char *error, size_t error_len)
{
    if (library != NULL)
        return 0;
    /* These are FUSE-T installation paths, never macFUSE or an environment
     * supplied library. Keep the library loaded while any callback can run. */
    void *candidate = dlopen("/Library/Application Support/fuse-t/lib/libfuse3.4.dylib",
                             RTLD_NOW | RTLD_LOCAL);
    if (candidate == NULL) {
        snprintf(error, error_len, "FUSE-T libfuse3 runtime is unavailable");
        return -ENOENT;
    }
#define LOAD(member, symbol) do { \
    *(void **)(&api.member) = dlsym(candidate, symbol); \
    if (api.member == NULL) { \
        snprintf(error, error_len, "FUSE-T runtime lacks required libfuse3 API: %s", symbol); \
        memset(&api, 0, sizeof(api)); dlclose(candidate); return -ENOSYS; \
    } \
} while (0)
    LOAD(new_31, "_fuse_new_31");
    LOAD(mount, "fuse_mount");
    LOAD(dispatch.receive, "fuse_session_receive_buf");
    LOAD(dispatch.process, "fuse_session_process_buf");
    LOAD(dispatch.exited, "fuse_session_exited");
    LOAD(unmount, "fuse_unmount");
    LOAD(destroy, "fuse_destroy");
    LOAD(exit, "fuse_exit");
    LOAD(context, "fuse_get_context");
    LOAD(session, "fuse_get_session");
    LOAD(session_fd, "fuse_session_fd");
    LOAD(free_args, "fuse_opt_free_args");
    LOAD(set_log_func, "fuse_set_log_func");
#undef LOAD
    library = candidate;
    api.set_log_func(native_log);
    return 0;
}

static struct native_handle *current(void)
{
    struct fuse_context *context = api.context();
    return context == NULL ? NULL : context->private_data;
}

static int64_t dispatch(struct cipherfs_call *call)
{
    struct native_handle *handle = current();
    if (handle == NULL)
        return -EIO;
    if ((call->path != NULL && strnlen(call->path, 65537) > 65536) ||
        (call->second_path != NULL && strnlen(call->second_path, 65537) > 65536))
        return -ENAMETOOLONG;
    struct fuse_context *caller = api.context();
    if (caller != NULL) {
        call->caller_observed = 1;
        call->caller_uid = caller->uid;
        call->caller_gid = caller->gid;
        call->caller_pid = caller->pid > 0 ? (uint32_t)caller->pid : 0;
    }
    return cipherfs_native_call(handle->rust_context, call);
}

static int convert_stat(const struct cipherfs_attr *attr, struct stat *out)
{
    if (attr->size_bytes > INT64_MAX || attr->blocks > INT64_MAX ||
        attr->changed_unix_secs > INT64_MAX || attr->modified_nanoseconds >= 1000000000 ||
        attr->changed_nanoseconds >= 1000000000)
        return -EOVERFLOW;
    memset(out, 0, sizeof(*out));
    out->st_ino = attr->inode;
    out->st_mode = attr->mode;
    out->st_nlink = attr->link_count;
    out->st_uid = attr->uid;
    out->st_gid = attr->gid;
    out->st_size = (off_t)attr->size_bytes;
    out->st_blocks = (blkcnt_t)attr->blocks;
    out->st_blksize = 65536;
    out->st_atimespec.tv_sec = (time_t)attr->modified_unix_secs;
    out->st_atimespec.tv_nsec = (long)attr->modified_nanoseconds;
    out->st_mtimespec = out->st_atimespec;
    out->st_ctimespec.tv_sec = (time_t)attr->changed_unix_secs;
    out->st_ctimespec.tv_nsec = (long)attr->changed_nanoseconds;
    out->st_birthtimespec = out->st_atimespec;
    return 0;
}

static int native_getattr(const char *path, struct stat *out, struct fuse_file_info *fi)
{
    struct cipherfs_attr attr = {0};
    struct cipherfs_call call = {.operation = 1, .path = path, .attr = &attr,
        .file_handle = fi == NULL ? 0 : fi->fh};
    int result = (int)dispatch(&call);
    return result == 0 ? convert_stat(&attr, out) : result;
}

static int native_open(const char *path, struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 2, .path = path, .flags = fi->flags};
    int result = (int)dispatch(&call);
    if (result == 0) {
        fi->fh = call.file_handle;
        fi->direct_io = 1;
        fi->keep_cache = 0;
    }
    return result;
}

static int native_create(const char *path, mode_t mode, struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 3, .path = path,
        .flags = fi->flags, .argument = mode};
    int result = (int)dispatch(&call);
    if (result == 0) {
        fi->fh = call.file_handle;
        fi->direct_io = 1;
        fi->keep_cache = 0;
    }
    return result;
}

static int native_read(const char *path, char *data, size_t size, off_t offset,
                       struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 4, .path = path,
        .data = (unsigned char *)data, .data_len_bytes = size,
        .offset_bytes = offset, .file_handle = fi->fh};
    return (int)dispatch(&call);
}

static int native_write(const char *path, const char *data, size_t size, off_t offset,
                        struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 5, .path = path,
        .data = (unsigned char *)data, .data_len_bytes = size,
        .offset_bytes = offset, .file_handle = fi->fh};
    return (int)dispatch(&call);
}

static int native_truncate(const char *path, off_t size, struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 6, .path = path,
        .offset_bytes = size, .file_handle = fi == NULL ? 0 : fi->fh};
    return (int)dispatch(&call);
}

static int native_release(const char *path, struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 7, .path = path, .file_handle = fi->fh};
    return (int)dispatch(&call);
}

static int native_flush(const char *path, struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 8, .path = path, .file_handle = fi->fh};
    return (int)dispatch(&call);
}

static int native_fsync(const char *path, int datasync, struct fuse_file_info *fi)
{
    (void)datasync;
    return native_flush(path, fi);
}

static int native_mkdir(const char *path, mode_t mode)
{
    (void)mode;
    struct cipherfs_call call = {.operation = 9, .path = path};
    return (int)dispatch(&call);
}

static int native_rmdir(const char *path)
{
    struct cipherfs_call call = {.operation = 10, .path = path};
    return (int)dispatch(&call);
}

static int native_unlink(const char *path)
{
    struct cipherfs_call call = {.operation = 11, .path = path};
    return (int)dispatch(&call);
}

static int native_rename(const char *from, const char *to, unsigned int flags)
{
    struct cipherfs_call call = {.operation = 12, .path = from,
        .second_path = to, .flags = (int)flags};
    return (int)dispatch(&call);
}

struct directory_emit {
    void *buffer;
    fuse_fill_dir_t filler;
    int error;
};

static int emit_directory(void *context, const char *name,
                          const struct cipherfs_attr *attr, int64_t next)
{
    struct directory_emit *emit = context;
    struct stat out;
    emit->error = convert_stat(attr, &out);
    /* Every emitted stat is complete. Let READDIRPLUS consume those attributes
     * instead of issuing another lookup/getattr for every directory entry. */
    return emit->error == 0 ? emit->filler(emit->buffer, name, &out,
                                           (off_t)next, FUSE_FILL_DIR_PLUS) : 1;
}

static int native_opendir(const char *path, struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 21, .path = path, .flags = fi->flags};
    int result = (int)dispatch(&call);
    if (result == 0)
        fi->fh = call.file_handle;
    return result;
}

static int native_releasedir(const char *path, struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 22, .path = path, .file_handle = fi->fh};
    return (int)dispatch(&call);
}

static int native_readdir(const char *path, void *buffer, fuse_fill_dir_t filler,
                          off_t offset, struct fuse_file_info *fi,
                          enum fuse_readdir_flags flags)
{
    (void)flags;
    struct directory_emit emit = {.buffer = buffer, .filler = filler};
    struct cipherfs_call call = {.operation = 13, .path = path,
        .file_handle = fi == NULL ? 0 : fi->fh, .offset_bytes = offset,
        .emit = emit_directory, .emit_context = &emit};
    int result = (int)dispatch(&call);
    return result == 0 ? emit.error : result;
}

static int native_chmod(const char *path, mode_t mode, struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 14, .path = path, .argument = mode,
        .file_handle = fi == NULL ? 0 : fi->fh};
    return (int)dispatch(&call);
}

static int native_chown(const char *path, uid_t uid, gid_t gid, struct fuse_file_info *fi)
{
    struct cipherfs_call call = {.operation = 15, .path = path,
        .argument = uid, .second_argument = gid, .file_handle = fi == NULL ? 0 : fi->fh};
    return (int)dispatch(&call);
}

static int native_utimens(const char *path, const struct timespec times[2], struct fuse_file_info *fi)
{
    /* Only the modification time is stored. offset_bytes selects:
     * 0 = leave unchanged, 1 = now, 2 = the explicit seconds/nanoseconds. */
    struct cipherfs_call call = {.operation = 16, .path = path,
        .file_handle = fi == NULL ? 0 : fi->fh};
    if (times == NULL || times[1].tv_nsec == UTIME_NOW) {
        call.offset_bytes = 1;
    } else if (times[1].tv_nsec == UTIME_OMIT) {
        call.offset_bytes = 0;
    } else {
        call.offset_bytes = 2;
        call.argument = times[1].tv_sec < 0 ? 0 : (uint64_t)times[1].tv_sec;
        call.second_argument = (uint64_t)times[1].tv_nsec;
    }
    return (int)dispatch(&call);
}

static int native_mknod(const char *path, mode_t mode, dev_t device)
{
    struct cipherfs_call call = {.operation = 17, .path = path,
        .argument = mode, .second_argument = device};
    return (int)dispatch(&call);
}

static int native_symlink(const char *target, const char *path)
{
    (void)target;
    struct cipherfs_call call = {.operation = 23, .path = path};
    return (int)dispatch(&call);
}

static int native_statfs(const char *path, struct statvfs *out)
{
    struct cipherfs_space space = {0};
    struct cipherfs_call call = {.operation = 24, .path = path, .space = &space};
    int result = (int)dispatch(&call);
    if (result != 0)
        return result;
    if (space.block_size_bytes > ULONG_MAX || space.total_blocks > ULONG_MAX ||
        space.free_blocks > ULONG_MAX || space.available_blocks > ULONG_MAX ||
        space.total_inodes > ULONG_MAX || space.free_inodes > ULONG_MAX)
        return -EOVERFLOW;
    memset(out, 0, sizeof(*out));
    out->f_bsize = (unsigned long)space.block_size_bytes;
    out->f_frsize = (unsigned long)space.block_size_bytes;
    out->f_blocks = (fsblkcnt_t)space.total_blocks;
    out->f_bfree = (fsblkcnt_t)space.free_blocks;
    out->f_bavail = (fsblkcnt_t)space.available_blocks;
    out->f_files = (fsfilcnt_t)space.total_inodes;
    out->f_ffree = (fsfilcnt_t)space.free_inodes;
    out->f_favail = (fsfilcnt_t)space.free_inodes;
    out->f_namemax = 255;
    return 0;
}

static int native_access(const char *path, int mask)
{
    struct cipherfs_call call = {.operation = 18, .path = path, .flags = mask};
    return (int)dispatch(&call);
}

static ssize_t native_copy(const char *from, struct fuse_file_info *from_fi, off_t from_offset,
                           const char *to, struct fuse_file_info *to_fi, off_t to_offset,
                           size_t size, int flags)
{
    struct cipherfs_call call = {.operation = 19, .path = from, .second_path = to,
        .file_handle = from_fi->fh, .argument = to_fi->fh, .offset_bytes = from_offset,
        .second_argument = (uint64_t)to_offset, .data_len_bytes = size, .flags = flags};
    return (ssize_t)dispatch(&call);
}

static void *native_init(struct fuse_conn_info *connection, struct fuse_config *config)
{
    struct native_handle *handle = current();
    config->hard_remove = 1;
    config->nullpath_ok = 1;
    config->use_ino = 1;
    config->readdir_ino = 1;
    config->direct_io = 1;
    config->kernel_cache = 0;
    config->auto_cache = 0;
    config->attr_timeout = 0;
    config->entry_timeout = 0;
    config->negative_timeout = 0;
    connection->want &= ~(FUSE_CAP_WRITEBACK_CACHE | FUSE_CAP_HANDLE_KILLPRIV);
    connection->want &= ~(FUSE_CAP_SPLICE_READ | FUSE_CAP_SPLICE_WRITE | FUSE_CAP_SPLICE_MOVE);
    connection->max_write = 1024 * 1024;
    /* Reported modification times have second precision. Virtual-inode
     * status changes retain their real clock precision. */
    connection->time_gran = 1000000000;
    /* Darwin get_max_read() is fixed at zero; a nonzero init value
     * would make libfuse fail INIT with EPROTO. The helper rwsize and
     * dispatcher bounds control actual request/response memory. */
    connection->max_read = 0;
    struct cipherfs_call call = {.operation = 20};
    if (handle != NULL)
        cipherfs_native_call(handle->rust_context, &call);
    return handle;
}

static const struct fuse_operations operations = {
    .getattr = native_getattr, .open = native_open, .create = native_create,
    .read = native_read, .write = native_write, .truncate = native_truncate,
    .release = native_release, .flush = native_flush, .fsync = native_fsync,
    .mkdir = native_mkdir, .rmdir = native_rmdir, .unlink = native_unlink,
    .rename = native_rename, .opendir = native_opendir,
    .readdir = native_readdir, .releasedir = native_releasedir, .chmod = native_chmod,
    .chown = native_chown, .utimens = native_utimens, .mknod = native_mknod,
    .symlink = native_symlink,
    .access = native_access, .copy_file_range = native_copy, .init = native_init,
    .statfs = native_statfs,
};

static int mount_status(const char *path, int require_nfs)
{
    int count = getfsstat(NULL, 0, MNT_NOWAIT);
    if (count < 0)
        return -(errno == 0 ? EIO : errno);
    if (count > 4096)
        return -EOVERFLOW;
    size_t capacity = (size_t)count + 1;
    struct statfs *mounts = calloc(capacity, sizeof(*mounts));
    if (mounts == NULL)
        return -ENOMEM;
    int actual = getfsstat(mounts, (int)(capacity * sizeof(*mounts)), MNT_NOWAIT);
    int result = 0;
    if (actual < 0)
        result = -(errno == 0 ? EIO : errno);
    else if ((size_t)actual >= capacity)
        result = -EOVERFLOW;
    else {
        for (int index = 0; index < actual; index++) {
            if (strcmp(mounts[index].f_mntonname, path) == 0) {
                result = !require_nfs || strcmp(mounts[index].f_fstypename, "nfs") == 0 ? 1 : -EBUSY;
                break;
            }
        }
    }
    free(mounts);
    return result;
}

int cipherfs_native_mount_status(const char *path)
{
    return mount_status(path, 0);
}

/* The volume name Finder shows. Only plain characters are accepted so the
 * option string cannot be broken by a comma or a quote; otherwise "CipherFS". */
static void volume_option(const char *requested, char *out, size_t out_len)
{
    size_t length = 0;
    if (requested != NULL) {
        for (const char *c = requested; *c != '\0' && length + 1 < out_len && length < 63; c++) {
            unsigned char ch = (unsigned char)*c;
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                ch == '-' || ch == '_' || ch == '.' || ch == ' ')
                out[length++] = (char)ch;
            else
                break;
        }
    }
    if (length == 0 || out[0] == '.' || out[0] == ' ')
        snprintf(out, out_len, "CipherFS");
    else
        out[length] = '\0';
}

void *cipherfs_native_create(void *context, const char *mountpoint, const char *volume_name,
                             int readonly, char *error, size_t error_len)
{
    if (load_api(error, error_len) != 0)
        return NULL;
    pthread_mutex_lock(&log_lock);
    last_error[0] = '\0';
    pthread_mutex_unlock(&log_lock);
    if (mount_status(mountpoint, 0) != 0) {
        snprintf(error, error_len, "mount point is already mounted or cannot be checked");
        return NULL;
    }
    /* This libfuse debugging switch disables mounting without returning an
     * error. Never treat that mode as a filesystem session. */
    if (getenv("FUSE_NO_MOUNT") != NULL) {
        snprintf(error, error_len, "FUSE_NO_MOUNT is incompatible with a mounted session");
        return NULL;
    }
    struct native_handle *handle = calloc(1, sizeof(*handle));
    if (handle == NULL)
        return NULL;
    handle->rust_context = context;
    handle->mountpoint = strdup(mountpoint);
    char volume[64];
    volume_option(volume_name, volume, sizeof(volume));
    char options[256];
    snprintf(options, sizeof(options),
        "%s,fsname=CipherFS,volname=%s,backend=nfs,noattrcache,nonamedattr,nomtime,rwsize=1048576",
        readonly ? "ro" : "rw", volume);
    char *argv[] = {"CipherFS", "-o", options};
    struct fuse_args args = FUSE_ARGS_INIT(3, argv);
    struct libfuse_version version = {.major = FUSE_MAJOR_VERSION,
        .minor = FUSE_MINOR_VERSION, .hotfix = FUSE_HOTFIX_VERSION, .padding = 0};
    if (handle->mountpoint != NULL)
        handle->fuse = api.new_31(&args, &operations, sizeof(operations), &version, handle);
    api.free_args(&args);
    if (handle->fuse == NULL) {
        snprintf(error, error_len, "FUSE-T rejected filesystem configuration");
        free(handle->mountpoint);
        free(handle);
        return NULL;
    }
    return handle;
}

int cipherfs_native_mount(void *opaque, int *raw_return, int *saved_errno)
{
    struct native_handle *handle = opaque;
    if (handle->mounted)
        return -EALREADY;
    errno = 0;
    int result = api.mount(handle->fuse, handle->mountpoint);
    int mount_errno = errno;
    *raw_return = result;
    *saved_errno = mount_errno;
    if (result != 0)
        return -(mount_errno == 0 ? EIO : mount_errno);
    handle->mounted = 1;
    return 0;
}

int cipherfs_native_loop(void *opaque)
{
    // FUSE-T's multithreaded loop uses unnamed semaphores unsupported by
    // Darwin and spins after sem_wait fails. Keep framing in libfuse while
    // dispatching its public request buffers through a bounded pthread pool.
    return cipherfs_dispatch_loop(api.session(((struct native_handle *)opaque)->fuse),
                                  &api.dispatch);
}

/* The FUSE-T mount call returns before its helper reports NFS mount status.
 * A successfully initialized socket is insufficient: check the OS mount table.
 * MNT_NOWAIT does not issue stat calls through our own request loop. */
int cipherfs_native_mounted(void *opaque)
{
    struct native_handle *handle = opaque;
    return mount_status(handle->mountpoint, 1);
}

void cipherfs_native_stop(void *opaque)
{
    struct native_handle *handle = opaque;
    /* On Darwin fuse_exit also terminates its socket and monitor, waking a
     * blocked loop. Only the loop owner performs unmount/destroy afterwards. */
    api.exit(handle->fuse);
}

void cipherfs_native_cleanup(void *opaque)
{
    struct native_handle *handle = opaque;
    if (handle->mounted) {
        api.unmount(handle->fuse);
        handle->mounted = 0;
    }
}

void cipherfs_native_destroy(void *opaque)
{
    struct native_handle *handle = opaque;
    cipherfs_native_cleanup(handle);
    api.destroy(handle->fuse);
    free(handle->mountpoint);
    free(handle);
}

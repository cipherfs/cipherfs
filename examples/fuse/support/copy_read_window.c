/* Normalize the source read window of the installed GNU cp for the 128 KiB
 * kernel-write acceptance workload. This does not intercept FUSE or writes. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <sys/types.h>
#include <unistd.h>

ssize_t read(int fd, void *buffer, size_t length) {
    static ssize_t (*native_read)(int, void *, size_t);
    if (native_read == NULL) {
        native_read = (ssize_t (*)(int, void *, size_t))dlsym(RTLD_NEXT, "read");
        if (native_read == NULL) {
            _exit(127);
        }
    }
    if (length > 131072) {
        length = 131072;
    }
    return native_read(fd, buffer, length);
}

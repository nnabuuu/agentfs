#define _GNU_SOURCE
#include "test-common.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>

/**
 * Test that write + close succeeds on a file created with mode 0444.
 *
 * Git creates loose objects with open(O_RDWR|O_CREAT|O_EXCL, 0444),
 * writes compressed data, then closes the fd. On POSIX local filesystems,
 * this works because the open fd retains write access regardless of mode.
 * On NFS v3 (which is stateless), the server checks current mode on each
 * WRITE RPC and may reject it for 0444 files.
 *
 * This is a known issue affecting multiple NFS/FUSE servers:
 *   - nfs-ganesha:  https://github.com/nfs-ganesha/nfs-ganesha/issues/262
 *   - nfs-ganesha:  https://github.com/nfs-ganesha/nfs-ganesha/issues/349
 *   - mergerfs:     https://github.com/trapexit/mergerfs/issues/626
 *   - Red Hat:      https://bugzilla.redhat.com/show_bug.cgi?id=1751210
 */

int test_write_readonly_new(const char *base_path) {
    char path[512];
    const char *data = "immutable object data";
    int fd, result;
    ssize_t n;
    struct stat st;

    snprintf(path, sizeof(path), "%s/readonly_new_test.txt", base_path);

    /* Clean up from any previous run */
    chmod(path, 0644);
    unlink(path);

    /*
     * Test 1: open(O_RDWR|O_CREAT|O_EXCL, 0444) -> write -> close
     * This is the exact pattern git uses for loose objects.
     */
    fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0444);
    TEST_ASSERT_ERRNO(fd >= 0, "create file with mode 0444 should succeed");

    n = write(fd, data, strlen(data));
    TEST_ASSERT_ERRNO(n == (ssize_t)strlen(data), "write to 0444 fd should succeed");

    result = close(fd);
    TEST_ASSERT_ERRNO(result == 0,
        "close after writing to 0444 file must succeed");

    /*
     * Test 2: verify file content is intact.
     */
    fd = open(path, O_RDONLY);
    TEST_ASSERT_ERRNO(fd >= 0, "open readonly file for reading should succeed");

    char buf[256] = {0};
    n = read(fd, buf, sizeof(buf) - 1);
    TEST_ASSERT_ERRNO(n == (ssize_t)strlen(data), "read should return all bytes");
    TEST_ASSERT(strcmp(buf, data) == 0, "file content should match written data");
    close(fd);

    /*
     * Test 3: verify file has mode 0444.
     */
    result = stat(path, &st);
    TEST_ASSERT_ERRNO(result == 0, "stat should succeed");
    TEST_ASSERT((st.st_mode & 07777) == 0444,
        "file should have mode 0444");

    /*
     * Test 4: fchmod(0444) -> close pattern (also used by git).
     */
    chmod(path, 0644);
    unlink(path);

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    TEST_ASSERT_ERRNO(fd >= 0, "create 0644 file should succeed");

    n = write(fd, data, strlen(data));
    TEST_ASSERT_ERRNO(n == (ssize_t)strlen(data), "write should succeed");

    result = fchmod(fd, 0444);
    TEST_ASSERT_ERRNO(result == 0, "fchmod to 0444 should succeed");

    result = close(fd);
    TEST_ASSERT_ERRNO(result == 0,
        "close after fchmod(0444) must succeed");

    /* Clean up */
    chmod(path, 0644);
    unlink(path);

    return 0;
}

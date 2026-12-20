/* Linux-only public I/O boundary for a sandbox experiment, not Laju release.
 */
#define _GNU_SOURCE 1
#include "bridge.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>     /* GNU/Linux renameat2 declaration */
#include <sys/stat.h>
#include <unistd.h>
#ifndef RENAME_NOREPLACE
#error "RENAME_NOREPLACE required; no fallback"
#endif
enum { CAP = 65536, BAD_SOURCE = 65, ALREADY_EXISTS = 73, IO_ERROR = 74 };
/* Fixed, separate objects with static storage duration: no heap, aliases, or
 * dependence on uninitialised bytes. No input, output, or sentinel read before
 * its respective phase. The launcher mounts one readonly regular file under /in
 * and an owned otherwise empty output dir (except the explicit sentinel case). */
static uint8_t input[CAP], workspace[CAP], emitted[CAP];
static ssize_t rd(int fd, void *buf, size_t n) {
    ssize_t got;
    do { got = read(fd,buf,n); } while (got < 0 && errno == EINTR);
    return got;
}
static int read_input(size_t *len) {
    struct stat st;
    uint8_t extra;
    int ok = 0;
    int fd = open("/in/input.laju", O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if (fd < 0) return 0;
    if (fstat(fd,&st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > CAP) goto end;
    size_t n = (size_t)st.st_size, off = 0;
    while (off < n) {
        ssize_t got = rd(fd,input+off,n-off);
        if (got <= 0) goto end;
        off += (size_t)got;
    }
    if (rd(fd,&extra,1) != 0) goto end;
    *len = n; ok = 1;
end:
    if (close(fd) < 0) ok = 0;
    return ok;
}
static int publish(size_t n) {
    /* PRECONDITION: single writer, held directory never renamed/mutated by
     * another process in this run. No authority over host paths elsewhere. */
    int dir = open("/out", O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC);
    if (dir < 0) return IO_ERROR;
    int fd = openat(dir,".stage0-pending",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd < 0) { close(dir); return IO_ERROR; }
    size_t off = 0;
    while (off < n) {
        ssize_t count = write(fd,emitted+off,n-off);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        off += (size_t)count;
    }
    int ok = off == n && fsync(fd) == 0;
    if (close(fd) < 0) ok = 0;
    int status = IO_ERROR;
    if (ok) {
        if (renameat2(dir,".stage0-pending",dir,"program.elf",RENAME_NOREPLACE) == 0)
            status = 0;
        else if (errno == EEXIST)
            status = ALREADY_EXISTS;
    }
    if (status != 0 && unlinkat(dir,".stage0-pending",0) < 0) status = IO_ERROR;
    (void)close(dir);
    return status;
}
int main(void) {
    size_t len = 0;
    if (!read_input(&len)) return IO_ERROR;
    int32_t n = F_compile_standalone((LRead){input,len},
                                    (LWrite){workspace,sizeof workspace},
                                    (LWrite){emitted,sizeof emitted});
    if (n == -1) return BAD_SOURCE;
    if (n <= 0 || (uint32_t)n > CAP) return 70;
    return publish((size_t)n);
}

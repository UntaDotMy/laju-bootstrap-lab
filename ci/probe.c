/* Trusted CI isolation probe. This is not the translator or a Laju test. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int absent(const char *path) {
    struct stat st;
    return lstat(path, &st) < 0 && errno == ENOENT;
}
static int cant_write(const char *path) {
    int fd = open(path, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600);
    if (fd >= 0) { close(fd); return 0; }
    return errno == EACCES || errno == EROFS || errno == EPERM;
}
int main(int argc, char **argv) {
    if (argc != 3 || getuid() == 0 || getgid() == 0) return 11;
    if (getenv("GITHUB_TOKEN") || getenv("ACTIONS_RUNTIME_TOKEN") ||
        getenv("GITHUB_WORKSPACE") || getenv("GITHUB_OUTPUT") ||
        getenv("LAJU_HOST_ONLY") || getenv("SSH_AUTH_SOCK")) return 12;
    if (!absent(argv[2]) || !absent("/var/run/docker.sock") ||
        !absent("/run/docker.sock") || !absent("/.git") ||
        !absent("/home/runner") || !absent("/verifier") ||
        !absent("/golden.elf")) return 13;
    struct ifaddrs *ifs, *p;
    if (getifaddrs(&ifs) != 0) return 14;
    int only_lo = 1;
    for (p = ifs; p; p = p->ifa_next)
        if (p->ifa_name && strcmp(p->ifa_name, "lo") != 0) only_lo = 0;
    freeifaddrs(ifs);
    if (!only_lo || !cant_write("/laju-forbidden")) return 15;
    if (!strcmp(argv[1], "app")) {
        if (!absent("/in") || !absent("/src") || !absent("/out")) return 16;
    } else if (!strcmp(argv[1], "case")) {
        const char data[] = "sandbox probe\n";
        char seen[sizeof data] = {0};
        int fd = open("/in/input.laju", O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if (fd < 0 || read(fd,seen,sizeof seen) != (ssize_t)(sizeof data - 1) ||
            memcmp(data,seen,sizeof data) != 0 || close(fd)) return 17;
        fd = open("/in/input.laju", O_WRONLY|O_CLOEXEC);
        if (fd >= 0) { close(fd); return 18; }
        if (errno != EROFS && errno != EACCES && errno != EPERM) return 19;
        fd = open("/out/probe-ok",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if (fd < 0 || write(fd,data,sizeof data-1) != (ssize_t)(sizeof data-1) || close(fd)) return 20;
        if (!absent("/src")) return 21;
    } else return 22;
    return 0;
}

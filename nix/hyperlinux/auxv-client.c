/* Guest auxv: the entries glibc and GLib read at startup. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <unistd.h>
#define CHECK(t) do { if (!(t)) { fprintf(stderr, "auxv line %d: %s errno=%d\n", __LINE__, #t, errno); exit(1); } } while (0)
int main(void) {
    errno = 0; CHECK(getauxval(AT_SECURE) == 0 && errno == 0);
    errno = 0; CHECK(getauxval(AT_FLAGS) == 0 && errno == 0);
    CHECK(getauxval(AT_UID) == getuid() && getauxval(AT_EUID) == geteuid());
    CHECK(getauxval(AT_GID) == getgid() && getauxval(AT_EGID) == getegid());
    CHECK(getauxval(AT_PAGESZ) == (unsigned long)sysconf(_SC_PAGESIZE));
    puts("AUXV secure flags and native identity PASS");
    int extra = open("/dev/null", O_RDONLY | O_CLOEXEC); CHECK(extra >= 3);
    DIR *d = opendir("/proc/self/fd"); CHECK(d != NULL);
    int seen = 0, own = dirfd(d);
    for (struct dirent *e; (e = readdir(d)); ) {
        if (e->d_name[0] == '.') continue;
        int fd = atoi(e->d_name);
        CHECK(e->d_type == DT_LNK || e->d_type == DT_UNKNOWN);
        if (fd <= 2) seen |= 1 << fd;
        if (fd == extra) seen |= 8;
        if (fd == own) seen |= 16;
    }
    CHECK(seen == 31); CHECK(closedir(d) == 0 && close(extra) == 0);
    d = opendir("/proc/self/task"); CHECK(d != NULL);
    char me[16]; snprintf(me, sizeof(me), "%d", gettid()); int found = 0;
    for (struct dirent *e; (e = readdir(d)); ) found |= !strcmp(e->d_name, me);
    CHECK(found && closedir(d) == 0);
    puts("PROC self fd and task listings PASS");
    return 0;
}

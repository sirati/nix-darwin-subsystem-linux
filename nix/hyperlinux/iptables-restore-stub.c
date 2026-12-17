/* Minimal static ARM64 ELF stub for Android netd's iptables-restore / ip6tables-restore.
 *
 * Android's IptablesRestoreController spawns `iptables-restore --noflush` and
 * `ip6tables-restore --noflush`, sends batches terminated by `COMMIT\n#PING\n`,
 * and waits for `#PING\n` on stdout to confirm the batch succeeded.
 * Built with `-nostdlib -static` so it runs inside an Android chroot with zero
 * libc/linker dependencies (~4 KiB static ELF).
 */
#include <stddef.h>
#include <stdint.h>

static inline long sc3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

static inline void sc_exit(long code) {
    register long x8 __asm__("x8") = 94; /* SYS_exit_group */
    register long x0 __asm__("x0") = code;
    __asm__ volatile("svc #0" :: "r"(x8), "r"(x0));
    __builtin_unreachable();
}

static void write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        long n = sc3(64 /* SYS_write */, fd, (long)(buf + off), (long)(len - off));
        if (n <= 0) break;
        off += (size_t)n;
    }
}

static int line_is_ping(const char *line, size_t len) {
    return len >= 5 &&
           line[0] == '#' && line[1] == 'P' && line[2] == 'I' &&
           line[3] == 'N' && line[4] == 'G';
}

void _start(void) {
    char in[4096];
    char line[512];
    size_t line_len = 0;

    for (;;) {
        long n = sc3(63 /* SYS_read */, 0, (long)in, (long)sizeof(in));
        if (n <= 0) break;
        for (long i = 0; i < n; i++) {
            char c = in[i];
            if (c == '\n') {
                if (line_is_ping(line, line_len)) {
                    write_all(1, line, line_len);
                    write_all(1, "\n", 1);
                }
                line_len = 0;
            } else if (line_len + 1 < sizeof(line)) {
                line[line_len++] = c;
            }
        }
    }
    if (line_is_ping(line, line_len)) {
        write_all(1, line, line_len);
        write_all(1, "\n", 1);
    }
    sc_exit(0);
}

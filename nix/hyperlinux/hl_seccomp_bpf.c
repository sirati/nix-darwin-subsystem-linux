/* Thin C passthrough to the Rust seccomp classic-BPF validator and
 * interpreter in crates/wc-hl-container (linked via libwc_hyperlinux.a). */
#include "hl_seccomp_bpf.h"
#include "wc_hyperlinux.h"

_Static_assert(sizeof(hl_seccomp_data) == sizeof(wc_hl_seccomp_data), "seccomp_data ABI");
_Static_assert(sizeof(hl_sock_filter) == sizeof(wc_hl_sock_filter), "sock_filter ABI");

int hl_bpf_validate(const hl_sock_filter *p, size_t n) {
    return wc_hl_bpf_validate((const wc_hl_sock_filter *)p, n);
}

uint32_t hl_bpf_run(const hl_sock_filter *p, size_t n, const hl_seccomp_data *d) {
    return wc_hl_bpf_run((const wc_hl_sock_filter *)p, n, (const wc_hl_seccomp_data *)d);
}

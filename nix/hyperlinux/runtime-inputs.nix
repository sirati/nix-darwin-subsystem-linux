# Both public stack and override integration consume these exact sources.
# Acceptance receipts must additionally pin the realized derivation inputs.
{
  patches = [ ./host-backed-mappings.patch ./initial-scripts.patch ./seccomp.patch ./external-guest-fault.patch ./peek-rights-guard.patch ./guest-status.patch ./seqpacket.patch ./async-signal-context.patch ./deferred-signal-irq.patch ./primary-access-permissions.patch ./primary-pt-domain.patch ./mmap-native-authority.patch ./native-buffer-authority.patch ./user-state-guard.patch ./gdb-user-state.patch ./dczva-guard.patch ./fork-state-close.patch ./fd-authority.patch ./proc-fd-authority.patch ./seqpoll.patch ./fd-retire-authority.patch ./special-fd-lifecycle.patch ./vfs-fd-authority.patch ./seqpacket-passcred.patch ./fork-threads.patch ./auxv-identity.patch ./ptrace-interrupt.patch ./vfork-shared.patch ./private-shm-map.patch ./memfd-reopen.patch ./namespaces.patch ./scm-max-fd.patch ./nofile-limit.patch ./proc-fd-listing.patch ./seccomp-status.patch ./hvmap-guard.patch ./safe-fork.patch ./child-exit-notify.patch ./rust-container-passthrough.patch ./chromium-36bit-ipa-and-sandbox.patch ./fuse-passthrough-guest-paths.patch ./dwsl-chromium-podman-pty-fixes.patch ];
  sources = [
    ./hl_shared.c
    ./hl_shared.h
    ./hl_pt_access.h
    ./hl_guest_iov.h
    ./hl_user_regs.h
    ./hl_pt_domain.h
    ./hl_seals.c
    ./hl_seals.h
    ./hl_drm.c
    ./hl_drm.h
    ./hl_socket.c
    ./hl_socket.h
    ./hl_seqpoll.h
    ./hl_fd_lifecycle.h
    ./hl_seqpacket.c
    ./hl_seqpacket.h
    ./hl_script.h
    ./hl_copy.c
    ./hl_copy.h
    ./hl_atomic.c
    ./hl_atomic.h
    ./hl_seccomp.c
    ./hl_seccomp.h
    ./hl_status.c
    ./hl_status.h
    ./hl_seccomp_bpf.c
    ./hl_seccomp_bpf.h
    ./hl_ns.c
    ./hl_ns.h
    ./hl_hvmap.c
    ./hl_hvmap.h
    ./hl_fork_copy.c
    ./hl_fork_copy.h
    ./hl_container.c
    ./hl_container.h
    ../../include/wc_hyperlinux.h
  ];
}

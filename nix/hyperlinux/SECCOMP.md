# Guest seccomp

The runtime evaluates immutable classic BPF programs over the AArch64 Linux
`seccomp_data` ABI before dispatching a guest syscall to any backend. The filter
chain uses Linux action precedence and retains the newest filter's data on ties.
Filter installation requires per-thread, monotonic `no_new_privs`. TSYNC checks
that each thread in the caller's explicit thread group has an ancestor chain,
then changes all eligible threads atomically under the thread-table lock.

The runtime supports filter mode and the TSYNC flag. It rejects strict mode and
other installation flags. GET_ACTION_AVAIL reports supported KILL_THREAD,
KILL_PROCESS, TRAP, ERRNO, TRACE and ALLOW actions. TRACE has no seccomp ptrace
event subscriber and returns ENOSYS; USER_NOTIF has no listener and returns
ENOSYS. A returned LOG action permits the syscall, but logging is not advertised
by GET_ACTION_AVAIL. Unknown winning actions terminate the thread group.

Threads inherit the chain and no-new-privileges under the table lock before
publication. Fork transfers a bounded pointer-free snapshot over the existing
IPC stream. Single-thread exec retains the existing thread state. Exec with other live
threads fails with EOPNOTSUPP before changing memory or descriptors; the runtime
does not implement sibling retirement or CLONE_VM address-space unsharing. CLONE_VM groups have
separate thread-group identities. Ordinary CLONE_VM without CLONE_THREAD requires
CLONE_SIGHAND, since the runtime has one signal-disposition table per VM.
The separate-process CLONE_VM|CLONE_VFORK path supports glibc posix_spawn with
its own dispositions and resumes the parent at exec or exit. Unsupported
separate-disposition clones fail with EOPNOTSUPP. Security termination interrupts vCPUs and host
waits and marks pending same-group clone children before they can run. Killing
the main guest thread keeps the host VM alive until remaining workers exit.

The Linux reference check `seccomp-bpf-check.c` compares the portable verifier
and interpreter against kernel seccomp installation and actual denied syscalls.
The AArch64 `seccomp-client.c` has independent modes for NNP and fork/exec,
a denied write that must leave a nonblocking pipe empty, synchronous SIGSYS
metadata and saved X0, and TSYNC into an already-running thread.

`/proc/self/status` reports the guest thread-group leader's actual
`NoNewPrivs`, `Seccomp` and `Seccomp_filters` values. It snapshots the state
under the same lock used for installation and inheritance. A worker's private
filter does not change the leader's reported count. `hl-seccomp-client
--proc-status` checks these values against enforced denied syscalls, stacking,
and a worker with a divergent filter, without forking.

Integration also implements the namespace, capability and shared filesystem
model in `hl_ns.c`; those changes postdate the original seccomp work. Native
macOS peer credentials remain the authority for service access. Procfs reports
and standalone enforcement checks do not establish that Firefox's unchanged
default sandbox completes setup or that its content and RDD processes work.
Those remain separate application gates. The fork-child MAP_PRIVATE HVF path
must be corrected before another forking guest runs on Neo.

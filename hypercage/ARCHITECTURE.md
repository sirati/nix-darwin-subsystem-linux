# HyperCage architecture and security specification

HyperCage is the unified **100% Rust** evolution of HyperLinux (`hl`) targeting **both Linux (`/dev/kvm`) and macOS (`Hypervisor.framework`)** from a single codebase. It is **not** a parallel project to HyperLinux: it is the exact same guest-kernel-less execution model and Linux syscall interpretation layer, rebuilt in memory-safe Rust with thin, pluggable hardware hypervisor backends (`hypercage-kvm` on Linux, `hypercage-hvf` on macOS).

Inside the VM, **zero guest kernel code runs**. An unmodified Linux user-space ELF binary executes directly in hardware Ring 3 (`x86_64`) or EL0 (`aarch64`) behind EPT/Stage-2 isolation, with only a tiny (~40-byte) hardware `SYSCALL`/`SYSRETQ` (or `SVC #0`) and fault trap stub exiting synchronously on the exact same host thread into the Rust VMM.

## 1. Design principles and threat model

1. **Full syscall interpretation in safe Rust (never blind host passthrough).** Even when running Linux-on-Linux, HyperCage does not simply forward guest syscalls to the host Linux kernel; it interprets and re-implements Linux syscall semantics (`epoll`, `signalfd`, `eventfd`, `timerfd`, `inotify`, `futex`, namespaces, signals, VFS, virtual `/proc`/`/sys`/`/dev`, virtual networking) inside `#![forbid(unsafe_code)]` Rust, just as HyperLinux does on macOS. Unimplemented syscalls return `-ENOSYS` inside safe Rust and never touch the host kernel's syscall/ioctl/netfilter/VFS attack surface.
2. **Transparent by default; strongly enforced when workloads drop privileges.** Like HyperLinux on macOS, HyperCage does not artificially sandbox a normal user process by default (normal user filesystem access, networking, and signaling same-user host processes such as `kill(getppid())` remain allowed unless restricted). When a workload or container runtime running inside HyperCage (such as Podman / `crun`, `unshare`, `clone(CLONE_NEW*)`, `capset`, `prctl(PR_SET_NO_NEW_PRIVS)`, `landlock_restrict_self`, or `seccomp`) drops capabilities or enters namespaces, HyperCage enforces those restrictions inside its Rust virtual layer **and** mirrors the drops onto the outer host process.
3. **Co-permission dropping (monotonic privilege ratchet).** Every privilege drop inside HyperCage (`PR_SET_NO_NEW_PRIVS`, `capset`, `PR_CAPBSET_DROP`, `landlock_restrict_self`, `seccomp`, `chroot`/mount-namespace narrowing) is irrevocably mirrored onto the outer host HyperCage thread/process in the host kernel (Linux `PR_SET_NO_NEW_PRIVS`, Landlock LSM, `seccomp-bpf`, `capset`; macOS Seatbelt on Darwin). Even if an attacker compromises HyperCage itself after a container drops privileges, the host kernel still enforces every dropped permission.
4. **Shared `/proc`, `/sys`, `/dev`, virtual networking, and host bridges (same codebase via `#[cfg(target_os)]`).** Rather than duplicating work already implemented for HyperLinux in `crates/wc-hl-container` (`ns.rs`, virtual `/proc`/`/sys`/`/dev`, virtual networking, D-Bus/audio/Wayland/GPU bridges), HyperCage and HyperLinux share the exact same Rust modules directly; only the thin host-OS data providers and hypervisor/LSM layers switch via conditional static compilation (`#[cfg(target_os = "macos")]` HVF/CoreAudio/IOKit/Seatbelt vs `#[cfg(target_os = "linux")]` KVM/PipeWire/D-Bus/Landlock/seccomp).
5. **Capability-gated host bridges (including explicit non-security-boundary opt-in for Vulkan GPU):**
   - **Audio (PipeWire/PulseAudio), D-Bus (system/session), Wayland, printing, camera, etc.:** Exposed through the same capability-gated bridges already built for Darwin Subsystem for Linux, seamlessly available when enabled and blocked/filtered when dropped.
   - **Vulkan forwarding (`sv-icd` / `sv-gpu-server`):** Available as an explicit opt-in capability (`--allow-vulkan-unsafe`) clearly documented as **not a security boundary**, since we forward Vulkan (not a full GPU driver) and host Vulkan drivers / shader compilers were never designed to isolate untrusted command streams.
6. **Minimal, auditable Trusted Computing Base (TCB).** Zero C source files in the core hypervisor/syscall runtime and zero third-party crate dependencies in the core TCB (`std` + `core::arch::global_asm!` + libc symbols already linked by `std`). Syscall interpretation, ELF loading, VMA/W^X management, virtual filesystems, and policy state all declare `#![forbid(unsafe_code)]`.

## 2. Unified architecture and crate boundary map

```mermaid
flowchart TB
    subgraph Guest["Hardware Ring-3 / EL0 Guest (Zero Guest Kernel)"]
        ELF["Unmodified Linux ELF64 Binary (W^X Pages)"]
        Tramp["Tiny Trap Stub (~40B global_asm!: SYSCALL/SYSRETQ or SVC #0)"]
        ELF -- "syscall / svc #0" --> Tramp
        Tramp -- "sysretq / eret" --> ELF
    end

    subgraph VMM["Host HyperCage Thread/Process (1:1 Sync Loop, 100% Rust, Zero External Crates)"]
        HV["Hypervisor Backend Trait\nhypercage-kvm (Linux /dev/kvm) | hypercage-hvf (macOS HVF)"]
        ABI["hypercage-abi\n(#![forbid(unsafe_code)]: syscalls, ELF64, GuestMemory, Ratchet trait)"]
        Kern["hypercage-kernel (Host-Side Syscall Translator)\n(#![forbid(unsafe_code)]: ELF loader, VFS, /proc /sys /dev, virtual net, namespaces, syscalls)"]
        Sec["hypercage-host-security\n(Audited unsafe: Linux prctl/Landlock/seccomp/caps | macOS Seatbelt)"]
        CLI["hypercage\n(#![forbid(unsafe_code)]: CLI runner, WarmVm pool & orchestration)"]
    end

    subgraph HostOS["Host OS Kernel (Linux 6.x or macOS Darwin)"]
        HvAPI["/dev/kvm or Hypervisor.framework"]
        LSM["Host Landlock + Seccomp-BPF + NO_NEW_PRIVS + Caps (or macOS Seatbelt)"]
    end

    Tramp -- "KVM_EXIT_IO / HV_EXIT_REASON_EXCEPTION" --> HV
    HV <--> HvAPI
    CLI --> HV
    CLI --> Kern
    CLI --> Sec
    Kern --> ABI
    HV --> ABI
    Sec --> ABI
    Kern -- "PrivilegeRatchet trait (safe Rust)" --> Sec
    Sec -- "Irrevocable outer-process co-drop" --> LSM
```

### Crate safety boundaries

| Crate | `#![forbid(unsafe_code)]` | Responsibility | Audited `unsafe` scope |
| :--- | :--- | :--- | :--- |
| `hypercage-abi` | Yes | Linux x86_64 syscall numbers, errno constants, ABI structs (`stat`, `iovec`, `utsname`, `timespec`, Landlock/cap structs), ELF64 parser, `GuestMemory` and `PrivilegeRatchet` traits | None (0 blocks) |
| `hypercage-kernel` | Yes | ELF64 loader, Linux initial stack/auxv builder, W^X virtual memory allocator (`brk`, `mmap`, `munmap`, `mprotect`), canonical jailed VFS (`JailedFs`), virtual FD table, virtual Landlock & capability state, deny-by-default syscall dispatcher | None (0 blocks) |
| `hypercage` | Yes | CLI (`hypercage run`), VMM run loop wiring `KvmVm` + `GuestKernel` + `HostPrivilegeRatchet`, stats reporting | None (0 blocks) |
| `hypercage-kvm` | No (`#![deny(unsafe_op_in_unsafe_fn)]`) | `/dev/kvm` ioctls, anonymous + `KVM_MEM_READONLY` guest RAM `mmap`, 4-level x86_64 page tables, GDT/TSS/IDT, `STAR`/`LSTAR`/`FMASK` MSRs, ~40-byte `global_asm!` Ring-0 trampoline | KVM ioctls, `mmap`/`munmap`, slice bounds views into guest RAM, `global_asm!` symbol address reads |
| `hypercage-host-security` | No (`#![deny(unsafe_op_in_unsafe_fn)]`) | `PR_SET_NO_NEW_PRIVS`, Landlock ABI probing & ruleset enforcement, seccomp-bpf filter installation, `capset` / `PR_CAPBSET_DROP` | Raw `syscall()` / `prctl()` invocations for Linux security APIs |

Every `unsafe` block in `hypercage-kvm` and `hypercage-host-security` carries an explicit `// SAFETY:` invariant justification.

## 3. Guest-kernel-less Ring-3 execution model

### 3.1 x86_64 KVM implementation (current)

HyperCage boots a vCPU directly into 64-bit long mode without real mode, BIOS, or a guest kernel:

1. **Guest physical memory layout:**
   - **Slot 0 (`0x0000_0000` .. `ram_size`, RW):** Anonymous private `mmap` backing supervisor structures, page tables, ELF segments, heap, anonymous `mmap` arena, and user stack.
   - **Slot 1 (`0x1000_0000` .. `0x1000_0000 + ro_size`, `KVM_MEM_READONLY`):** Optional immutable read-only host mapping for shared binaries or read-only assets. Hardware EPT rejects guest writes before they ever touch host RAM, and multiple sandboxes map the exact same host physical pages.
2. **Supervisor vs. user address separation:**
   - `0x0000_0000`: Unmapped null-guard page (`PRESENT = 0`).
   - `0x0000_1000` .. `0x000F_FFFF`: Supervisor-only (`USER = 0`) GDT, 64-bit TSS (`RSP0 = 0x6000`, `iomap_base = 104`), IDT (256 interrupt gates), Ring-0 trampoline page (`0x3000`, `RX`), Ring-0 exception stack (`0x4000..0x6000`, `RW+NX`), and 4-level page-table pool (`0x10000..0xFFFFF`, `RW+NX`).
   - `0x0040_0000` .. `ram_size`: User guest pages (`USER = 1`), mapped at 4 KiB granularity with strict W^X (`RX` for executable ELF segments, `RW+NX` for data/heap/stack, `RO+NX` for read-only data).
3. **Ring-0 `SYSCALL`/`SYSRETQ` trampoline:**
   - GDT places Kernel CS (`0x08`), Kernel DS (`0x10`), User Compat CS placeholder (`0x18`), User DS (`0x20`/`0x23`), User 64-bit CS (`0x28`/`0x2B`), and 64-bit TSS (`0x30`) to match Intel/AMD `STAR` offsets (`STAR = (0x001B << 48) | (0x0008 << 32)`).
   - Initial vCPU entry begins at `entry_to_ring3` (`sysretq`) with `RCX = elf_entry`, `R11 = 0x202` (`IF=1`, `IOPL=0`), `RSP = initial_user_rsp`, transitioning straight into Ring 3.
   - Every guest `syscall` enters Ring-0 `LSTAR`:
     ```asm
     out 0x10, al   # Immediate KVM_EXIT_IO without clobbering any register or flags
     sysretq        # Resumes Ring 3 at RCX with RAX = kernel return value
     ```
   - Because `IOPL = 0` and TSS has no I/O permission bitmap, Ring-3 code attempting `out 0x10, al` directly raises `#GP` instead of forging a hypercall.
   - Hardware faults (`#DE`, `#UD`, `#DF`, `#GP`, `#PF`) enter Ring-0 IDT handlers on `TSS.RSP0` and write distinct diagnostic I/O ports (`0x20`..`0x2F`), letting the Rust VMM report the exact fault vector, `RIP`, and `CR2` without triple-faulting.
   - `CR0` sets `PE | MP | ET | NE | WP | PG`, `CR4` sets `PAE | OSFXSR | OSXMMEXCPT` (enabling native SSE/XMM execution), and `EFER` sets `SCE | LME | LMA | NXE`.
   - `arch_prctl(ARCH_SET_FS)` updates `sregs.fs.base` directly for glibc/musl/Rust thread-local storage.

### 3.2 aarch64 KVM VHE roadmap

On Linux aarch64 with Virtualization Host Extensions (VHE), HyperCage uses the same guest-kernel-less design:
- Guest runs at EL0 behind Stage-2 page tables; `SVC #0` traps to a minimal EL1 vector stub (`VBAR_EL1`) that executes `HVC #0` or writes an MMIO exit address (`KVM_EXIT_MMIO` / `KVM_EXIT_SYSTEM_EVENT`), returning to EL0 via `ERET`.
- `TPIDR_EL0` replaces x86_64 `FS.base` for TLS; W^X uses Stage-1 `UXN`/`AP` bits in 4-level 4 KiB translation tables.

### 3.3 `seccomp_unotify` fallback (no `/dev/kvm`)

In nested clouds or environments without `/dev/kvm`, HyperCage can execute the guest binary in a child process locked down with `SECCOMP_RET_USER_NOTIF` (`SECCOMP_FILTER_FLAG_NEW_LISTENER`) + user/mount/network namespaces. The same `hypercage-kernel` policy engine handles syscall filtering, while guest-memory reads use `process_vm_readv` (with strict copy-once validation to mitigate TOCTOU). Hardware KVM remains the primary backend because EPT eliminates host syscall exposure and TOCTOU races completely.

## 4. Host VMM self-hardening

Before entering the guest run loop, the outer HyperCage VMM process can harden itself with `--seccomp-vmm` and `--no-net`:
- **Host Landlock initial jail:** Restricts the outer VMM process to only the configured `--root` directory (plus any `--ro-bind` mounts with read-only Landlock rights). Already-open descriptors (`/dev/kvm`, VM/vCPU FDs, stdio) remain usable without exposing any other host path.
- **Host seccomp-bpf baseline allowlist (~30 syscalls):** Permits only the syscalls needed by the VMM run loop (`ioctl`, `read`, `write`, `writev`, `pread64`, `pwrite64`, `openat`, `close`, `fstat`, `newfstatat`, `lseek`, `getdents64`, `getcwd`, `brk`, `mmap`, `munmap`, `mprotect`, `clock_gettime`, `getrandom`, `futex`, `rt_sigreturn`, `sigaltstack`, `sched_yield`, `getpid`, `gettid`, `prctl`, `capset`, `seccomp`, `landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`, `exit`, `exit_group`). All other syscalls (including `execve`, `socket`, `io_uring_setup`, `bpf`, `ptrace`, `mount`, `userfaultfd`) return `EPERM`.
- **Linux namespaces (roadmap):** Optional unprivileged `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID` wrapper around the outer VMM process when running as an OCI runtime.

## 5. Co-permission dropping (monotonic privilege narrowing)

Inside a traditional VM or container emulator, when a sandboxed program calls `landlock_restrict_self` or `prctl(PR_SET_NO_NEW_PRIVS, 1)`, only the guest's internal state changes; the outer hypervisor keeps its original host permissions. HyperCage eliminates that gap by coupling guest privilege drops directly to host kernel enforcement.

### 5.1 Guest-to-host mapping table

| Guest syscall | Virtual enforcement (`hypercage-kernel`) | Outer host VMM enforcement (`hypercage-host-security`) | Irreversible? |
| :--- | :--- | :--- | :--- |
| `prctl(PR_SET_NO_NEW_PRIVS, 1)` | Sets `guest_no_new_privs = true` | `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` on host VMM | Yes (kernel task flag) |
| `prctl(PR_CAPBSET_DROP, cap)` | Clears bit `cap` from virtual bounding set | `prctl(PR_CAPBSET_DROP, cap)` on host VMM | Yes |
| `capset(hdr, data)` | Monotonically intersects virtual `effective`/`permitted`/`inheritable` sets | `capset(_LINUX_CAPABILITY_VERSION_3, intersected)` on host VMM | Yes |
| `landlock_create_ruleset` + `landlock_add_rule` + `landlock_restrict_self` | Intersects `JailedFs` allowed path prefixes and read/write/exec masks | Ensures `PR_SET_NO_NEW_PRIVS`, creates host Landlock ruleset (clamped to host ABI version), adds translated host paths (`O_PATH`), calls `landlock_restrict_self` on host VMM | Yes (stacked Landlock domains intersect) |
| `chroot(subpath)` | Narrows `JailedFs` root directory to `root/subpath` | Adds host Landlock domain restricting outer VMM filesystem access solely to `root/subpath` | Yes |
| `seccomp(SECCOMP_SET_MODE_STRICT)` | Restricts guest to `read`/`write`/`exit`/`exit_group`/`rt_sigreturn` | Installs outer host seccomp-bpf filter blocking `openat`, `socket`, `execve`, and all write-path mutations | Yes (stacked BPF filters take minimum) |
| `seccomp(SECCOMP_SET_MODE_FILTER)` | Records active guest seccomp policy & denies newly blocked classes | Installs outer host seccomp-bpf filter denying dropped capability classes (network, exec, filesystem writes) | Yes |

### 5.2 Multi-process and fork-worker privilege domain isolation

Because host `PR_SET_NO_NEW_PRIVS`, Landlock, capabilities, and seccomp-bpf apply per host OS thread/process and can never be undone, a single-process VMM hosting two guest processes in different privilege domains would break sibling A when sibling B tightens its privileges.

HyperCage solves this with **one VMM worker process per privilege domain**:
- When a guest forks (`clone`/`fork`) and both processes stay in the same privilege domain, they may share a worker only until either side invokes a privilege-dropping syscall.
- In full multi-process mode, `clone` without `CLONE_VM` forks a dedicated host VMM worker process (inheriting the parent's already-narrowed Landlock/seccomp/capability state via Linux process inheritance!). When the child drops additional privileges, only the child's VMM worker narrows further; the parent and sibling workers retain their exact parent domain privileges.
- Shared immutable binaries remain backed by read-only `KVM_MEM_READONLY` file mappings (`MAP_SHARED`) across all worker processes, keeping per-worker RAM overhead limited to dirty writable pages.

## 6. Performance model and measured numbers (`papa`, Linux 6.18.63, AMD Ryzen 9 9950X3D)

- **Native CPU execution:** Ring-3 / EL0 user code executes directly on host silicon with zero binary translation or instruction emulation.
- **Cold VM setup (< 0.8 ms):** Creating a KVM VM + 1 vCPU, allocating anonymous RAM, building 4-level page tables, copying the 40-byte trampoline, and loading a static ELF takes **0.42–0.74 ms** median (same order as native coreutils `ls` at **0.47–0.89 ms**).
- **Zero-wait parent notification on guest `exit_group` (asynchronous VM teardown):** When a HyperCage parent spawns a HyperCage child (`fork`/`execve`) and blocks in `wait4`/`waitpid`, the child's `exit_group(code)` handler flushes guest stdio/pipes and immediately delivers `(pid, wstatus, rusage)` to the waiting HyperCage parent *before* closing `vm_fd`. The parent resumes immediately (~10–50 µs) while the child's `kvm_destroy_vm()` / `synchronize_srcu()` (~18 ms) completes in parallel in the background. Thus pipelines, shells, and builds inside HyperCage pay **0 ms** of KVM teardown on the critical path (only a direct host-to-HyperCage CLI call sees synchronous `vm_fd` close unless handed off to a background reaper or `WarmVm` pool).
- **Warm VM reuse (`WarmVm`, 0.06–0.11 ms):** Resetting an existing VM (when no irreversible co-permission drop occurred) + loading and executing a 25-file `ls` ELF takes **0.060–0.110 ms** median (`reset+load = 8–16 µs`, `exec = 51–92 µs`), faster than spawning a native Linux subprocess (`0.091–0.157 ms`) and avoiding `kvm_destroy_vm()` altogether.
- **Syscall round-trip (1 ioctl via `KVM_SYNC_X86_REGS`):** **4.26–4.87 µs** on AMD Zen 5 under Linux 6.18 (`spec_rstack_overflow` `IBPB` on `#VMEXIT` accounts for ~2.5–3.0 µs of the hardware floor).
- **Pure Ring-3 / EL0 guest vDSO (zero guest kernel, benefits both Linux KVM and macOS HVF):** A Linux vDSO (`AT_SYSINFO_EHDR`) is just a 4 KiB read-only user ELF page (`USER | RX`) plus a 4 KiB read-only `vvar` data page (`USER | RO`) populated by the host VMM. Because Ring 3 (`RDTSC` on `x86_64`) and EL0 (`CNTVCT_EL0` on `aarch64`) read hardware monotonic counters directly in userspace without entering Ring 0/EL1, `clock_gettime`, `gettimeofday`, and `time` execute in **~20 ns with zero `#VMEXIT` and zero guest kernel** on both Linux and macOS.
- **Zero-duplication shared pages:** `KVM_MEM_READONLY` memslots (and APFS `MAP_SHARED PROT_READ` on macOS HVF) allow read-only binaries/libraries to be shared across N processes using the host OS page cache.

## 7. Phased roadmap

1. **Phase 1 (Implemented MVP):** Pure-Rust x86_64 `/dev/kvm` VMM with `KVM_SYNC_X86_REGS` + `WarmVm` reset, Ring-0 `syscall`/`sysretq` trampoline, 4-level W^X page tables, `KVM_MEM_READONLY` slot support, `#![forbid(unsafe_code)]` ELF64 loader + VFS + VMA manager + core Linux syscalls, live co-permission dropping (`PR_SET_NO_NEW_PRIVS`, Landlock LSM, seccomp-bpf, capabilities), `hypercage run` CLI, live KVM integration tests and benchmarks.
2. **Phase 2 (Dynamic ELFs, multi-threading, virtual `/proc`/`/sys`/`/dev` & vDSO):** `PT_INTERP` / `ld-linux` loader, guest vDSO page, `futex` wait queues, `clone(CLONE_THREAD)` 1:1 host-thread vCPUs, `epoll`/`poll`/`pipe2`/`inotify`/`signalfd`/`eventfd`/`timerfd`, signal delivery, and Rust-synthesized `/proc`, `/sys`, and `/dev` (porting `hl`'s `proc_emulation.c` into safe Rust).
3. **Phase 3 (Namespaces, Podman-inside-HyperCage, & userspace virtual networking):** Virtual PID/mount/user/UTS/IPC/net namespaces with transparent-by-default host mode + Podman/container privilege narrowing, fork-per-domain VMM workers with co-permission dropping, and userspace Rust virtual NICs / veth / bridge with explicit Rust firewall rules controlling when packets may reach host kernel devices.
4. **Phase 4 (Unified macOS `hypercage-hvf` backend & aarch64 KVM VHE):** Add `hypercage-hvf` (`aarch64` `Hypervisor.framework` + macOS Seatbelt co-drop backend) and `aarch64` Linux KVM VHE backend so HyperLinux on macOS and HyperCage on Linux run the exact same 100% Rust syscall/VFS/networking core, retiring the ~35k LOC C `hl` runtime.

//! Simulated Linux namespaces, capabilities, virtual mount table, container
//! process table (including `PR_SET_CHILD_SUBREAPER` and orphan reparenting),
//! and `/proc` synthesis.
//!
//! All state lives in the native Rust container manager daemon (`wc-hl-manager`),
//! with one daemon per isolated container.

use std::collections::{BTreeMap, BTreeSet};

use crate::cgroup::{CgroupEventChange, CgroupTree, VfsDirEntry, VfsEntryKind, VfsStat};
use crate::host_exec::{
    HostExecConfig, HostExecDecision, HostExecPolicy, HostExecRequest, SeccompHostRestrictions,
    WC_HL_CAP_MACOS_EXEC, check_host_exec_policy, evaluate_host_exec,
};

pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_VFORK: u64 = 0x0000_4000;
pub const CLONE_PARENT: u64 = 0x0000_8000;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_NEWNS: u64 = 0x0002_0000;
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
pub const CLONE_NEWPID: u64 = 0x2000_0000;
pub const CLONE_NEWNET: u64 = 0x4000_0000;

pub const CLONE_NEWNS_ANY: u64 = CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;

pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_RESOURCE: u32 = 24;
pub const CAP_LAST_CAP: u32 = 40;
pub const CAP_FULL: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;
pub const OVERFLOW_ID: u32 = 65534;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdExtent {
    pub inside: u32,
    pub outside: u32,
    pub length: u32,
}

#[derive(Clone, Debug)]
pub struct UserNs {
    pub id: u64,
    pub parent: Option<u64>,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub uid_map: Option<Vec<IdExtent>>,
    pub gid_map: Option<Vec<IdExtent>>,
    pub setgroups_denied: bool,
}

impl UserNs {
    pub fn initial(native_uid: u32, native_gid: u32) -> Self {
        Self {
            id: 0xF000_0001,
            parent: None,
            owner_uid: native_uid,
            owner_gid: native_gid,
            uid_map: Some(vec![IdExtent {
                inside: 0,
                outside: 0,
                length: u32::MAX,
            }]),
            gid_map: Some(vec![IdExtent {
                inside: 0,
                outside: 0,
                length: u32::MAX,
            }]),
            setgroups_denied: false,
        }
    }

    pub fn map_from_native(extents: Option<&[IdExtent]>, native: u32) -> u32 {
        let Some(extents) = extents else {
            return OVERFLOW_ID;
        };
        for e in extents {
            if native >= e.outside && (native - e.outside) < e.length {
                return e.inside + (native - e.outside);
            }
        }
        OVERFLOW_ID
    }

    pub fn map_to_native(extents: Option<&[IdExtent]>, guest: u32) -> Option<u32> {
        let extents = extents?;
        for e in extents {
            if guest >= e.inside && (guest - e.inside) < e.length {
                return Some(e.outside + (guest - e.inside));
            }
        }
        None
    }

    pub fn format_map(extents: Option<&[IdExtent]>) -> String {
        let Some(extents) = extents else {
            return String::new();
        };
        let mut s = String::new();
        for e in extents {
            s.push_str(&format!("{:10} {:10} {:10}\n", e.inside, e.outside, e.length));
        }
        s
    }

    pub fn parse_map(text: &str) -> Result<Vec<IdExtent>, i32> {
        let mut extents = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if extents.len() >= 5 {
                return Err(-libc::EINVAL);
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(-libc::EINVAL);
            }
            let inside: u32 = parts[0].parse().map_err(|_| -libc::EINVAL)?;
            let outside: u32 = parts[1].parse().map_err(|_| -libc::EINVAL)?;
            let length: u32 = parts[2].parse().map_err(|_| -libc::EINVAL)?;
            if length == 0
                || inside.checked_add(length).is_none()
                || outside.checked_add(length).is_none()
            {
                return Err(-libc::EINVAL);
            }
            // Reject overlapping ranges.
            for prev in &extents {
                let prev: &IdExtent = prev;
                let in_overlap =
                    inside < prev.inside + prev.length && prev.inside < inside + length;
                let out_overlap =
                    outside < prev.outside + prev.length && prev.outside < outside + length;
                if in_overlap || out_overlap {
                    return Err(-libc::EINVAL);
                }
            }
            extents.push(IdExtent {
                inside,
                outside,
                length,
            });
        }
        if extents.is_empty() {
            return Err(-libc::EINVAL);
        }
        Ok(extents)
    }
}

#[derive(Clone, Debug)]
pub struct UtsNs {
    pub id: u64,
    pub nodename: String,
    pub domainname: String,
}

#[derive(Clone, Debug)]
pub struct MountEntry {
    pub mount_id: u32,
    pub source: String,
    pub target: String,
    pub fstype: String,
    pub options: String,
    pub host_path: Option<String>,
}

#[derive(Clone, Debug)]
pub struct MountNs {
    pub id: u64,
    pub root: String,
    pub mounts: Vec<MountEntry>,
}

impl MountNs {
    pub fn initial(id: u64) -> Self {
        Self {
            id,
            root: "/".to_string(),
            mounts: vec![
                MountEntry {
                    mount_id: 1,
                    source: "rootfs".to_string(),
                    target: "/".to_string(),
                    fstype: "ext4".to_string(),
                    options: "rw,relatime".to_string(),
                    host_path: None,
                },
                MountEntry {
                    mount_id: 2,
                    source: "proc".to_string(),
                    target: "/proc".to_string(),
                    fstype: "proc".to_string(),
                    options: "rw,nosuid,nodev,noexec,relatime".to_string(),
                    host_path: None,
                },
                MountEntry {
                    mount_id: 3,
                    source: "sysfs".to_string(),
                    target: "/sys".to_string(),
                    fstype: "sysfs".to_string(),
                    options: "rw,nosuid,nodev,noexec,relatime".to_string(),
                    host_path: None,
                },
                MountEntry {
                    mount_id: 4,
                    source: "cgroup2".to_string(),
                    target: "/sys/fs/cgroup".to_string(),
                    fstype: "cgroup2".to_string(),
                    options: "rw,nosuid,nodev,noexec,relatime,nsdelegate".to_string(),
                    host_path: None,
                },
                MountEntry {
                    mount_id: 5,
                    source: "tmpfs".to_string(),
                    target: "/run".to_string(),
                    fstype: "tmpfs".to_string(),
                    options: "rw,nosuid,nodev,mode=755".to_string(),
                    host_path: None,
                },
                MountEntry {
                    mount_id: 6,
                    source: "devtmpfs".to_string(),
                    target: "/dev".to_string(),
                    fstype: "devtmpfs".to_string(),
                    options: "rw,nosuid,mode=755".to_string(),
                    host_path: None,
                },
                MountEntry {
                    mount_id: 7,
                    source: "tmpfs".to_string(),
                    target: "/dev/shm".to_string(),
                    fstype: "tmpfs".to_string(),
                    options: "rw,nosuid,nodev".to_string(),
                    host_path: None,
                },
            ],
        }
    }

    pub fn format_mounts(&self) -> String {
        let mut s = String::new();
        for m in &self.mounts {
            s.push_str(&format!("{} {} {} {} 0 0\n", m.source, m.target, m.fstype, m.options));
        }
        s
    }

    pub fn format_mountinfo(&self) -> String {
        let mut s = String::new();
        for m in &self.mounts {
            let parent = if m.mount_id == 1 { 0 } else { 1 };
            s.push_str(&format!(
                "{} {} 0:{} / {} {} - {} {} rw\n",
                m.mount_id, parent, m.mount_id, m.target, m.options, m.fstype, m.source
            ));
        }
        s
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub bounding: u64,
    pub ambient: u64,
}

impl Caps {
    pub fn full() -> Self {
        Self {
            effective: CAP_FULL,
            permitted: CAP_FULL,
            inheritable: 0,
            bounding: CAP_FULL,
            ambient: 0,
        }
    }

    pub fn has_effective(&self, cap: u32) -> bool {
        cap <= CAP_LAST_CAP && (self.effective & (1u64 << cap)) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NsSet {
    pub user: u64,
    pub pid: u64,
    pub pid_for_children: u64,
    pub mnt: u64,
    pub uts: u64,
    pub ipc: u64,
    pub net: u64,
    pub cgroup: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcState {
    Running,
    Zombie(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualCred {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
}

#[derive(Clone, Debug)]
pub struct ProcessEntry {
    pub vpid: i32,
    pub vppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub host_pid: i32,
    pub native_uid: u32,
    pub native_gid: u32,
    pub vcred: Option<VirtualCred>,
    pub comm: String,
    pub exe: String,
    pub cmdline: Vec<String>,
    pub is_subreaper: bool,
    pub state: ProcState,
    pub ns: NsSet,
    pub caps: Caps,
    pub no_new_privs: bool,
    pub seccomp_mode: u8,
    pub seccomp_filters: u32,
    pub host_exec_caps: u64,
    pub is_native_child: bool,
    pub oom_score_adj: i16,
    pub oom_score_adj_min: i16,
}

/// Complete per-container kernel simulation state owned by `wc-hl-manager`.
pub struct ContainerState {
    pub container_id: String,
    pub boot_id: String,
    pub native_uid: u32,
    pub native_gid: u32,
    pub cgroups: CgroupTree,
    pub procs: BTreeMap<i32, ProcessEntry>,
    // Non-leader TIDs share the PID allocator but are never waitable children.
    thread_groups: BTreeMap<i32, i32>,
    pub host_to_vpid: BTreeMap<i32, i32>,
    pub user_ns: BTreeMap<u64, UserNs>,
    pub uts_ns: BTreeMap<u64, UtsNs>,
    pub mnt_ns: BTreeMap<u64, MountNs>,
    pub next_vpid: i32,
    pub next_ns_id: u64,
    pub next_mount_id: u32,
    pub initial_ns: NsSet,
    pub host_exec: HostExecConfig,
}

impl ContainerState {
    pub fn new(container_id: String, native_uid: u32, native_gid: u32) -> Self {
        let u0 = UserNs::initial(native_uid, native_gid);
        let init_ns = NsSet {
            user: u0.id,
            pid: 0xF000_0002,
            pid_for_children: 0xF000_0002,
            mnt: 0xF000_0003,
            uts: 0xF000_0004,
            ipc: 0xF000_0005,
            net: 0xF000_0006,
            cgroup: 0xF000_0007,
        };
        let mut user_ns = BTreeMap::new();
        user_ns.insert(u0.id, u0);

        let mut uts_ns = BTreeMap::new();
        uts_ns.insert(
            init_ns.uts,
            UtsNs {
                id: init_ns.uts,
                nodename: "hyperlinux".to_string(),
                domainname: "(none)".to_string(),
            },
        );

        let mut mnt_ns = BTreeMap::new();
        mnt_ns.insert(init_ns.mnt, MountNs::initial(init_ns.mnt));

        Self {
            container_id,
            boot_id: "00000000-0000-4000-8000-000000000001".to_string(),
            native_uid,
            native_gid,
            cgroups: CgroupTree::new(),
            procs: BTreeMap::new(),
            thread_groups: BTreeMap::new(),
            host_to_vpid: BTreeMap::new(),
            user_ns,
            uts_ns,
            mnt_ns,
            next_vpid: 1,
            next_ns_id: 0xF000_0100,
            next_mount_id: 100,
            initial_ns: init_ns,
            host_exec: HostExecConfig::default(),
        }
    }

    fn alloc_ns_id(&mut self) -> u64 {
        let id = self.next_ns_id;
        self.next_ns_id += 1;
        id
    }

    fn alloc_vpid(&mut self) -> i32 {
        let pid = self.next_vpid;
        self.next_vpid += 1;
        pid
    }

    /// Register a new root or child process inside the container.
    pub fn register_process(
        &mut self,
        host_pid: i32,
        parent_vpid: Option<i32>,
        comm: String,
        exe: String,
        cmdline: Vec<String>,
        clone_flags: u64,
    ) -> Result<(i32, Vec<CgroupEventChange>), i32> {
        if clone_flags & CLONE_THREAD != 0 {
            let tgid = parent_vpid.ok_or(-libc::ESRCH)?;
            let leader = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
            if leader.state != ProcState::Running || leader.host_pid != host_pid {
                return Err(-libc::ESRCH);
            }
            let tid = self.alloc_vpid();
            self.thread_groups.insert(tid, tgid);
            return Ok((tid, Vec::new()));
        }
        // If the parent pre-registered this child's host PID before returning
        // from clone/fork, reuse that exact vpid when the child connects.
        if host_pid > 0
            && let Some(&existing_vpid) = self.host_to_vpid.get(&host_pid)
            && self
                .procs
                .get(&existing_vpid)
                .is_some_and(|p| p.state == ProcState::Running)
        {
            return Ok((existing_vpid, Vec::new()));
        }
        let vpid = self.alloc_vpid();
        let (
            vppid,
            pgid,
            sid,
            mut ns,
            caps,
            nnp,
            smode,
            sfilt,
            host_exec_caps,
            cgroup_path,
            vcred,
            oom_score_adj,
            oom_score_adj_min,
        ) = if let Some(ppid) = parent_vpid {
            let p = self.procs.get(&ppid).ok_or(-libc::ESRCH)?.clone();
            let mut child_ns = p.ns;
            child_ns.pid = child_ns.pid_for_children;
            let effective_ppid = if (clone_flags & CLONE_PARENT) != 0 {
                p.vppid
            } else {
                ppid
            };
            (
                effective_ppid,
                p.pgid,
                p.sid,
                child_ns,
                p.caps,
                p.no_new_privs,
                p.seccomp_mode,
                p.seccomp_filters,
                p.host_exec_caps,
                self.cgroups.cgroup_of_pid(ppid).to_string(),
                p.vcred,
                p.oom_score_adj,
                p.oom_score_adj_min,
            )
        } else {
            (
                0,
                vpid,
                vpid,
                self.initial_ns,
                Caps::full(),
                false,
                0,
                0,
                WC_HL_CAP_MACOS_EXEC,
                "/".to_string(),
                None,
                0,
                0,
            )
        };

        if (clone_flags & CLONE_NEWNS_ANY) != 0 {
            self.apply_new_namespaces(&mut ns, clone_flags, true)?;
        }

        let entry = ProcessEntry {
            vpid,
            vppid,
            pgid,
            sid,
            host_pid,
            native_uid: self.native_uid,
            native_gid: self.native_gid,
            vcred,
            comm,
            exe,
            cmdline,
            is_subreaper: vpid == 1,
            state: ProcState::Running,
            ns,
            caps: if (clone_flags & CLONE_NEWUSER) != 0 {
                Caps::full()
            } else {
                caps
            },
            no_new_privs: nnp,
            seccomp_mode: smode,
            seccomp_filters: sfilt,
            // Entering CLONE_NEWUSER never re-grants host-exec capability.
            host_exec_caps,
            is_native_child: false,
            oom_score_adj,
            oom_score_adj_min,
        };

        self.procs.insert(vpid, entry);
        self.host_to_vpid.insert(host_pid, vpid);
        let events = self.cgroups.move_pid(vpid, &cgroup_path)?;
        Ok((vpid, events))
    }

    fn apply_new_namespaces(
        &mut self,
        ns: &mut NsSet,
        flags: u64,
        is_clone: bool,
    ) -> Result<(), i32> {
        if (flags & CLONE_NEWUSER) != 0 {
            let id = self.alloc_ns_id();
            self.user_ns.insert(
                id,
                UserNs {
                    id,
                    parent: Some(ns.user),
                    owner_uid: self.native_uid,
                    owner_gid: self.native_gid,
                    uid_map: None,
                    gid_map: None,
                    setgroups_denied: false,
                },
            );
            ns.user = id;
        }
        if (flags & CLONE_NEWPID) != 0 {
            let id = self.alloc_ns_id();
            ns.pid_for_children = id;
            if is_clone {
                ns.pid = id;
            }
        }
        if (flags & CLONE_NEWUTS) != 0 {
            let id = self.alloc_ns_id();
            let prev = self.uts_ns.get(&ns.uts).cloned().unwrap_or(UtsNs {
                id,
                nodename: "hyperlinux".to_string(),
                domainname: "(none)".to_string(),
            });
            self.uts_ns.insert(
                id,
                UtsNs {
                    id,
                    nodename: prev.nodename,
                    domainname: prev.domainname,
                },
            );
            ns.uts = id;
        }
        if (flags & CLONE_NEWNS) != 0 {
            let id = self.alloc_ns_id();
            let prev = self
                .mnt_ns
                .get(&ns.mnt)
                .cloned()
                .unwrap_or_else(|| MountNs::initial(id));
            self.mnt_ns.insert(
                id,
                MountNs {
                    id,
                    root: prev.root,
                    mounts: prev.mounts,
                },
            );
            ns.mnt = id;
        }
        if (flags & CLONE_NEWIPC) != 0 {
            ns.ipc = self.alloc_ns_id();
        }
        if (flags & CLONE_NEWNET) != 0 {
            ns.net = self.alloc_ns_id();
        }
        if (flags & CLONE_NEWCGROUP) != 0 {
            ns.cgroup = self.alloc_ns_id();
        }
        Ok(())
    }

    pub fn unshare(&mut self, vpid: i32, flags: u64) -> Result<(), i32> {
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        let need_admin = (flags & (CLONE_NEWNS_ANY & !CLONE_NEWUSER)) != 0;
        if need_admin && (flags & CLONE_NEWUSER) == 0 && !proc.caps.has_effective(CAP_SYS_ADMIN) {
            return Err(-libc::EPERM);
        }
        let mut ns = proc.ns;
        self.apply_new_namespaces(&mut ns, flags, false)?;
        let proc = self.procs.get_mut(&vpid).ok_or(-libc::ESRCH)?;
        proc.ns = ns;
        if (flags & CLONE_NEWUSER) != 0 {
            proc.caps = Caps::full();
        }
        Ok(())
    }

    pub fn set_subreaper(&mut self, vpid: i32, enable: bool) -> Result<(), i32> {
        let proc = self.procs.get_mut(&vpid).ok_or(-libc::ESRCH)?;
        proc.is_subreaper = enable;
        Ok(())
    }

    pub fn get_subreaper(&self, vpid: i32) -> Result<bool, i32> {
        Ok(self.procs.get(&vpid).ok_or(-libc::ESRCH)?.is_subreaper)
    }

    pub fn update_exec(
        &mut self,
        vpid: i32,
        comm: String,
        exe: String,
        cmdline: Vec<String>,
    ) -> Result<(), i32> {
        let proc = self.procs.get_mut(&vpid).ok_or(-libc::ESRCH)?;
        self.thread_groups.retain(|_, group| *group != vpid);
        proc.comm = comm;
        proc.exe = exe;
        proc.cmdline = cmdline;
        Ok(())
    }

    pub fn update_seccomp_meta(
        &mut self,
        vpid: i32,
        no_new_privs: bool,
        seccomp_mode: u8,
        seccomp_filters: u32,
    ) -> Result<(), i32> {
        let proc = self.procs.get_mut(&vpid).ok_or(-libc::ESRCH)?;
        proc.no_new_privs = no_new_privs;
        proc.seccomp_mode = seccomp_mode;
        proc.seccomp_filters = seccomp_filters;
        Ok(())
    }

    pub fn set_host_exec_config(&mut self, config: HostExecConfig) {
        self.host_exec = config;
    }

    pub fn host_exec_config(&self) -> &HostExecConfig {
        &self.host_exec
    }

    /// Irreversibly drop `WC_HL_CAP_MACOS_EXEC` on `vpid` (and all future
    /// children forked from it).
    pub fn drop_host_exec_cap(&mut self, vpid: i32) -> Result<(), i32> {
        let proc = self.procs.get_mut(&vpid).ok_or(-libc::ESRCH)?;
        proc.host_exec_caps &= !WC_HL_CAP_MACOS_EXEC;
        Ok(())
    }

    pub fn has_host_exec_cap(&self, vpid: i32) -> Result<bool, i32> {
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        Ok(self.host_exec.allow_host_exec && (proc.host_exec_caps & WC_HL_CAP_MACOS_EXEC) != 0)
    }

    pub fn is_process_restricted(&self, vpid: i32) -> Result<bool, i32> {
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        let non_initial_ns = proc.ns.user != self.initial_ns.user
            || proc.ns.pid != self.initial_ns.pid
            || proc.ns.mnt != self.initial_ns.mnt
            || proc.ns.uts != self.initial_ns.uts
            || proc.ns.ipc != self.initial_ns.ipc
            || proc.ns.net != self.initial_ns.net
            || proc.ns.cgroup != self.initial_ns.cgroup;
        let seccomp_active = proc.seccomp_mode != 0 || proc.seccomp_filters > 0;
        let cap_dropped = !self.host_exec.allow_host_exec
            || (proc.host_exec_caps & WC_HL_CAP_MACOS_EXEC) == 0;
        Ok(non_initial_ns || seccomp_active || proc.no_new_privs || cap_dropped)
    }

    pub fn build_host_exec_request(
        &self,
        vpid: i32,
        target_binary: Option<String>,
    ) -> Result<HostExecRequest, i32> {
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        let in_non_initial_ns = proc.ns.user != self.initial_ns.user
            || proc.ns.pid != self.initial_ns.pid
            || proc.ns.mnt != self.initial_ns.mnt
            || proc.ns.uts != self.initial_ns.uts
            || proc.ns.ipc != self.initial_ns.ipc
            || proc.ns.net != self.initial_ns.net
            || proc.ns.cgroup != self.initial_ns.cgroup;
        let network_isolated =
            self.host_exec.network_isolated || proc.ns.net != self.initial_ns.net;
        let seccomp_active = proc.seccomp_mode != 0 || proc.seccomp_filters > 0;
        let allow_host_exec =
            self.host_exec.allow_host_exec && (proc.host_exec_caps & WC_HL_CAP_MACOS_EXEC) != 0;

        Ok(HostExecRequest {
            policy: self.host_exec.policy,
            allow_host_exec,
            in_non_initial_ns,
            network_isolated,
            seccomp: SeccompHostRestrictions {
                seccomp_active,
                no_new_privs: proc.no_new_privs,
                deny_fork: false,
                deny_exec_other: false,
                deny_network: false,
                deny_ptrace: true,
            },
            target_binary,
            bind_mounts: self.host_exec.bind_mounts.clone(),
            allowed_unix_sockets: self.host_exec.allowed_unix_sockets.clone(),
            allowed_mach_service_prefixes: self.host_exec.allowed_mach_service_prefixes.clone(),
            rlimits: self.host_exec.rlimits,
        })
    }

    pub fn check_host_exec(
        &self,
        vpid: i32,
        target_binary: Option<&str>,
    ) -> Result<HostExecPolicy, i32> {
        let req = self.build_host_exec_request(vpid, target_binary.map(str::to_string))?;
        check_host_exec_policy(&req)
    }

    pub fn evaluate_host_exec(
        &self,
        vpid: i32,
        target_binary: Option<&str>,
    ) -> Result<HostExecDecision, i32> {
        let req = self.build_host_exec_request(vpid, target_binary.map(str::to_string))?;
        evaluate_host_exec(&req)
    }

    /// Register a native macOS Mach-O child process launched from `parent_vpid`
    /// so `wc-hl-manager` tracks its host PID in the parent's cgroup and
    /// `cgroup.kill` terminates it alongside Linux guest processes.
    pub fn register_native_child(
        &mut self,
        parent_vpid: i32,
        child_host_pid: i32,
        comm: String,
        exe: String,
    ) -> Result<(i32, Vec<CgroupEventChange>), i32> {
        if child_host_pid <= 0 {
            return Err(-libc::EINVAL);
        }
        let (vpid, events) = self.register_process(
            child_host_pid,
            Some(parent_vpid),
            comm,
            exe.clone(),
            vec![exe],
            0,
        )?;
        if let Some(proc) = self.procs.get_mut(&vpid) {
            proc.is_native_child = true;
        }
        Ok((vpid, events))
    }

    /// Find the nearest living ancestor with `is_subreaper == true`, or PID 1.
    fn find_reaper(&self, exiting_vpid: i32) -> i32 {
        let mut cur = self.procs.get(&exiting_vpid).map_or(0, |p| p.vppid);
        let mut visited = BTreeSet::new();
        while cur > 0 && visited.insert(cur) {
            if let Some(anc) = self.procs.get(&cur) {
                if anc.state == ProcState::Running && anc.is_subreaper {
                    return cur;
                }
                cur = anc.vppid;
            } else {
                break;
            }
        }
        if self.procs.contains_key(&1) && exiting_vpid != 1 {
            1
        } else {
            0
        }
    }

    /// Mark a process exited, reparent any living/zombie children to the
    /// nearest subreaper (or PID 1), remove from its cgroup, and return
    /// `(reparented_to_vpid, cgroup_event_changes)`.
    pub fn process_exit(
        &mut self,
        vpid: i32,
        wait_status: i32,
    ) -> Result<(i32, Vec<CgroupEventChange>), i32> {
        if let Some(tgid) = self.thread_groups.remove(&vpid) {
            return Ok((tgid, Vec::new()));
        }
        if let Some(existing) = self.procs.get(&vpid)
            && matches!(existing.state, ProcState::Zombie(_))
        {
            return Ok((existing.vppid, Vec::new()));
        }
        self.thread_groups.retain(|_, group| *group != vpid);
        let reaper = self.find_reaper(vpid);
        let children: Vec<i32> = self
            .procs
            .values()
            .filter(|p| p.vppid == vpid)
            .map(|p| p.vpid)
            .collect();
        for c in children {
            if let Some(child) = self.procs.get_mut(&c) {
                child.vppid = reaper;
            }
        }
        let parent_to_notify = {
            let proc = self.procs.get_mut(&vpid).ok_or(-libc::ESRCH)?;
            proc.state = ProcState::Zombie(wait_status);
            self.host_to_vpid.remove(&proc.host_pid);
            proc.vppid
        };
        let events = self.cgroups.remove_pid(vpid);
        Ok((parent_to_notify, events))
    }

    /// Reap a zombie child of `caller_vpid` matching POSIX `target`:
    /// `-1` = any child, `> 0` = specific vpid, `0` = caller's process group,
    /// `< -1` = process group `-target`.
    pub fn wait_child(&mut self, caller_vpid: i32, target: i32) -> Result<Option<(i32, i32)>, i32> {
        let caller_pgid = self
            .procs
            .get(&caller_vpid)
            .map_or(caller_vpid, |p| p.pgid);
        let mut has_any_child = false;
        let mut found: Option<(i32, i32)> = None;
        for proc in self.procs.values() {
            if proc.vppid != caller_vpid {
                continue;
            }
            let matches_target = if target == -1 {
                true
            } else if target > 0 {
                proc.vpid == target
            } else if target == 0 {
                proc.pgid == caller_pgid
            } else {
                proc.pgid == target.saturating_neg()
            };
            if !matches_target {
                continue;
            }
            has_any_child = true;
            if let ProcState::Zombie(status) = proc.state {
                found = Some((proc.vpid, status));
                break;
            }
        }
        if let Some((zpid, status)) = found {
            self.procs.remove(&zpid);
            return Ok(Some((zpid, status)));
        }
        if !has_any_child {
            return Err(-libc::ECHILD);
        }
        Ok(None)
    }

    /// Resolve a virtual PID to its native host PID for signal delivery.
    pub fn resolve_host_pid(&self, vpid: i32) -> Result<i32, i32> {
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        Ok(proc.host_pid)
    }

    /// Return all native host PIDs currently tracked as running in this container.
    pub fn live_host_pids(&self) -> Vec<i32> {
        self.procs
            .values()
            .filter(|p| p.state == ProcState::Running && p.host_pid > 1)
            .map(|p| p.host_pid)
            .collect()
    }

    pub fn sethostname(&mut self, vpid: i32, name: String) -> Result<(), i32> {
        if name.len() > 64 {
            return Err(-libc::EINVAL);
        }
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        if !proc.caps.has_effective(CAP_SYS_ADMIN) {
            return Err(-libc::EPERM);
        }
        let uts_id = proc.ns.uts;
        if let Some(uts) = self.uts_ns.get_mut(&uts_id) {
            uts.nodename = name;
        }
        Ok(())
    }

    pub fn mount(
        &mut self,
        vpid: i32,
        source: String,
        target: String,
        fstype: String,
        options: String,
    ) -> Result<(), i32> {
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        if !proc.caps.has_effective(CAP_SYS_ADMIN) {
            return Err(-libc::EPERM);
        }
        let target = if target.len() > 1 {
            target.trim_end_matches('/').to_string()
        } else {
            target
        };
        let (host_path, mount_options) = if fstype == "bind" && options.starts_with('/') {
            (Some(options), "rw,bind".to_string())
        } else {
            (None, options)
        };
        let mnt_id = proc.ns.mnt;
        let mount_id = self.next_mount_id;
        self.next_mount_id += 1;
        let mns = self.mnt_ns.get_mut(&mnt_id).ok_or(-libc::EINVAL)?;
        mns.mounts.retain(|m| m.target != target);
        mns.mounts.push(MountEntry {
            mount_id,
            source,
            target,
            fstype,
            options: mount_options,
            host_path,
        });
        Ok(())
    }

    pub fn list_binds(&self, vpid: i32) -> Result<Vec<(String, String)>, i32> {
        let mnt_id = if vpid > 0 {
            self.procs.get(&vpid).ok_or(-libc::ESRCH)?.ns.mnt
        } else {
            self.initial_ns.mnt
        };
        let mns = self.mnt_ns.get(&mnt_id).ok_or(-libc::EINVAL)?;
        let mut out = Vec::new();
        for m in &mns.mounts {
            if let Some(hp) = &m.host_path {
                out.push((m.target.clone(), hp.clone()));
            }
        }
        Ok(out)
    }

    pub fn set_cred(&mut self, vpid: i32, cred: VirtualCred) -> Result<(), i32> {
        let proc = self.procs.get_mut(&vpid).ok_or(-libc::ESRCH)?;
        proc.vcred = Some(cred);
        Ok(())
    }

    pub fn get_peer_cred(&self, host_pid: i32) -> Result<(i32, u32, u32), i32> {
        let &vpid = self.host_to_vpid.get(&host_pid).ok_or(-libc::ESRCH)?;
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        if let Some(vc) = proc.vcred {
            return Ok((proc.vpid, vc.euid, vc.egid));
        }
        let user_ns = self.user_ns.get(&proc.ns.user);
        let uid = UserNs::map_from_native(
            user_ns.and_then(|u| u.uid_map.as_deref()),
            proc.native_uid,
        );
        let gid = UserNs::map_from_native(
            user_ns.and_then(|u| u.gid_map.as_deref()),
            proc.native_gid,
        );
        Ok((proc.vpid, uid, gid))
    }

    pub fn umount(&mut self, vpid: i32, target: &str) -> Result<(), i32> {
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        if !proc.caps.has_effective(CAP_SYS_ADMIN) {
            return Err(-libc::EPERM);
        }
        let target = if target.len() > 1 {
            target.trim_end_matches('/')
        } else {
            target
        };
        let mnt_id = proc.ns.mnt;
        let mns = self.mnt_ns.get_mut(&mnt_id).ok_or(-libc::EINVAL)?;
        let before = mns.mounts.len();
        mns.mounts.retain(|m| m.target != target);
        if mns.mounts.len() == before {
            return Err(-libc::EINVAL);
        }
        Ok(())
    }

    /// Synthesize `/proc` files for any process inside the container.
    pub fn proc_read(&self, caller_vpid: i32, path: &str) -> Result<Vec<u8>, i32> {
        let norm = CgroupTree::normalize(path)?;
        let rel = norm.strip_prefix("/proc").ok_or(-libc::ENOENT)?;
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() {
            return Err(-libc::EISDIR);
        }
        match rel {
            "filesystems" => {
                return Ok(
                    b"nodev\tproc\nnodev\tsysfs\nnodev\ttmpfs\nnodev\tdevtmpfs\nnodev\tcgroup2\nnodev\tbinder\n\text4\n"
                        .to_vec(),
                );
            }
            "cgroups" => {
                return Ok(
                    b"#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpu\t0\t1\t1\nio\t0\t1\t1\nmemory\t0\t1\t1\npids\t0\t1\t1\n"
                        .to_vec(),
                );
            }
            "cmdline" => {
                return Ok(b"root=/dev/vda rw systemd.unified_cgroup_hierarchy=1\n".to_vec());
            }
            "sys/kernel/random/boot_id" => {
                return Ok(format!("{}\n", self.boot_id).into_bytes());
            }
            "sys/kernel/pid_max" => {
                return Ok(b"4194304\n".to_vec());
            }
            "sys/fs/nr_open" => {
                return Ok(b"1048576\n".to_vec());
            }
            "sys/kernel/osrelease" => {
                return Ok(b"6.12.0-waycompose\n".to_vec());
            }
            "sys/kernel/tainted" => {
                return Ok(b"0\n".to_vec());
            }
            "sys/kernel/hostname" => {
                let name = self
                    .procs
                    .get(&caller_vpid)
                    .and_then(|p| self.uts_ns.get(&p.ns.uts))
                    .map_or("hyperlinux", |u| u.nodename.as_str());
                return Ok(format!("{name}\n").into_bytes());
            }
            "sys/kernel/domainname" => {
                let name = self
                    .procs
                    .get(&caller_vpid)
                    .and_then(|p| self.uts_ns.get(&p.ns.uts))
                    .map_or("(none)", |u| u.domainname.as_str());
                return Ok(format!("{name}\n").into_bytes());
            }
            "mounts" => {
                let proc = self.procs.get(&caller_vpid).ok_or(-libc::ESRCH)?;
                let mns = self.mnt_ns.get(&proc.ns.mnt).ok_or(-libc::ENOENT)?;
                return Ok(mns.format_mounts().into_bytes());
            }
            _ => {}
        }

        let mut parts = rel.splitn(2, '/');
        let first = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let target_vpid = if first == "self" || first == "thread-self" {
            caller_vpid
        } else {
            first.parse::<i32>().map_err(|_| -libc::ENOENT)?
        };

        let mut tid = target_vpid;
        let target_vpid = self.proc_tgid(tid)?;
        let proc = self.procs.get(&target_vpid).ok_or(-libc::ESRCH)?;
        let user_ns = self.user_ns.get(&proc.ns.user);
        let uid = UserNs::map_from_native(
            user_ns.and_then(|u| u.uid_map.as_deref()),
            proc.native_uid,
        );
        let gid = UserNs::map_from_native(
            user_ns.and_then(|u| u.gid_map.as_deref()),
            proc.native_gid,
        );

        let rest = if let Some(after_task) = rest.strip_prefix("task/") {
            let mut tparts = after_task.splitn(2, '/');
            tid = tparts.next().unwrap_or("").parse().map_err(|_| -libc::ENOENT)?;
            if self.proc_tgid(tid)? != target_vpid {
                return Err(-libc::ENOENT);
            }
            tparts.next().unwrap_or("")
        } else {
            rest
        };

        let thread_count = || {
            1 + self.thread_groups.values().filter(|&&group| group == target_vpid).count()
        };
        match rest {
            "cgroup" => {
                let cg = self.cgroups.cgroup_of_pid(target_vpid);
                Ok(format!("0::{cg}\n").into_bytes())
            }
            "comm" => Ok(format!("{}\n", proc.comm).into_bytes()),
            "cmdline" => {
                let mut out = Vec::new();
                for arg in &proc.cmdline {
                    out.extend_from_slice(arg.as_bytes());
                    out.push(0);
                }
                Ok(out)
            }
            "statm" => Ok(b"0 0 0 0 0 0 0\n".to_vec()),
            "io" => Ok(b"rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n".to_vec()),
            "stat" => {
                let state_ch = match proc.state {
                    ProcState::Running => 'S',
                    ProcState::Zombie(_) => 'Z',
                };
                Ok(format!(
                    "{} ({}) {} {} {} {} 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 {} 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                    tid, proc.comm, state_ch, proc.vppid, proc.pgid, proc.sid, thread_count()
                )
                .into_bytes())
            }
            "status" => {
                let state_str = match proc.state {
                    ProcState::Running => "S (sleeping)",
                    ProcState::Zombie(_) => "Z (zombie)",
                };
                let (ruid, euid, suid, fsuid, rgid, egid, sgid, fsgid) =
                    if let Some(vc) = proc.vcred {
                        (vc.ruid, vc.euid, vc.suid, vc.euid, vc.rgid, vc.egid, vc.sgid, vc.egid)
                    } else {
                        (uid, uid, uid, uid, gid, gid, gid, gid)
                    };
                let s = format!(
                    "Name:\t{}\nState:\t{}\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nUid:\t{ruid}\t{euid}\t{suid}\t{fsuid}\nGid:\t{rgid}\t{egid}\t{sgid}\t{fsgid}\nNSpid:\t{}\nVmPeak:\t0 kB\nVmSize:\t0 kB\nVmRSS:\t0 kB\nThreads:\t{}\nCapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\nNoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\n",
                    proc.comm,
                    state_str,
                    proc.vpid,
                    tid,
                    proc.vppid,
                    tid,
                    thread_count(),
                    proc.caps.inheritable,
                    proc.caps.permitted,
                    proc.caps.effective,
                    proc.caps.bounding,
                    proc.caps.ambient,
                    u8::from(proc.no_new_privs),
                    proc.seccomp_mode,
                    proc.seccomp_filters,
                );
                Ok(s.into_bytes())
            }
            "mountinfo" => {
                let mns = self.mnt_ns.get(&proc.ns.mnt).ok_or(-libc::ENOENT)?;
                Ok(mns.format_mountinfo().into_bytes())
            }
            "mounts" => {
                let mns = self.mnt_ns.get(&proc.ns.mnt).ok_or(-libc::ENOENT)?;
                Ok(mns.format_mounts().into_bytes())
            }
            "uid_map" => Ok(UserNs::format_map(
                user_ns.and_then(|u| u.uid_map.as_deref()),
            )
            .into_bytes()),
            "gid_map" => Ok(UserNs::format_map(
                user_ns.and_then(|u| u.gid_map.as_deref()),
            )
            .into_bytes()),
            "environ" => Ok(b"container=waycompose\0PATH=/usr/bin:/bin\0".to_vec()),
            "loginuid" => Ok(b"4294967295\n".to_vec()),
            "sessionid" => Ok(b"4294967295\n".to_vec()),
            "oom_score_adj" => Ok(format!("{}\n", proc.oom_score_adj).into_bytes()),
            "sched" => Ok(format!("{} ({}, #threads: {})\n", proc.comm, tid, thread_count()).into_bytes()),
            "setgroups" => {
                let denied = user_ns.is_some_and(|u| u.setgroups_denied);
                Ok(if denied { b"deny\n".to_vec() } else { b"allow\n".to_vec() })
            }
            _ => Err(-libc::ENOENT),
        }
    }

    pub fn proc_write(&mut self, caller_vpid: i32, path: &str, data: &[u8]) -> Result<(), i32> {
        let norm = CgroupTree::normalize(path)?;
        let rel = norm.strip_prefix("/proc").ok_or(-libc::ENOENT)?.trim_start_matches('/');
        let mut parts = rel.splitn(2, '/');
        let first = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let target_vpid = if first == "self" || first == "thread-self" {
            caller_vpid
        } else {
            first.parse::<i32>().map_err(|_| -libc::ENOENT)?
        };
        let target_vpid = self.proc_tgid(target_vpid)?;
        let rest = if let Some(after_task) = rest.strip_prefix("task/") {
            let mut tparts = after_task.splitn(2, '/');
            let tid: i32 = tparts.next().unwrap_or("").parse().map_err(|_| -libc::ENOENT)?;
            if self.proc_tgid(tid)? != target_vpid {
                return Err(-libc::ENOENT);
            }
            tparts.next().unwrap_or("")
        } else {
            rest
        };
        let text = std::str::from_utf8(data).map_err(|_| -libc::EINVAL)?.trim();
        if rest == "oom_score_adj" {
            let val: i32 = text.parse().map_err(|_| -libc::EINVAL)?;
            if !(-1000..=1000).contains(&val) {
                return Err(-libc::EINVAL);
            }
            let val = val as i16;
            let caller_tgid = self.proc_tgid(caller_vpid)?;
            let caller = self.procs.get(&caller_tgid).ok_or(-libc::ESRCH)?;
            let privileged = caller.caps.has_effective(CAP_SYS_RESOURCE)
                && caller.vcred.is_none_or(|vc| vc.euid == 0);
            let target = self.procs.get_mut(&target_vpid).ok_or(-libc::ENOENT)?;
            if val < target.oom_score_adj_min && !privileged {
                return Err(-libc::EACCES);
            }
            target.oom_score_adj = val;
            if privileged {
                target.oom_score_adj_min = val;
            }
            return Ok(());
        }
        let user_ns_id = self.procs.get(&target_vpid).ok_or(-libc::ENOENT)?.ns.user;
        let u = self.user_ns.get_mut(&user_ns_id).ok_or(-libc::ENOENT)?;
        match rest {
            "loginuid" => Ok(()),
            "uid_map" => {
                if u.uid_map.is_some() {
                    return Err(-libc::EPERM);
                }
                u.uid_map = Some(UserNs::parse_map(text)?);
                Ok(())
            }
            "gid_map" => {
                if u.gid_map.is_some() {
                    return Err(-libc::EPERM);
                }
                if !u.setgroups_denied && u.parent.is_some() {
                    return Err(-libc::EPERM);
                }
                u.gid_map = Some(UserNs::parse_map(text)?);
                Ok(())
            }
            "setgroups" => match text {
                "deny" => {
                    u.setgroups_denied = true;
                    Ok(())
                }
                "allow" => {
                    if u.setgroups_denied {
                        Err(-libc::EPERM)
                    } else {
                        Ok(())
                    }
                }
                _ => Err(-libc::EINVAL),
            },
            _ => Err(-libc::EACCES),
        }
    }

    pub fn proc_readlink(&self, caller_vpid: i32, path: &str) -> Result<String, i32> {
        let norm = CgroupTree::normalize(path)?;
        let rel = norm.strip_prefix("/proc").ok_or(-libc::ENOENT)?.trim_start_matches('/');
        if rel == "self" || rel == "thread-self" {
            return Ok(caller_vpid.to_string());
        }
        let mut parts = rel.splitn(2, '/');
        let first = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let target_vpid = if first == "self" || first == "thread-self" {
            caller_vpid
        } else {
            first.parse::<i32>().map_err(|_| -libc::ENOENT)?
        };
        let proc = self.procs.get(&target_vpid).ok_or(-libc::ENOENT)?;
        match rest {
            "exe" => Ok(proc.exe.clone()),
            "ns/user" => Ok(format!("user:[{}]", proc.ns.user)),
            "ns/pid" => Ok(format!("pid:[{}]", proc.ns.pid)),
            "ns/pid_for_children" => Ok(format!("pid:[{}]", proc.ns.pid_for_children)),
            "ns/mnt" => Ok(format!("mnt:[{}]", proc.ns.mnt)),
            "ns/uts" => Ok(format!("uts:[{}]", proc.ns.uts)),
            "ns/ipc" => Ok(format!("ipc:[{}]", proc.ns.ipc)),
            "ns/net" => Ok(format!("net:[{}]", proc.ns.net)),
            "ns/cgroup" => Ok(format!("cgroup:[{}]", proc.ns.cgroup)),
            _ => Err(-libc::ENOENT),
        }
    }

    fn proc_tgid(&self, tid: i32) -> Result<i32, i32> {
        let tgid = self.thread_groups.get(&tid).copied().unwrap_or(tid);
        self.procs.contains_key(&tgid).then_some(tgid).ok_or(-libc::ENOENT)
    }

    pub fn proc_readdir(&self, path: &str) -> Result<Vec<VfsDirEntry>, i32> {
        let norm = CgroupTree::normalize(path)?;
        if norm == "/proc" {
            let static_entries = [
                ("self", 0x1000_0001u64),
                ("stat", 0x1000_0002u64),
                ("meminfo", 0x1000_0003u64),
                ("uptime", 0x1000_0004u64),
                ("loadavg", 0x1000_0005u64),
                ("cpuinfo", 0x1000_0006u64),
                ("cmdline", 0x1000_0007u64),
                ("mounts", 0x1000_0008u64),
                ("filesystems", 0x1000_0009u64),
                ("cgroups", 0x1000_000au64),
                ("version", 0x1000_000bu64),
            ];
            let mut entries = Vec::with_capacity(static_entries.len() + self.procs.len());
            for (name, ino) in static_entries {
                entries.push(VfsDirEntry {
                    name: name.to_string(),
                    ino,
                    kind: VfsEntryKind::File,
                });
            }
            for &vpid in self.procs.keys() {
                entries.push(VfsDirEntry {
                    name: vpid.to_string(),
                    ino: 0x2000_0000 + (vpid as u64),
                    kind: VfsEntryKind::Dir,
                });
            }
            return Ok(entries);
        }
        if let Some(rel) = norm.strip_prefix("/proc/") {
            if let Some(pid_str) = rel.strip_suffix("/task") {
                let tid = pid_str.parse::<i32>().map_err(|_| -libc::ENOENT)?;
                let tgid = self.proc_tgid(tid)?;
                let workers = self.thread_groups.iter().filter_map(|(&tid, &group)| {
                    (group == tgid).then_some(tid)
                });
                return Ok(std::iter::once(tgid)
                    .chain(workers)
                    .map(|tid| VfsDirEntry {
                        name: tid.to_string(),
                        ino: 0x2800_0000 + (tid as u64),
                        kind: VfsEntryKind::Dir,
                    })
                    .collect());
            }
            if !rel.contains('/') {
                let vpid = rel.parse::<i32>().map_err(|_| -libc::ENOENT)?;
                self.proc_tgid(vpid)?;
                let pid_entries = [
                    ("stat", VfsEntryKind::File),
                    ("status", VfsEntryKind::File),
                    ("cmdline", VfsEntryKind::File),
                    ("comm", VfsEntryKind::File),
                    ("statm", VfsEntryKind::File),
                    ("io", VfsEntryKind::File),
                    ("cgroup", VfsEntryKind::File),
                    ("environ", VfsEntryKind::File),
                    ("mounts", VfsEntryKind::File),
                    ("mountinfo", VfsEntryKind::File),
                    ("exe", VfsEntryKind::File),
                    ("fd", VfsEntryKind::Dir),
                    ("task", VfsEntryKind::Dir),
                ];
                let base_ino = 0x2400_0000 + ((vpid as u64) << 8);
                return Ok(pid_entries
                    .iter()
                    .enumerate()
                    .map(|(i, (name, kind))| VfsDirEntry {
                        name: (*name).to_string(),
                        ino: base_ino + (i as u64) + 1,
                        kind: kind.clone(),
                    })
                    .collect());
            }
        }
        Err(-libc::ENOENT)
    }

    /// Unified virtual filesystem stat for `/sys/fs/cgroup/...` and `/proc/...`.
    pub fn vfs_stat(&self, caller_vpid: i32, path: &str) -> Result<VfsStat, i32> {
        let norm = CgroupTree::normalize(path)?;
        if let Some(sub) = norm.strip_prefix("/sys/fs/cgroup") {
            let rel = if sub.is_empty() { "/" } else { sub };
            return self.cgroups.stat(rel);
        }
        if norm == "/proc" {
            return Ok(VfsStat {
                ino: 1,
                kind: VfsEntryKind::Dir,
                mode: 0o040_555,
                size: 0,
                nlink: 2 + self.procs.len() as u64,
            });
        }
        if let Ok(bytes) = self.proc_read(caller_vpid, &norm) {
            return Ok(VfsStat {
                ino: 0x3000_0000,
                kind: VfsEntryKind::File,
                mode: 0o100_444,
                size: bytes.len() as u64,
                nlink: 1,
            });
        }
        Err(-libc::ENOENT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subreaper_reparents_orphans_and_updates_proc_cgroup() {
        let mut st = ContainerState::new("c1".into(), 501, 20);
        let (p1, _) = st
            .register_process(1001, None, "systemd".into(), "/sbin/init".into(), vec!["/sbin/init".into()], 0)
            .unwrap();
        assert_eq!(p1, 1);

        st.cgroups.mkdir("/system.slice").unwrap();
        st.cgroups.mkdir("/system.slice/demo.service").unwrap();

        let (p2, _) = st
            .register_process(1002, Some(1), "launcher".into(), "/bin/sh".into(), vec!["/bin/sh".into()], 0)
            .unwrap();
        st.cgroups.move_pid(p2, "/system.slice/demo.service").unwrap();
        st.set_subreaper(p2, false).unwrap();

        let (p3, _) = st
            .register_process(1003, Some(p2), "worker".into(), "/bin/worker".into(), vec!["worker".into()], 0)
            .unwrap();
        assert_eq!(
            String::from_utf8(st.proc_read(1, &format!("/proc/{p3}/cgroup")).unwrap()).unwrap(),
            "0::/system.slice/demo.service\n"
        );

        // Launcher exits; worker reparents to PID 1 (systemd), cgroup stays populated.
        let (notify_parent, ev_p2) = st.process_exit(p2, 0).unwrap();
        assert_eq!(notify_parent, 1);
        assert!(ev_p2.is_empty());
        assert_eq!(st.procs.get(&p3).unwrap().vppid, 1);

        // PID 1 reaps launcher.
        assert_eq!(st.wait_child(1, p2).unwrap(), Some((p2, 0)));

        // Worker exits; cgroup populated transitions to 0 and PID 1 can reap it.
        let (notify_p3, ev_p3) = st.process_exit(p3, 0x0200).unwrap();
        assert_eq!(notify_p3, 1);
        assert!(ev_p3
            .iter()
            .any(|e| e.cgroup_path == "/system.slice/demo.service" && !e.populated));
        assert_eq!(st.wait_child(1, -1).unwrap(), Some((p3, 0x0200)));
    }

    #[test]
    fn non_pid1_subreaper_reparents_grandchild_updates_proc_and_reaps() {
        let mut st = ContainerState::new("c-sr".into(), 501, 20);
        let (p1, _) = st
            .register_process(1001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        assert_eq!(p1, 1);

        // systemd --user (vpid 2, non-PID-1) enables PR_SET_CHILD_SUBREAPER.
        let (sr, _) = st
            .register_process(
                1002,
                None,
                "systemd".into(),
                "/usr/lib/systemd/systemd".into(),
                vec!["systemd".into(), "--user".into()],
                0,
            )
            .unwrap();
        assert_eq!(sr, 2);
        assert!(!st.get_subreaper(sr).unwrap());
        st.set_subreaper(sr, true).unwrap();
        assert!(st.get_subreaper(sr).unwrap());

        // subreaper -> intermediate -> grandchild (does not inherit subreaper).
        let (mid, _) = st
            .register_process(1003, Some(sr), "wrapper".into(), "/bin/sh".into(), vec![], 0)
            .unwrap();
        assert!(!st.get_subreaper(mid).unwrap());
        let (gc, _) = st
            .register_process(
                1004,
                Some(mid),
                "kwin_wayland".into(),
                "/usr/bin/kwin_wayland".into(),
                vec![],
                0,
            )
            .unwrap();
        assert_eq!(st.procs.get(&gc).unwrap().vppid, mid);
        let stat_before =
            String::from_utf8(st.proc_read(sr, &format!("/proc/{gc}/stat")).unwrap()).unwrap();
        let ppid_before: i32 = stat_before
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(ppid_before, mid);

        // Intermediate exits; grandchild reparents to non-PID-1 subreaper (NOT PID 1).
        let (notify_mid, _) = st.process_exit(mid, 0).unwrap();
        assert_eq!(notify_mid, sr);
        assert_eq!(st.procs.get(&gc).unwrap().vppid, sr);

        // /proc/<gc>/stat and /proc/<gc>/status immediately show subreaper as PPid.
        let stat_after =
            String::from_utf8(st.proc_read(sr, &format!("/proc/{gc}/stat")).unwrap()).unwrap();
        let ppid_after: i32 = stat_after
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(ppid_after, sr);
        let status_after =
            String::from_utf8(st.proc_read(sr, &format!("/proc/{gc}/status")).unwrap()).unwrap();
        assert!(status_after.contains(&format!("PPid:\t{sr}\n")));

        // Subreaper reaps intermediate; grandchild is still live (None, not ECHILD).
        assert_eq!(st.wait_child(sr, mid).unwrap(), Some((mid, 0)));
        assert_eq!(st.wait_child(sr, -1).unwrap(), None);
        assert_eq!(st.wait_child(sr, gc).unwrap(), None);
        assert_eq!(st.wait_child(sr, 0).unwrap(), None);
        assert_eq!(st.wait_child(sr, -sr).unwrap(), None);
        assert_eq!(st.wait_child(sr, -(sr + 99)), Err(-libc::ECHILD));

        // Grandchild exits; subreaper reaps it via PGID selector and PID 1 sees ECHILD.
        let (notify_gc, _) = st.process_exit(gc, 0x0700).unwrap();
        assert_eq!(notify_gc, sr);
        assert_eq!(st.wait_child(1, gc), Err(-libc::ECHILD));
        assert_eq!(st.wait_child(sr, -sr).unwrap(), Some((gc, 0x0700)));
        assert_eq!(st.wait_child(sr, -1), Err(-libc::ECHILD));
    }

    #[test]
    fn nested_subreaper_chain_and_double_exit_preserves_status() {
        let mut st = ContainerState::new("c-nest".into(), 501, 20);
        let (p1, _) = st
            .register_process(2001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (outer, _) = st
            .register_process(2002, Some(p1), "outer".into(), "/bin/outer".into(), vec![], 0)
            .unwrap();
        st.set_subreaper(outer, true).unwrap();
        let (inner, _) = st
            .register_process(2003, Some(outer), "inner".into(), "/bin/inner".into(), vec![], 0)
            .unwrap();
        st.set_subreaper(inner, true).unwrap();
        let (mid, _) = st
            .register_process(2004, Some(inner), "mid".into(), "/bin/mid".into(), vec![], 0)
            .unwrap();
        let (leaf, _) = st
            .register_process(2005, Some(mid), "leaf".into(), "/bin/leaf".into(), vec![], 0)
            .unwrap();

        // mid exits -> leaf reparents to nearest living subreaper (inner).
        st.process_exit(mid, 0x0300).unwrap();
        assert_eq!(st.procs.get(&leaf).unwrap().vppid, inner);

        // Double exit on mid must NOT overwrite original wait status 0x0300 with 9.
        st.process_exit(mid, 9).unwrap();
        assert_eq!(st.wait_child(inner, mid).unwrap(), Some((mid, 0x0300)));

        // inner exits -> leaf reparents to outer subreaper.
        st.process_exit(inner, 0).unwrap();
        assert_eq!(st.procs.get(&leaf).unwrap().vppid, outer);

        // Disable outer subreaper and exit outer -> leaf falls back to PID 1.
        st.set_subreaper(outer, false).unwrap();
        st.process_exit(outer, 0).unwrap();
        assert_eq!(st.procs.get(&leaf).unwrap().vppid, p1);
    }

    #[test]
    fn user_namespace_uid_gid_mapping_and_setgroups_enforcement() {
        let mut st = ContainerState::new("c2".into(), 501, 20);
        let (p1, _) = st
            .register_process(2001, None, "init".into(), "/bin/init".into(), vec![], 0)
            .unwrap();
        st.unshare(p1, CLONE_NEWUSER | CLONE_NEWUTS).unwrap();
        // gid_map fails before setgroups=deny in non-initial userns.
        assert_eq!(st.proc_write(p1, "/proc/self/gid_map", b"0 20 1\n"), Err(-libc::EPERM));
        st.proc_write(p1, "/proc/self/setgroups", b"deny\n").unwrap();
        st.proc_write(p1, "/proc/self/uid_map", b"0 501 1\n").unwrap();
        st.proc_write(p1, "/proc/self/gid_map", b"0 20 1\n").unwrap();
        // Second write rejected.
        assert_eq!(st.proc_write(p1, "/proc/self/uid_map", b"0 501 1\n"), Err(-libc::EPERM));
        let status = String::from_utf8(st.proc_read(p1, "/proc/self/status").unwrap()).unwrap();
        assert!(status.contains("Uid:\t0\t0\t0\t0\n"));
        assert!(status.contains("Gid:\t0\t0\t0\t0\n"));
    }

    #[test]
    fn host_exec_gate_cap_drop_non_escalation_and_native_child_cgroup_kill() {
        use crate::host_exec::{HostBindMount, HostExecConfig, HostExecDecision, HostExecPolicy};

        let mut st = ContainerState::new("c-exec".into(), 501, 20);
        let (p1, _) = st
            .register_process(3001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        // Safe default: Denied -> EPERM
        assert_eq!(st.evaluate_host_exec(p1, Some("/usr/bin/true")), Err(-libc::EPERM));

        // Opt-in Sandboxed with bind mount and runtime AF_UNIX socket
        st.set_host_exec_config(HostExecConfig {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            bind_mounts: vec![HostBindMount {
                host_path: "/srv/workspace".into(),
                container_path: "/workspace".into(),
                read_only: false,
                no_exec: false,
            }],
            network_isolated: false,
            allowed_unix_sockets: vec!["/run/user/501/wayland-0".into()],
            allowed_mach_service_prefixes: vec!["org.waycompose.".into()],
            ..Default::default()
        });

        match st.evaluate_host_exec(p1, Some("/usr/bin/true")).unwrap() {
            HostExecDecision::AllowSandboxed { sbpl, .. } => {
                assert!(sbpl.contains("(allow file-read* file-write* (subpath \"/srv/workspace\"))"));
                assert!(sbpl.contains("path-literal \"/run/user/501/wayland-0\""));
                assert!(sbpl.contains("global-name-prefix \"org.waycompose.\""));
            }
            other => panic!("expected AllowSandboxed, got {other:?}"),
        }

        // Unsharing CLONE_NEWNET isolates network in generated SBPL automatically
        let (p_net, _) = st
            .register_process(
                3002,
                Some(p1),
                "netiso".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWNET,
            )
            .unwrap();
        assert!(st.is_process_restricted(p_net).unwrap());
        match st.evaluate_host_exec(p_net, Some("/usr/bin/true")).unwrap() {
            HostExecDecision::AllowSandboxed { sbpl, .. } => {
                assert!(sbpl.contains("(deny network*)"));
                assert!(!sbpl.contains("unix-socket"));
            }
            other => panic!("expected AllowSandboxed, got {other:?}"),
        }

        // Dropping WC_HL_CAP_MACOS_EXEC denies host exec and cannot be regained via CLONE_NEWUSER
        st.drop_host_exec_cap(p_net).unwrap();
        assert_eq!(st.evaluate_host_exec(p_net, Some("/usr/bin/true")), Err(-libc::EPERM));
        st.unshare(p_net, CLONE_NEWUSER).unwrap();
        assert_eq!(st.evaluate_host_exec(p_net, Some("/usr/bin/true")), Err(-libc::EPERM));
        let (p_child, _) = st
            .register_process(
                3003,
                Some(p_net),
                "sub".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        assert_eq!(st.evaluate_host_exec(p_child, Some("/usr/bin/true")), Err(-libc::EPERM));

        // Registering a native Mach-O child places it in the caller's cgroup for cgroup.kill
        st.cgroups.mkdir("/app.slice").unwrap();
        st.cgroups.move_pid(p1, "/app.slice").unwrap();
        let (native_vpid, _) = st
            .register_native_child(p1, 9001, "macos-tool".into(), "/usr/bin/say".into())
            .unwrap();
        assert!(st.procs.get(&native_vpid).unwrap().is_native_child);
        let (_, kill_vpids) = st.cgroups.write_file("/app.slice/cgroup.kill", b"1", p1).unwrap();
        assert!(kill_vpids.contains(&native_vpid));
        assert_eq!(st.resolve_host_pid(native_vpid).unwrap(), 9001);
    }

    #[test]
    fn proc_task_from_non_leader_tracks_live_group() {
        let mut st = ContainerState::new("tasks".into(), 501, 20);
        let mut register = |host, parent, flags| {
            st.register_process(host, parent, "netd".into(), String::new(), vec![], flags)
                .unwrap().0
        };
        let leader = register(101, None, 0);
        let tid = register(101, Some(leader), CLONE_THREAD);
        let other = register(102, Some(leader), 0);
        let unrelated = register(102, Some(other), CLONE_THREAD);
        let sibling = register(101, Some(leader), CLONE_THREAD);
        let tasks = |st: &ContainerState, id| {
            st.proc_readdir(&format!("/proc/{id}/task")).map(|entries| {
                entries.into_iter().map(|e| e.name.parse::<i32>().unwrap()).collect::<Vec<_>>()
            })
        };
        assert_eq!(tasks(&st, tid), Ok(vec![leader, tid, sibling]));
        assert_eq!(tasks(&st, leader), tasks(&st, tid));
        assert!(st.proc_read(other, &format!("/proc/{tid}/comm")).is_ok());
        let status = st.proc_read(other, &format!("/proc/{tid}/task/{sibling}/status")).unwrap();
        let status = String::from_utf8(status).unwrap();
        assert!(status.contains(&format!("Tgid:\t{leader}\nPid:\t{sibling}\n")));
        assert!(status.contains("Threads:\t3\n"));
        assert!(!st.procs.contains_key(&tid));
        st.process_exit(sibling, 0).unwrap();
        assert_eq!(tasks(&st, sibling), Err(-libc::ENOENT));
        assert_eq!(tasks(&st, tid), Ok(vec![leader, tid]));
        st.update_exec(leader, "new".into(), String::new(), vec![]).unwrap();
        assert_eq!(tasks(&st, tid), Err(-libc::ENOENT));
        assert_eq!(tasks(&st, leader), Ok(vec![leader]));
        st.process_exit(other, 0).unwrap();
        assert_eq!(tasks(&st, unrelated), Err(-libc::ENOENT));
    }

    #[test]
    fn proc_readdir_and_pid_files() {
        let mut st = ContainerState::new("cproc".into(), 501, 20);
        let (p1, _) = st
            .register_process(1001, None, "init".into(), "/sbin/init".into(), vec!["/sbin/init".into()], 0)
            .unwrap();
        let (p2, _) = st
            .register_process(1002, Some(p1), "btop".into(), "/usr/bin/btop".into(), vec!["btop".into()], 0)
            .unwrap();

        let root_entries = st.proc_readdir("/proc").unwrap();
        let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
        for required in ["self", "stat", "meminfo", "uptime", "loadavg", "cpuinfo", "cmdline", "mounts", "filesystems", "cgroups", "1", "2"] {
            assert!(names.contains(&required), "missing /proc/{required} in {names:?}");
        }

        let pid_entries = st.proc_readdir(&format!("/proc/{p2}")).unwrap();
        assert!(pid_entries.iter().any(|e| e.name == "stat"));
        assert!(pid_entries.iter().any(|e| e.name == "statm"));
        assert!(pid_entries.iter().any(|e| e.name == "io"));
        assert!(pid_entries.iter().any(|e| e.name == "task" && e.kind == VfsEntryKind::Dir));

        let task_entries = st.proc_readdir(&format!("/proc/{p2}/task")).unwrap();
        assert_eq!(task_entries.len(), 1);
        assert_eq!(task_entries[0].name, p2.to_string());

        assert_eq!(
            String::from_utf8(st.proc_read(p1, &format!("/proc/{p2}/statm")).unwrap()).unwrap(),
            "0 0 0 0 0 0 0\n"
        );
        assert!(
            String::from_utf8(st.proc_read(p1, &format!("/proc/{p2}/io")).unwrap())
                .unwrap()
                .contains("read_bytes:")
        );
        assert!(
            String::from_utf8(st.proc_read(p1, &format!("/proc/{p2}/task/{p2}/stat")).unwrap())
                .unwrap()
                .starts_with(&format!("{p2} (btop)"))
        );
    }

    #[test]
    fn proc_oom_score_adj_persists_and_checks_privilege() {
        let mut st = ContainerState::new("oom".into(), 501, 20);
        let (p1, _) = st
            .register_process(2001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        // Default value is 0.
        assert_eq!(st.proc_read(p1, "/proc/self/oom_score_adj").unwrap(), b"0\n");
        assert_eq!(
            st.proc_read(p1, &format!("/proc/{p1}/oom_score_adj")).unwrap(),
            b"0\n"
        );

        // Privileged process (CAP_SYS_RESOURCE + virtual root) can lower to -1000.
        st.proc_write(p1, "/proc/self/oom_score_adj", b"-1000\n").unwrap();
        assert_eq!(
            st.proc_read(p1, "/proc/self/oom_score_adj").unwrap(),
            b"-1000\n"
        );

        // Invalid values return -EINVAL without mutating state.
        assert_eq!(
            st.proc_write(p1, "/proc/self/oom_score_adj", b"-1001"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.proc_write(p1, "/proc/self/oom_score_adj", b"1001"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.proc_write(p1, "/proc/self/oom_score_adj", b"notanumber"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.proc_read(p1, "/proc/self/oom_score_adj").unwrap(),
            b"-1000\n"
        );

        // Reset to 0, spawn an unprivileged child (non-zero euid, no CAP_SYS_RESOURCE).
        st.proc_write(p1, "/proc/self/oom_score_adj", b"0").unwrap();
        let (p2, _) = st
            .register_process(2002, Some(p1), "ltp".into(), "/bin/ltp".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            p2,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        st.procs.get_mut(&p2).unwrap().caps.effective &= !(1u64 << CAP_SYS_RESOURCE);

        // Unprivileged lowering below oom_score_adj_min (0) returns -EACCES.
        assert_eq!(
            st.proc_write(p2, "/proc/self/oom_score_adj", b"-1000"),
            Err(-libc::EACCES)
        );
        assert_eq!(st.proc_read(p2, "/proc/self/oom_score_adj").unwrap(), b"0\n");

        // Unprivileged raising toward 1000 succeeds and persists.
        st.proc_write(p2, "/proc/self/oom_score_adj", b"500\n").unwrap();
        assert_eq!(
            st.proc_read(p2, &format!("/proc/{p2}/oom_score_adj")).unwrap(),
            b"500\n"
        );
    }

    #[test]
    fn proc_sys_kernel_tainted_returns_zero() {
        let mut st = ContainerState::new("taint".into(), 501, 20);
        let (p1, _) = st
            .register_process(3001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        assert_eq!(st.proc_read(p1, "/proc/sys/kernel/tainted").unwrap(), b"0\n");
        let stat = st.vfs_stat(p1, "/proc/sys/kernel/tainted").unwrap();
        assert_eq!(stat.kind, VfsEntryKind::File);
        assert_eq!(stat.size, 2);
    }
}

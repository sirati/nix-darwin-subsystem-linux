//! Simulated Linux cgroupfs v2 hierarchy for unmodified `systemd` and
//! container workloads running inside Hyper Linux.
//!
//! Tracks cgroup membership, `cgroup.procs`, `cgroup.threads`, `cgroup.events`
//! (`populated` / `frozen`) transitions, `cgroup.subtree_control`,
//! `cgroup.kill`, and `pids.*` / `memory.current`.

use std::collections::{BTreeMap, BTreeSet};

pub const CONTROLLERS: &[&str] = &["cpu", "io", "memory", "pids"];
pub const MAX_CGROUP_DEPTH: usize = 64;
pub const MAX_CGROUP_NODES: usize = 4096;
pub const MAX_CGROUP_NAME_LEN: usize = 255;
pub const MAX_CGROUP_PROCS: usize = 4096;
pub const MAX_CGROUP_THREADS: usize = 12_288;
pub const ROOT_RESERVED_CGROUP_PROCS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VfsEntryKind {
    Dir,
    File,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsDirEntry {
    pub name: String,
    pub ino: u64,
    pub kind: VfsEntryKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsStat {
    pub ino: u64,
    pub kind: VfsEntryKind,
    pub mode: u32,
    pub size: u64,
    pub nlink: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupEventChange {
    pub cgroup_path: String,
    pub populated: bool,
    pub frozen: bool,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CgroupOwnerMeta {
    pub owner_kuid: u32,
    pub owner_kgid: u32,
    pub owner_user_ns: u64,
    pub creator_vpid: Option<i32>,
    pub creator_conn_id: Option<u64>,
    pub delegated: bool,
}

impl CgroupOwnerMeta {
    pub const fn root(initial_user_ns: u64) -> Self {
        Self {
            owner_kuid: 0,
            owner_kgid: 0,
            owner_user_ns: initial_user_ns,
            creator_vpid: None,
            creator_conn_id: None,
            delegated: false,
        }
    }
}

#[derive(Debug)]
struct CgroupNode {
    ino: u64,
    owner: CgroupOwnerMeta,
    children: BTreeMap<String, CgroupNode>,
    procs: BTreeSet<i32>,
    threads: BTreeSet<i32>,
    subtree_control: BTreeSet<String>,
    frozen: bool,
    pids_max: Option<u64>,
    generation: u64,
}

impl CgroupNode {
    fn new(ino: u64, owner: CgroupOwnerMeta) -> Self {
        Self {
            ino,
            owner,
            children: BTreeMap::new(),
            procs: BTreeSet::new(),
            threads: BTreeSet::new(),
            subtree_control: BTreeSet::new(),
            frozen: false,
            pids_max: None,
            generation: 1,
        }
    }

    fn is_populated(&self) -> bool {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            if !node.procs.is_empty() || !node.threads.is_empty() {
                return true;
            }
            stack.extend(node.children.values());
        }
        false
    }

    fn descendant_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack: Vec<&CgroupNode> = self.children.values().collect();
        while let Some(node) = stack.pop() {
            count += 1;
            stack.extend(node.children.values());
        }
        count
    }

    fn total_procs(&self) -> usize {
        let mut stack = vec![self];
        let mut thread_ids = BTreeSet::new();
        let mut proc_only_candidates = Vec::new();
        while let Some(node) = stack.pop() {
            thread_ids.extend(node.threads.iter().copied());
            for &p in &node.procs {
                if !node.threads.contains(&p) {
                    proc_only_candidates.push(p);
                }
            }
            stack.extend(node.children.values());
        }
        let mut total = thread_ids.len();
        for p in proc_only_candidates {
            if thread_ids.insert(p) {
                total += 1;
            }
        }
        total
    }

    fn collect_procs(&self, out: &mut BTreeSet<i32>) {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            out.extend(node.procs.iter().copied());
            stack.extend(node.children.values());
        }
    }
}

impl Drop for CgroupNode {
    fn drop(&mut self) {
        let mut stack: Vec<CgroupNode> = std::mem::take(&mut self.children)
            .into_values()
            .collect();
        while let Some(mut node) = stack.pop() {
            stack.extend(std::mem::take(&mut node.children).into_values());
        }
    }
}

#[derive(Debug)]
pub struct CgroupTree {
    root: CgroupNode,
    next_ino: u64,
    node_count: usize,
    pid_to_path: BTreeMap<i32, String>,
    tid_to_path: BTreeMap<i32, String>,
}

impl Default for CgroupTree {
    fn default() -> Self {
        Self::new()
    }
}

impl CgroupTree {
    pub fn new() -> Self {
        Self {
            root: CgroupNode::new(1, CgroupOwnerMeta::root(0)),
            next_ino: 2,
            node_count: 1,
            pid_to_path: BTreeMap::new(),
            tid_to_path: BTreeMap::new(),
        }
    }

    pub fn set_root_user_ns(&mut self, initial_user_ns: u64) {
        self.root.owner.owner_user_ns = initial_user_ns;
    }

    pub fn node_owner(&self, rel_path: &str) -> Option<CgroupOwnerMeta> {
        let norm = Self::normalize(rel_path).ok()?;
        self.node(&norm).map(|n| n.owner)
    }

    pub fn is_path_within_subtree(path: &str, ancestor: &str) -> bool {
        if ancestor == "/" {
            return path.starts_with('/');
        }
        path == ancestor
            || path
                .strip_prefix(ancestor)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    /// Normalize a path relative to the cgroup2 root (e.g. `""` or `"/"` -> `"/"`,
    /// `"/system.slice/foo.service/"` -> `"/system.slice/foo.service"`).
    pub fn normalize(path: &str) -> Result<String, i32> {
        let mut parts: Vec<&str> = Vec::new();
        for seg in path.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                parts.pop();
                continue;
            }
            if seg.contains('\0') {
                return Err(-libc::EINVAL);
            }
            if seg.len() > MAX_CGROUP_NAME_LEN {
                return Err(-libc::ENAMETOOLONG);
            }
            parts.push(seg);
        }
        if parts.is_empty() {
            Ok("/".to_string())
        } else {
            Ok(format!("/{}", parts.join("/")))
        }
    }

    fn split_components(norm: &str) -> Vec<&str> {
        norm.split('/').filter(|s| !s.is_empty()).collect()
    }

    fn node(&self, norm: &str) -> Option<&CgroupNode> {
        let mut cur = &self.root;
        for seg in Self::split_components(norm) {
            cur = cur.children.get(seg)?;
        }
        Some(cur)
    }

    fn node_mut(&mut self, norm: &str) -> Option<&mut CgroupNode> {
        let mut cur = &mut self.root;
        for seg in Self::split_components(norm) {
            cur = cur.children.get_mut(seg)?;
        }
        Some(cur)
    }

    fn ancestor_paths(norm: &str) -> Vec<String> {
        let comps = Self::split_components(norm);
        let mut paths = Vec::with_capacity(comps.len() + 1);
        paths.push("/".to_string());
        let mut acc = String::new();
        for c in comps {
            acc.push('/');
            acc.push_str(c);
            paths.push(acc.clone());
        }
        paths
    }

    fn snapshot_populated(&self, paths: &[String]) -> Vec<(String, bool)> {
        paths
            .iter()
            .filter_map(|p| self.node(p).map(|n| (p.clone(), n.is_populated())))
            .collect()
    }

    fn diff_populated(&mut self, before: &[(String, bool)]) -> Vec<CgroupEventChange> {
        let mut changes = Vec::new();
        for (p, was_pop) in before {
            if let Some(node) = self.node_mut(p) {
                let now_pop = node.is_populated();
                if now_pop != *was_pop {
                    node.generation += 1;
                    changes.push(CgroupEventChange {
                        cgroup_path: p.clone(),
                        populated: now_pop,
                        frozen: node.frozen,
                        generation: node.generation,
                    });
                }
            }
        }
        changes
    }

    pub fn mkdir(&mut self, rel_path: &str) -> Result<u64, i32> {
        let default_owner = self.root.owner;
        self.mkdir_with_owner(rel_path, default_owner)
    }

    pub fn mkdir_with_owner(
        &mut self,
        rel_path: &str,
        owner: CgroupOwnerMeta,
    ) -> Result<u64, i32> {
        let norm = Self::normalize(rel_path)?;
        if norm == "/" {
            return Err(-libc::EEXIST);
        }
        let comps = Self::split_components(&norm);
        if comps.len() > MAX_CGROUP_DEPTH {
            return Err(-libc::ENAMETOOLONG);
        }
        let name = comps[comps.len() - 1];
        if Self::is_control_file(name) {
            return Err(-libc::EEXIST);
        }
        let parent_path = if comps.len() == 1 {
            "/".to_string()
        } else {
            format!("/{}", comps[..comps.len() - 1].join("/"))
        };
        let parent = self.node(&parent_path).ok_or(-libc::ENOENT)?;
        if parent.children.contains_key(name) {
            return Err(-libc::EEXIST);
        }
        if self.node_count >= MAX_CGROUP_NODES {
            return Err(-libc::ENOSPC);
        }
        let ino = self.alloc_ino();
        let parent = self.node_mut(&parent_path).ok_or(-libc::ENOENT)?;
        parent
            .children
            .insert(name.to_string(), CgroupNode::new(ino, owner));
        self.node_count += 1;
        Ok(ino)
    }

    pub fn rmdir(&mut self, rel_path: &str) -> Result<(), i32> {
        let norm = Self::normalize(rel_path)?;
        if norm == "/" {
            return Err(-libc::EBUSY);
        }
        let comps = Self::split_components(&norm);
        let name = comps[comps.len() - 1];
        let parent_path = if comps.len() == 1 {
            "/".to_string()
        } else {
            format!("/{}", comps[..comps.len() - 1].join("/"))
        };
        let parent = self.node_mut(&parent_path).ok_or(-libc::ENOENT)?;
        let child = parent.children.get(name).ok_or(-libc::ENOENT)?;
        if !child.procs.is_empty() || !child.threads.is_empty() || !child.children.is_empty() {
            return Err(-libc::EBUSY);
        }
        parent.children.remove(name);
        self.node_count = self.node_count.saturating_sub(1);
        Ok(())
    }

    pub fn cgroup_of_pid(&self, pid: i32) -> &str {
        self.pid_to_path.get(&pid).map_or("/", String::as_str)
    }

    pub fn subtree_procs(&self, rel_path: &str) -> Result<Vec<i32>, i32> {
        let norm = Self::normalize(rel_path)?;
        let node = self.node(&norm).ok_or(-libc::ENOENT)?;
        let mut pids = BTreeSet::new();
        node.collect_procs(&mut pids);
        Ok(pids.into_iter().collect())
    }

    /// Compute `(nr_descendants, populated, total_procs, frozen)` for the
    /// subtree rooted at `rel_path`, counting only descendant directories
    /// matching `dir_visible(dir_path)` and distinct PIDs/TIDs matching
    /// `pid_visible(pid)`.
    pub fn filtered_subtree_metrics(
        &self,
        rel_path: &str,
        mut dir_visible: impl FnMut(&str) -> bool,
        mut pid_visible: impl FnMut(i32) -> bool,
    ) -> Result<(usize, bool, usize, bool), i32> {
        let norm = Self::normalize(rel_path)?;
        let root = self.node(&norm).ok_or(-libc::ENOENT)?;
        let frozen = root.frozen;
        let mut nr_descendants = 0usize;
        let mut visible_ids = BTreeSet::new();
        let mut stack: Vec<(String, &CgroupNode, bool)> = vec![(norm, root, true)];
        while let Some((path, node, is_root)) = stack.pop() {
            if !is_root {
                if !dir_visible(&path) {
                    continue;
                }
                nr_descendants += 1;
            }
            for &t in &node.threads {
                if pid_visible(t) {
                    visible_ids.insert(t);
                }
            }
            for &p in &node.procs {
                if pid_visible(p) {
                    visible_ids.insert(p);
                }
            }
            for (name, child) in &node.children {
                let child_path = if path == "/" {
                    format!("/{name}")
                } else {
                    format!("{path}/{name}")
                };
                stack.push((child_path, child, false));
            }
        }
        Ok((nr_descendants, !visible_ids.is_empty(), visible_ids.len(), frozen))
    }

    /// Add or move a process into `rel_path`. Returns any `cgroup.events`
    /// `populated` transitions caused by the move.
    pub fn move_pid(
        &mut self,
        pid: i32,
        rel_path: &str,
    ) -> Result<Vec<CgroupEventChange>, i32> {
        self.move_pid_with_privilege(pid, rel_path, true)
    }

    /// Add or move a process into `rel_path`, enforcing `ROOT_RESERVED_CGROUP_PROCS`
    /// headroom for unprivileged callers and enforcing `pids.max` across EVERY
    /// newly entered ancestor in the cgroup hierarchy.
    pub fn move_pid_with_privilege(
        &mut self,
        pid: i32,
        rel_path: &str,
        is_privileged: bool,
    ) -> Result<Vec<CgroupEventChange>, i32> {
        let target = Self::normalize(rel_path)?;
        if self.node(&target).is_none() {
            return Err(-libc::ENOENT);
        }
        let old_path = self.pid_to_path.get(&pid).cloned();
        if old_path.as_deref() == Some(target.as_str()) {
            return Ok(Vec::new());
        }
        let proc_cap = if is_privileged {
            MAX_CGROUP_PROCS
        } else {
            MAX_CGROUP_PROCS.saturating_sub(ROOT_RESERVED_CGROUP_PROCS)
        };
        if old_path.is_none() && self.pid_to_path.len() >= proc_cap {
            return Err(-libc::ENOSPC);
        }

        let target_ancestors = Self::ancestor_paths(&target);
        let old_ancestors = old_path
            .as_deref()
            .map(Self::ancestor_paths)
            .unwrap_or_default();

        // Enforce pids.max on every target ancestor (including `target` itself)
        // that this PID is newly entering (not already counted in `old_ancestors`).
        for anc in &target_ancestors {
            if old_ancestors.contains(anc) {
                continue;
            }
            if let Some(node) = self.node(anc)
                && let Some(max) = node.pids_max
                && (node.total_procs() as u64) >= max
            {
                return Err(-libc::EAGAIN);
            }
        }

        let old_tid_path = self.tid_to_path.get(&pid).cloned();
        let mut affected = target_ancestors;
        for p in old_ancestors {
            if !affected.contains(&p) {
                affected.push(p);
            }
        }
        if let Some(ref tid_old) = old_tid_path {
            for p in Self::ancestor_paths(tid_old) {
                if !affected.contains(&p) {
                    affected.push(p);
                }
            }
        }
        let before = self.snapshot_populated(&affected);

        if let Some(ref old) = old_path
            && let Some(old_node) = self.node_mut(old)
        {
            old_node.procs.remove(&pid);
            old_node.threads.remove(&pid);
        }
        if let Some(ref tid_old) = old_tid_path
            && old_path.as_deref() != Some(tid_old.as_str())
            && let Some(old_node) = self.node_mut(tid_old)
        {
            old_node.threads.remove(&pid);
        }
        if let Some(dst_node) = self.node_mut(&target) {
            dst_node.procs.insert(pid);
            dst_node.threads.insert(pid);
        }
        self.pid_to_path.insert(pid, target.clone());
        self.tid_to_path.insert(pid, target);

        Ok(self.diff_populated(&before))
    }

    /// Atomically move thread-group leader `tgid` and all its live non-leader
    /// sibling threads (`sibling_tids`) into `rel_path` (Linux cgroup v2
    /// `cgroup.procs` semantics). Enforces `MAX_CGROUP_PROCS`,
    /// `MAX_CGROUP_THREADS`, and hierarchical ancestor `pids.max` for the FULL
    /// thread group BEFORE mutating any state.
    pub fn move_thread_group_with_privilege(
        &mut self,
        tgid: i32,
        sibling_tids: &[i32],
        rel_path: &str,
        is_privileged: bool,
    ) -> Result<Vec<CgroupEventChange>, i32> {
        let target = Self::normalize(rel_path)?;
        if self.node(&target).is_none() {
            return Err(-libc::ENOENT);
        }
        let mut siblings = BTreeSet::new();
        for &tid in sibling_tids {
            if tid > 0 && tid != tgid {
                siblings.insert(tid);
            }
        }

        let proc_cap = if is_privileged {
            MAX_CGROUP_PROCS
        } else {
            MAX_CGROUP_PROCS.saturating_sub(ROOT_RESERVED_CGROUP_PROCS)
        };
        if !self.pid_to_path.contains_key(&tgid) && self.pid_to_path.len() >= proc_cap {
            return Err(-libc::ENOSPC);
        }
        let tid_cap = if is_privileged {
            MAX_CGROUP_THREADS
        } else {
            MAX_CGROUP_THREADS.saturating_sub(ROOT_RESERVED_CGROUP_PROCS)
        };
        let new_tids = usize::from(!self.tid_to_path.contains_key(&tgid))
            + siblings
                .iter()
                .filter(|tid| !self.tid_to_path.contains_key(tid))
                .count();
        if self.tid_to_path.len().saturating_add(new_tids) > tid_cap {
            return Err(-libc::ENOSPC);
        }

        let target_ancestors = Self::ancestor_paths(&target);
        // Check hierarchical pids.max on every target ancestor for the full
        // count of thread-group members (leader + siblings) newly entering it.
        for anc in &target_ancestors {
            let Some(node) = self.node(anc) else {
                continue;
            };
            let Some(max) = node.pids_max else {
                continue;
            };
            let mut entering = 0u64;
            let leader_already_in = self
                .pid_to_path
                .get(&tgid)
                .is_some_and(|p| Self::is_path_within_subtree(p, anc))
                || self
                    .tid_to_path
                    .get(&tgid)
                    .is_some_and(|p| Self::is_path_within_subtree(p, anc));
            if !leader_already_in {
                entering += 1;
            }
            for &sib in &siblings {
                let sib_already_in = self
                    .tid_to_path
                    .get(&sib)
                    .is_some_and(|p| Self::is_path_within_subtree(p, anc))
                    || self
                        .pid_to_path
                        .get(&sib)
                        .is_some_and(|p| Self::is_path_within_subtree(p, anc));
                if !sib_already_in {
                    entering += 1;
                }
            }
            if entering > 0 && (node.total_procs() as u64).saturating_add(entering) > max {
                return Err(-libc::EAGAIN);
            }
        }

        let mut affected = target_ancestors;
        let mut add_ancestors = |path: &str| {
            for p in Self::ancestor_paths(path) {
                if !affected.contains(&p) {
                    affected.push(p);
                }
            }
        };
        if let Some(p) = self.pid_to_path.get(&tgid).cloned() {
            add_ancestors(&p);
        }
        if let Some(p) = self.tid_to_path.get(&tgid).cloned() {
            add_ancestors(&p);
        }
        for &sib in &siblings {
            if let Some(p) = self.tid_to_path.get(&sib).cloned() {
                add_ancestors(&p);
            }
            if let Some(p) = self.pid_to_path.get(&sib).cloned() {
                add_ancestors(&p);
            }
        }
        let before = self.snapshot_populated(&affected);

        // Move leader into target (both procs and threads).
        let old_leader_pid = self.pid_to_path.get(&tgid).cloned();
        let old_leader_tid = self.tid_to_path.get(&tgid).cloned();
        if let Some(ref old) = old_leader_pid
            && let Some(old_node) = self.node_mut(old)
        {
            old_node.procs.remove(&tgid);
            old_node.threads.remove(&tgid);
        }
        if let Some(ref tid_old) = old_leader_tid
            && old_leader_pid.as_deref() != Some(tid_old.as_str())
            && let Some(old_node) = self.node_mut(tid_old)
        {
            old_node.threads.remove(&tgid);
        }
        if let Some(dst_node) = self.node_mut(&target) {
            dst_node.procs.insert(tgid);
            dst_node.threads.insert(tgid);
        }
        self.pid_to_path.insert(tgid, target.clone());
        self.tid_to_path.insert(tgid, target.clone());

        // Move all sibling threads into target (threads only; also scrub any
        // stale pid_to_path/node.procs entry as defense-in-depth).
        for sib in siblings {
            if let Some(stale_pid) = self.pid_to_path.remove(&sib)
                && let Some(old_node) = self.node_mut(&stale_pid)
            {
                old_node.procs.remove(&sib);
                old_node.threads.remove(&sib);
            }
            if let Some(old_tid) = self.tid_to_path.get(&sib).cloned()
                && let Some(old_node) = self.node_mut(&old_tid)
            {
                old_node.threads.remove(&sib);
            }
            if let Some(dst_node) = self.node_mut(&target) {
                dst_node.threads.insert(sib);
            }
            self.tid_to_path.insert(sib, target.clone());
        }

        Ok(self.diff_populated(&before))
    }

    /// Add or move a thread into `rel_path`, enforcing `ROOT_RESERVED_CGROUP_PROCS`
    /// headroom for unprivileged callers and enforcing `pids.max` across every
    /// newly entered ancestor in the cgroup hierarchy.
    pub fn move_thread_with_privilege(
        &mut self,
        tid: i32,
        rel_path: &str,
        is_privileged: bool,
    ) -> Result<Vec<CgroupEventChange>, i32> {
        let target = Self::normalize(rel_path)?;
        if self.node(&target).is_none() {
            return Err(-libc::ENOENT);
        }
        let old_path = self.tid_to_path.get(&tid).cloned();
        if old_path.as_deref() == Some(target.as_str()) {
            return Ok(Vec::new());
        }
        let tid_cap = if is_privileged {
            MAX_CGROUP_THREADS
        } else {
            MAX_CGROUP_THREADS.saturating_sub(ROOT_RESERVED_CGROUP_PROCS)
        };
        if old_path.is_none() && self.tid_to_path.len() >= tid_cap {
            return Err(-libc::ENOSPC);
        }

        let target_ancestors = Self::ancestor_paths(&target);
        let old_ancestors = old_path
            .as_deref()
            .map(Self::ancestor_paths)
            .unwrap_or_default();

        for anc in &target_ancestors {
            if old_ancestors.contains(anc) {
                continue;
            }
            if let Some(node) = self.node(anc)
                && let Some(max) = node.pids_max
                && (node.total_procs() as u64) >= max
            {
                return Err(-libc::EAGAIN);
            }
        }

        let mut affected = target_ancestors;
        for p in old_ancestors {
            if !affected.contains(&p) {
                affected.push(p);
            }
        }
        let before = self.snapshot_populated(&affected);

        if let Some(ref old) = old_path
            && let Some(old_node) = self.node_mut(old)
        {
            old_node.threads.remove(&tid);
        }
        if let Some(dst_node) = self.node_mut(&target) {
            dst_node.threads.insert(tid);
        }
        self.tid_to_path.insert(tid, target);

        Ok(self.diff_populated(&before))
    }

    pub fn remove_thread(&mut self, tid: i32) -> Vec<CgroupEventChange> {
        // Scrub both `tid_to_path`/`node.threads` and any stale
        // `pid_to_path`/`node.procs` entry so exiting a thread can never leave
        // a zombie TID behind.
        self.remove_pid(tid)
    }

    pub fn register_fork(
        &mut self,
        parent_pid: i32,
        child_pid: i32,
    ) -> Result<Vec<CgroupEventChange>, i32> {
        let path = self.cgroup_of_pid(parent_pid).to_string();
        self.move_pid(child_pid, &path)
    }

    pub fn remove_pid(&mut self, pid: i32) -> Vec<CgroupEventChange> {
        let old = self.pid_to_path.remove(&pid);
        let old_tid = self.tid_to_path.remove(&pid);
        if old.is_none() && old_tid.is_none() {
            return Vec::new();
        }
        let mut affected = Vec::new();
        if let Some(ref p) = old {
            affected.extend(Self::ancestor_paths(p));
        }
        if let Some(ref tp) = old_tid {
            for a in Self::ancestor_paths(tp) {
                if !affected.contains(&a) {
                    affected.push(a);
                }
            }
        }
        let before = self.snapshot_populated(&affected);
        if let Some(ref p) = old
            && let Some(node) = self.node_mut(p)
        {
            node.procs.remove(&pid);
            node.threads.remove(&pid);
        }
        if let Some(ref tp) = old_tid
            && old.as_deref() != Some(tp.as_str())
            && let Some(node) = self.node_mut(tp)
        {
            node.threads.remove(&pid);
        }
        self.diff_populated(&before)
    }

    fn is_control_file(name: &str) -> bool {
        matches!(
            name,
            "cgroup.procs"
                | "cgroup.threads"
                | "cgroup.events"
                | "cgroup.controllers"
                | "cgroup.subtree_control"
                | "cgroup.type"
                | "cgroup.stat"
                | "cgroup.kill"
                | "cgroup.freeze"
                | "cgroup.max.depth"
                | "cgroup.max.descendants"
                | "pids.current"
                | "pids.max"
                | "memory.current"
                | "memory.max"
                | "memory.high"
                | "memory.low"
                | "memory.min"
                | "memory.oom.group"
                | "cpu.weight"
                | "cpu.max"
                | "cpu.stat"
                | "io.weight"
        )
    }

    fn control_file_ino(dir_ino: u64, name: &str) -> u64 {
        let slot: u64 = match name {
            "cgroup.procs" => 1,
            "cgroup.threads" => 2,
            "cgroup.events" => 3,
            "cgroup.controllers" => 4,
            "cgroup.subtree_control" => 5,
            "cgroup.type" => 6,
            "cgroup.stat" => 7,
            "cgroup.kill" => 8,
            "cgroup.freeze" => 9,
            "pids.current" => 10,
            "pids.max" => 11,
            "memory.current" => 12,
            "cgroup.max.depth" => 13,
            "cgroup.max.descendants" => 14,
            "memory.max" => 16,
            "memory.high" => 17,
            "memory.low" => 18,
            "memory.min" => 19,
            "memory.oom.group" => 20,
            "cpu.weight" => 21,
            "cpu.max" => 22,
            "io.weight" => 23,
            "cpu.stat" => 24,
            _ => 15,
        };
        (dir_ino << 8) | slot
    }

    fn split_parent_file(norm: &str) -> Option<(String, &str)> {
        if norm == "/" {
            return None;
        }
        let idx = norm.rfind('/')?;
        let parent = if idx == 0 {
            "/".to_string()
        } else {
            norm[..idx].to_string()
        };
        let file = &norm[idx + 1..];
        Some((parent, file))
    }

    pub fn stat(&self, rel_path: &str) -> Result<VfsStat, i32> {
        let norm = Self::normalize(rel_path)?;
        if let Some(node) = self.node(&norm) {
            return Ok(VfsStat {
                ino: node.ino,
                kind: VfsEntryKind::Dir,
                mode: 0o040_755,
                size: 0,
                nlink: 2 + node.children.len() as u64,
            });
        }
        if let Some((parent_path, file)) = Self::split_parent_file(&norm)
            && Self::is_control_file(file)
            && let Some(parent) = self.node(&parent_path)
        {
            let content = self.read_control_file(parent, &parent_path, file)?;
            let mode = match file {
                "cgroup.controllers" | "cgroup.events" | "cgroup.stat" | "pids.current"
                | "memory.current" | "cpu.stat" => 0o100_444,
                "cgroup.kill" => 0o100_200,
                _ => 0o100_644,
            };
            return Ok(VfsStat {
                ino: Self::control_file_ino(parent.ino, file),
                kind: VfsEntryKind::File,
                mode,
                size: content.len() as u64,
                nlink: 1,
            });
        }
        Err(-libc::ENOENT)
    }

    pub fn readdir(&self, rel_path: &str) -> Result<Vec<VfsDirEntry>, i32> {
        let norm = Self::normalize(rel_path)?;
        let node = self.node(&norm).ok_or(-libc::ENOENT)?;
        let mut entries = Vec::new();
        for &name in &[
            "cgroup.procs",
            "cgroup.threads",
            "cgroup.events",
            "cgroup.controllers",
            "cgroup.subtree_control",
            "cgroup.type",
            "cgroup.stat",
            "cgroup.kill",
            "cgroup.freeze",
            "pids.current",
            "pids.max",
            "memory.current",
            "cpu.stat",
        ] {
            if norm == "/" && (name == "cgroup.events" || name == "cgroup.freeze" || name == "cgroup.type") {
                continue;
            }
            entries.push(VfsDirEntry {
                name: name.to_string(),
                ino: Self::control_file_ino(node.ino, name),
                kind: VfsEntryKind::File,
            });
        }
        for (name, child) in &node.children {
            entries.push(VfsDirEntry {
                name: name.clone(),
                ino: child.ino,
                kind: VfsEntryKind::Dir,
            });
        }
        Ok(entries)
    }

    fn read_control_file(
        &self,
        node: &CgroupNode,
        norm_dir: &str,
        file: &str,
    ) -> Result<Vec<u8>, i32> {
        let text = match file {
            "cgroup.procs" => {
                let mut s = String::new();
                for pid in &node.procs {
                    s.push_str(&format!("{pid}\n"));
                }
                s
            }
            "cgroup.threads" => {
                let mut s = String::new();
                for tid in &node.threads {
                    s.push_str(&format!("{tid}\n"));
                }
                s
            }
            "cgroup.events" => {
                if norm_dir == "/" {
                    return Err(-libc::ENOENT);
                }
                let pop = u8::from(node.is_populated());
                let frz = u8::from(node.frozen);
                format!("populated {pop}\nfrozen {frz}\n")
            }
            "cgroup.controllers" => format!("{}\n", CONTROLLERS.join(" ")),
            "cgroup.subtree_control" => {
                if node.subtree_control.is_empty() {
                    String::new()
                } else {
                    let list: Vec<&str> = node.subtree_control.iter().map(String::as_str).collect();
                    format!("{}\n", list.join(" "))
                }
            }
            "cgroup.type" => {
                if norm_dir == "/" {
                    return Err(-libc::ENOENT);
                }
                "domain\n".to_string()
            }
            "cgroup.stat" => {
                format!(
                    "nr_descendants {}\nnr_dying_descendants 0\n",
                    node.descendant_count()
                )
            }
            "cgroup.freeze" => {
                if norm_dir == "/" {
                    return Err(-libc::ENOENT);
                }
                format!("{}\n", u8::from(node.frozen))
            }
            "cgroup.kill" => return Err(-libc::EACCES),
            "pids.current" => format!("{}\n", node.total_procs()),
            "pids.max" => match node.pids_max {
                Some(v) => format!("{v}\n"),
                None => "max\n".to_string(),
            },
            "memory.current" => "0\n".to_string(),
            "cgroup.max.depth" | "cgroup.max.descendants" | "memory.max" | "memory.high" => {
                "max\n".to_string()
            }
            "memory.low" | "memory.min" | "memory.oom.group" => "0\n".to_string(),
            "cpu.weight" => "100\n".to_string(),
            "cpu.max" => "max 100000\n".to_string(),
            "cpu.stat" => "usage_usec 0\nuser_usec 0\nsystem_usec 0\n".to_string(),
            "io.weight" => "default 100\n".to_string(),
            _ => return Err(-libc::ENOENT),
        };
        Ok(text.into_bytes())
    }

    pub fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, i32> {
        let norm = Self::normalize(rel_path)?;
        let (parent_path, file) = Self::split_parent_file(&norm).ok_or(-libc::EISDIR)?;
        let parent = self.node(&parent_path).ok_or(-libc::ENOENT)?;
        self.read_control_file(parent, &parent_path, file)
    }

    /// Write a cgroupfs v2 control file. Returns `(event_changes, pids_to_kill)`.
    pub fn write_file(
        &mut self,
        rel_path: &str,
        data: &[u8],
        caller_pid: i32,
    ) -> Result<(Vec<CgroupEventChange>, Vec<i32>), i32> {
        self.write_file_with_privilege(rel_path, data, caller_pid, true)
    }

    /// Write a cgroupfs v2 control file with caller privilege context so
    /// unprivileged callers cannot exhaust `ROOT_RESERVED_CGROUP_PROCS`.
    pub fn write_file_with_privilege(
        &mut self,
        rel_path: &str,
        data: &[u8],
        caller_pid: i32,
        is_privileged: bool,
    ) -> Result<(Vec<CgroupEventChange>, Vec<i32>), i32> {
        let norm = Self::normalize(rel_path)?;
        let (parent_path, file) = Self::split_parent_file(&norm).ok_or(-libc::EISDIR)?;
        if self.node(&parent_path).is_none() {
            return Err(-libc::ENOENT);
        }
        let text = std::str::from_utf8(data).map_err(|_| -libc::EINVAL)?.trim();

        match file {
            "cgroup.procs" => {
                let raw: i32 = text.parse().map_err(|_| -libc::EINVAL)?;
                let pid = if raw == 0 { caller_pid } else { raw };
                if pid <= 0 {
                    return Err(-libc::EINVAL);
                }
                let changes = self.move_pid_with_privilege(pid, &parent_path, is_privileged)?;
                Ok((changes, Vec::new()))
            }
            "cgroup.threads" => {
                let raw: i32 = text.parse().map_err(|_| -libc::EINVAL)?;
                let tid = if raw == 0 { caller_pid } else { raw };
                if tid <= 0 {
                    return Err(-libc::EINVAL);
                }
                let changes = self.move_thread_with_privilege(tid, &parent_path, is_privileged)?;
                Ok((changes, Vec::new()))
            }
            "cgroup.subtree_control" => {
                let mut adds = Vec::new();
                let mut dels = Vec::new();
                for tok in text.split_whitespace() {
                    let (is_add, name) = if let Some(rest) = tok.strip_prefix('+') {
                        (true, rest)
                    } else if let Some(rest) = tok.strip_prefix('-') {
                        (false, rest)
                    } else {
                        return Err(-libc::EINVAL);
                    };
                    if !CONTROLLERS.contains(&name) {
                        return Err(-libc::ENOENT);
                    }
                    if is_add {
                        adds.push(name.to_string());
                    } else {
                        dels.push(name.to_string());
                    }
                }
                let node = self.node_mut(&parent_path).ok_or(-libc::ENOENT)?;
                for a in adds {
                    node.subtree_control.insert(a);
                }
                for d in dels {
                    node.subtree_control.remove(&d);
                }
                Ok((Vec::new(), Vec::new()))
            }
            "cgroup.freeze" => {
                if parent_path == "/" {
                    return Err(-libc::ENOENT);
                }
                let freeze = match text {
                    "0" => false,
                    "1" => true,
                    _ => return Err(-libc::EINVAL),
                };
                let node = self.node_mut(&parent_path).ok_or(-libc::ENOENT)?;
                let mut changes = Vec::new();
                if node.frozen != freeze {
                    node.frozen = freeze;
                    node.generation += 1;
                    changes.push(CgroupEventChange {
                        cgroup_path: parent_path,
                        populated: node.is_populated(),
                        frozen: freeze,
                        generation: node.generation,
                    });
                }
                Ok((changes, Vec::new()))
            }
            "cgroup.kill" => {
                if text != "1" {
                    return Err(-libc::EINVAL);
                }
                let node = self.node(&parent_path).ok_or(-libc::ENOENT)?;
                let mut pids = BTreeSet::new();
                node.collect_procs(&mut pids);
                Ok((Vec::new(), pids.into_iter().collect()))
            }
            "pids.max" => {
                let val = if text == "max" {
                    None
                } else {
                    Some(text.parse::<u64>().map_err(|_| -libc::EINVAL)?)
                };
                let node = self.node_mut(&parent_path).ok_or(-libc::ENOENT)?;
                node.pids_max = val;
                Ok((Vec::new(), Vec::new()))
            }
            "cgroup.type" => match text {
                "domain" | "threaded" => Ok((Vec::new(), Vec::new())),
                _ => Err(-libc::EINVAL),
            },
            "cgroup.max.depth" | "cgroup.max.descendants" | "memory.max" | "memory.high"
            | "memory.low" | "memory.min" => {
                if text == "max" || text.parse::<u64>().is_ok() {
                    Ok((Vec::new(), Vec::new()))
                } else {
                    Err(-libc::EINVAL)
                }
            }
            "memory.oom.group" => match text {
                "0" | "1" => Ok((Vec::new(), Vec::new())),
                _ => Err(-libc::EINVAL),
            },
            "cpu.weight" => {
                let w: u64 = text.parse().map_err(|_| -libc::EINVAL)?;
                if (1..=10_000).contains(&w) {
                    Ok((Vec::new(), Vec::new()))
                } else {
                    Err(-libc::EINVAL)
                }
            }
            "cpu.max" => {
                let parts: Vec<&str> = text.split_whitespace().collect();
                if parts.is_empty() || parts.len() > 2 {
                    return Err(-libc::EINVAL);
                }
                if parts[0] != "max" {
                    let quota: u64 = parts[0].parse().map_err(|_| -libc::EINVAL)?;
                    if quota == 0 {
                        return Err(-libc::EINVAL);
                    }
                }
                if let Some(period_str) = parts.get(1) {
                    let period: u64 = period_str.parse().map_err(|_| -libc::EINVAL)?;
                    if !(1..=10_000_000).contains(&period) {
                        return Err(-libc::EINVAL);
                    }
                }
                Ok((Vec::new(), Vec::new()))
            }
            "io.weight" => {
                let parts: Vec<&str> = text.split_whitespace().collect();
                match parts.as_slice() {
                    [w_str] => {
                        let w: u64 = w_str.parse().map_err(|_| -libc::EINVAL)?;
                        if (1..=10_000).contains(&w) {
                            Ok((Vec::new(), Vec::new()))
                        } else {
                            Err(-libc::EINVAL)
                        }
                    }
                    ["default", w_str] => {
                        let w: u64 = w_str.parse().map_err(|_| -libc::EINVAL)?;
                        if (1..=10_000).contains(&w) {
                            Ok((Vec::new(), Vec::new()))
                        } else {
                            Err(-libc::EINVAL)
                        }
                    }
                    [dev, w_str] => {
                        let Some((maj, min)) = dev.split_once(':') else {
                            return Err(-libc::EINVAL);
                        };
                        maj.parse::<u32>().map_err(|_| -libc::EINVAL)?;
                        min.parse::<u32>().map_err(|_| -libc::EINVAL)?;
                        if *w_str == "default" {
                            Ok((Vec::new(), Vec::new()))
                        } else {
                            let w: u64 = w_str.parse().map_err(|_| -libc::EINVAL)?;
                            if (1..=10_000).contains(&w) {
                                Ok((Vec::new(), Vec::new()))
                            } else {
                                Err(-libc::EINVAL)
                            }
                        }
                    }
                    _ => Err(-libc::EINVAL),
                }
            }
            "cgroup.events" | "cgroup.controllers" | "cgroup.stat" | "pids.current"
            | "memory.current" | "cpu.stat" => Err(-libc::EACCES),
            _ => Err(-libc::ENOENT),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_service_cgroup_lifecycle_and_populated_events() {
        let mut cg = CgroupTree::new();
        cg.mkdir("/init.scope").unwrap();
        cg.mkdir("/system.slice").unwrap();
        cg.mkdir("/system.slice/kwin.service").unwrap();

        // PID 1 (systemd) moves into /init.scope.
        let ev1 = cg.move_pid(1, "/init.scope").unwrap();
        assert!(ev1.iter().any(|e| e.cgroup_path == "/init.scope" && e.populated));

        // Service PID 10 starts in /system.slice/kwin.service.
        let ev2 = cg.move_pid(10, "/system.slice/kwin.service").unwrap();
        assert!(ev2
            .iter()
            .any(|e| e.cgroup_path == "/system.slice/kwin.service" && e.populated));
        assert!(ev2
            .iter()
            .any(|e| e.cgroup_path == "/system.slice" && e.populated));
        assert_eq!(
            String::from_utf8(cg.read_file("/system.slice/kwin.service/cgroup.events").unwrap())
                .unwrap(),
            "populated 1\nfrozen 0\n"
        );

        // Non-empty cgroup cannot be removed.
        assert_eq!(cg.rmdir("/system.slice/kwin.service"), Err(-libc::EBUSY));

        // Forked worker inherits cgroup; exit of parent keeps it populated.
        let ev3 = cg.register_fork(10, 11).unwrap();
        assert!(ev3.is_empty());
        let ev4 = cg.remove_pid(10);
        assert!(ev4.is_empty());

        // Last process exits: populated drops to 0 on both service and slice.
        let ev5 = cg.remove_pid(11);
        assert!(ev5
            .iter()
            .any(|e| e.cgroup_path == "/system.slice/kwin.service" && !e.populated));
        assert!(ev5
            .iter()
            .any(|e| e.cgroup_path == "/system.slice" && !e.populated));
        assert_eq!(
            String::from_utf8(cg.read_file("/system.slice/kwin.service/cgroup.events").unwrap())
                .unwrap(),
            "populated 0\nfrozen 0\n"
        );

        // Now rmdir succeeds.
        cg.rmdir("/system.slice/kwin.service").unwrap();
    }

    #[test]
    fn cgroup_kill_collects_subtree_pids() {
        let mut cg = CgroupTree::new();
        cg.mkdir("/app.slice").unwrap();
        cg.mkdir("/app.slice/firefox").unwrap();
        cg.move_pid(20, "/app.slice").unwrap();
        cg.move_pid(21, "/app.slice/firefox").unwrap();
        let (_, kill_pids) = cg.write_file("/app.slice/cgroup.kill", b"1\n", 1).unwrap();
        assert_eq!(kill_pids, vec![20, 21]);
    }

    #[test]
    fn cpu_stat_is_listed_readable_and_read_only() {
        let mut cg = CgroupTree::new();
        cg.mkdir("/user.slice").unwrap();
        cg.mkdir("/user.slice/app-macos-safari.service").unwrap();

        for dir in ["/", "/user.slice/app-macos-safari.service"] {
            let entries = cg.readdir(dir).unwrap();
            assert!(
                entries
                    .iter()
                    .any(|e| e.name == "cpu.stat" && e.kind == VfsEntryKind::File),
                "cpu.stat missing from readdir({dir})"
            );

            let stat_path = if dir == "/" {
                "/cpu.stat".to_string()
            } else {
                format!("{dir}/cpu.stat")
            };
            let content = String::from_utf8(cg.read_file(&stat_path).unwrap()).unwrap();
            assert_eq!(content, "usage_usec 0\nuser_usec 0\nsystem_usec 0\n");

            let st = cg.stat(&stat_path).unwrap();
            assert_eq!(st.kind, VfsEntryKind::File);
            assert_eq!(st.mode, 0o100_444);
            assert_eq!(st.size, content.len() as u64);

            assert_eq!(cg.write_file(&stat_path, b"0\n", 1), Err(-libc::EACCES));
        }

        assert_eq!(cg.mkdir("/cpu.stat"), Err(-libc::EEXIST));
    }

    #[test]
    fn subtree_control_rejects_multibyte_utf8_without_panicking() {
        let mut cg = CgroupTree::new();
        for bad in ["€cpu", "é", "🔥", "cpu", "+"] {
            let err = cg
                .write_file("/cgroup.subtree_control", bad.as_bytes(), 1)
                .unwrap_err();
            assert!(
                err == -libc::EINVAL || err == -libc::ENOENT,
                "unexpected error for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn mkdir_enforces_max_depth_and_max_nodes() {
        let mut cg = CgroupTree::new();
        let mut path = String::new();
        for i in 0..MAX_CGROUP_DEPTH {
            path.push_str(&format!("/d{i}"));
            cg.mkdir(&path).unwrap();
        }
        let too_deep = format!("{path}/overflow");
        assert_eq!(cg.mkdir(&too_deep), Err(-libc::ENAMETOOLONG));

        // Verify stat/read/kill work cleanly at max depth.
        cg.move_pid(77, &path).unwrap();
        assert_eq!(
            String::from_utf8(cg.read_file("/cgroup.stat").unwrap()).unwrap(),
            format!("nr_descendants {MAX_CGROUP_DEPTH}\nnr_dying_descendants 0\n")
        );
        let (_, killed) = cg.write_file("/cgroup.kill", b"1", 1).unwrap();
        assert_eq!(killed, vec![77]);

        // Node cap enforcement (root + MAX_CGROUP_DEPTH already exist).
        let remaining = MAX_CGROUP_NODES - (1 + MAX_CGROUP_DEPTH);
        for i in 0..remaining {
            cg.mkdir(&format!("/n{i}")).unwrap();
        }
        assert_eq!(cg.mkdir("/one_too_many"), Err(-libc::ENOSPC));

        // Removing a node frees capacity.
        cg.rmdir("/n0").unwrap();
        cg.mkdir("/reclaimed").unwrap();
    }

    #[test]
    fn deep_node_tree_iterative_traversals_and_drop_do_not_overflow_stack() {
        // Run on a tiny 256 KiB stack where recursive traversal/drop of 5000 nodes would abort.
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let mut root = CgroupNode::new(1, CgroupOwnerMeta::root(0));
                let mut cur = &mut root;
                for i in 2..=5001u64 {
                    cur.children.insert("c".to_string(), CgroupNode::new(i, CgroupOwnerMeta::root(0)));
                    cur = cur.children.get_mut("c").unwrap();
                }
                cur.procs.insert(999);
                assert!(root.is_populated());
                assert_eq!(root.descendant_count(), 5000);
                assert_eq!(root.total_procs(), 1);
                let mut pids = BTreeSet::new();
                root.collect_procs(&mut pids);
                assert_eq!(pids.into_iter().collect::<Vec<_>>(), vec![999]);
                drop(root);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn enforces_name_max_proc_cap_and_controller_validation() {
        let mut cg = CgroupTree::new();
        let long_name = format!("/{}", "a".repeat(MAX_CGROUP_NAME_LEN + 1));
        assert_eq!(cg.mkdir(&long_name), Err(-libc::ENAMETOOLONG));
        let ok_name = format!("/{}", "a".repeat(MAX_CGROUP_NAME_LEN));
        cg.mkdir(&ok_name).unwrap();

        // Malformed controller writes must return -EINVAL.
        for (file, bad) in [
            ("/cpu.max", &b"bogus"[..]),
            ("/cpu.max", &b"0 100000"[..]),
            ("/cpu.max", &b"100000 0"[..]),
            ("/cpu.max", &b"100000 100000 extra"[..]),
            ("/memory.max", &b"-1"[..]),
            ("/memory.max", &b"unlimited"[..]),
            ("/cpu.weight", &b"0"[..]),
            ("/cpu.weight", &b"10001"[..]),
            ("/cpu.weight", &b"abc"[..]),
            ("/io.weight", &b"0"[..]),
            ("/io.weight", &b"default 99999"[..]),
            ("/io.weight", &b"notadev 100"[..]),
            ("/memory.oom.group", &b"2"[..]),
        ] {
            assert_eq!(cg.write_file(file, bad, 1), Err(-libc::EINVAL), "{file} <- {bad:?}");
        }
        // Valid controller writes succeed.
        for (file, good) in [
            ("/cpu.max", &b"max 100000\n"[..]),
            ("/cpu.max", &b"50000 100000\n"[..]),
            ("/memory.max", &b"max\n"[..]),
            ("/memory.max", &b"1048576\n"[..]),
            ("/cpu.weight", &b"100\n"[..]),
            ("/io.weight", &b"default 100\n"[..]),
            ("/io.weight", &b"8:0 200\n"[..]),
            ("/memory.oom.group", &b"1\n"[..]),
        ] {
            cg.write_file(file, good, 1).unwrap();
        }

        // Procs cap enforced at MAX_CGROUP_PROCS.
        for pid in 1..=(MAX_CGROUP_PROCS as i32) {
            cg.move_pid(pid, "/").unwrap();
        }
        assert_eq!(cg.move_pid((MAX_CGROUP_PROCS as i32) + 1, "/"), Err(-libc::ENOSPC));
    }

    #[test]
    fn enforces_hierarchical_pids_max_on_all_new_ancestors() {
        let mut cg = CgroupTree::new();
        cg.mkdir("/lim").unwrap();
        cg.mkdir("/lim/sub").unwrap();
        cg.mkdir("/lim/sub/deep").unwrap();
        cg.mkdir("/lim/peer").unwrap();
        cg.write_file("/lim/pids.max", b"1\n", 1).unwrap();

        // First PID enters /lim/sub successfully.
        cg.move_pid(100, "/lim/sub").unwrap();
        assert_eq!(cg.read_file("/lim/pids.current").unwrap(), b"1\n");

        // Second PID trying to enter /lim/sub or /lim/sub/deep or /lim/peer hits -EAGAIN.
        assert_eq!(cg.move_pid(101, "/lim/sub"), Err(-libc::EAGAIN));
        assert_eq!(cg.move_pid(101, "/lim/sub/deep"), Err(-libc::EAGAIN));
        assert_eq!(cg.move_pid(101, "/lim/peer"), Err(-libc::EAGAIN));
        // Forking inside /lim/sub also hits -EAGAIN because child is a new PID under /lim.
        assert_eq!(cg.register_fork(100, 102), Err(-libc::EAGAIN));
        assert_eq!(cg.read_file("/lim/pids.current").unwrap(), b"1\n");

        // Moving the EXISTING PID within the same limited subtree (/lim/sub -> /lim/peer)
        // does not increase /lim's count and MUST succeed.
        cg.move_pid(100, "/lim/peer").unwrap();
        assert_eq!(cg.cgroup_of_pid(100), "/lim/peer");
        assert_eq!(cg.read_file("/lim/pids.current").unwrap(), b"1\n");

        // Leaf limit on /lim/sub/deep still applies even when moving within /lim.
        cg.write_file("/lim/sub/deep/pids.max", b"0\n", 1).unwrap();
        assert_eq!(cg.move_pid(100, "/lim/sub/deep"), Err(-libc::EAGAIN));
        assert_eq!(cg.cgroup_of_pid(100), "/lim/peer");
    }

    #[test]
    fn reserves_root_cgroup_proc_slots_against_unprivileged_writes() {
        let mut cg = CgroupTree::new();
        let unpriv_cap = MAX_CGROUP_PROCS - ROOT_RESERVED_CGROUP_PROCS;
        for pid in 1..=(unpriv_cap as i32) {
            cg.move_pid_with_privilege(pid, "/", false).unwrap();
        }
        // Unprivileged caller hits -ENOSPC at MAX_CGROUP_PROCS - ROOT_RESERVED_CGROUP_PROCS.
        assert_eq!(
            cg.move_pid_with_privilege((unpriv_cap as i32) + 1, "/", false),
            Err(-libc::ENOSPC)
        );
        assert_eq!(
            cg.write_file_with_privilege(
                "/cgroup.procs",
                format!("{}\n", unpriv_cap + 1).as_bytes(),
                1,
                false,
            ),
            Err(-libc::ENOSPC)
        );

        // Privileged (initial-userns root) caller can still use all 64 reserved slots.
        for i in 1..=(ROOT_RESERVED_CGROUP_PROCS as i32) {
            cg.move_pid_with_privilege((unpriv_cap as i32) + i, "/", true)
                .unwrap();
        }
        // Hard global cap still enforced at MAX_CGROUP_PROCS.
        assert_eq!(
            cg.move_pid_with_privilege((MAX_CGROUP_PROCS as i32) + 1, "/", true),
            Err(-libc::ENOSPC)
        );
    }

    #[test]
    fn round18_defect6_cgroup_threads_enforces_hierarchical_pids_max() {
        let mut cg = CgroupTree::new();
        cg.mkdir("/lim").unwrap();
        cg.mkdir("/lim/sub").unwrap();
        cg.mkdir("/lim/peer").unwrap();
        cg.write_file("/lim/pids.max", b"2\n", 1).unwrap();

        // Leader process 100 enters /lim/sub -> pids.current == 1.
        cg.move_pid(100, "/lim/sub").unwrap();
        assert_eq!(cg.read_file("/lim/pids.current").unwrap(), b"1\n");

        // Worker thread 101 joins /lim/sub via cgroup.threads -> pids.current == 2.
        cg.write_file("/lim/sub/cgroup.threads", b"101\n", 100)
            .unwrap();
        assert_eq!(cg.read_file("/lim/pids.current").unwrap(), b"2\n");

        // Second worker thread 102 entering /lim/sub or /lim/peer hits -EAGAIN.
        assert_eq!(
            cg.write_file("/lim/sub/cgroup.threads", b"102\n", 100),
            Err(-libc::EAGAIN)
        );
        assert_eq!(
            cg.write_file("/lim/peer/cgroup.threads", b"102\n", 100),
            Err(-libc::EAGAIN)
        );
        assert_eq!(cg.read_file("/lim/pids.current").unwrap(), b"2\n");

        // Moving existing thread 101 within the same limited ancestor (/lim/sub -> /lim/peer)
        // does not increase /lim's count and succeeds.
        cg.write_file("/lim/peer/cgroup.threads", b"101\n", 100)
            .unwrap();
        assert_eq!(cg.read_file("/lim/pids.current").unwrap(), b"2\n");

        // Exiting thread 101 decrements /lim/pids.current back to 1, allowing thread 102.
        cg.remove_thread(101);
        assert_eq!(cg.read_file("/lim/pids.current").unwrap(), b"1\n");
        cg.write_file("/lim/sub/cgroup.threads", b"102\n", 100)
            .unwrap();
        assert_eq!(cg.read_file("/lim/pids.current").unwrap(), b"2\n");
    }
}

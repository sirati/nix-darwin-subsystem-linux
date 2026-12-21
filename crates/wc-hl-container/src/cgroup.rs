//! Simulated Linux cgroupfs v2 hierarchy for unmodified `systemd` and
//! container workloads running inside Hyper Linux.
//!
//! Tracks cgroup membership, `cgroup.procs`, `cgroup.threads`, `cgroup.events`
//! (`populated` / `frozen`) transitions, `cgroup.subtree_control`,
//! `cgroup.kill`, and `pids.*` / `memory.current`.

use std::collections::{BTreeMap, BTreeSet};

pub const CONTROLLERS: &[&str] = &["cpu", "io", "memory", "pids"];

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

#[derive(Debug)]
struct CgroupNode {
    ino: u64,
    children: BTreeMap<String, CgroupNode>,
    procs: BTreeSet<i32>,
    threads: BTreeSet<i32>,
    subtree_control: BTreeSet<String>,
    frozen: bool,
    pids_max: Option<u64>,
    generation: u64,
}

impl CgroupNode {
    fn new(ino: u64) -> Self {
        Self {
            ino,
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
        if !self.procs.is_empty() {
            return true;
        }
        self.children.values().any(Self::is_populated)
    }

    fn descendant_count(&self) -> usize {
        self.children
            .values()
            .map(|c| 1 + c.descendant_count())
            .sum()
    }

    fn total_procs(&self) -> usize {
        self.procs.len() + self.children.values().map(Self::total_procs).sum::<usize>()
    }

    fn collect_procs(&self, out: &mut BTreeSet<i32>) {
        out.extend(self.procs.iter().copied());
        for child in self.children.values() {
            child.collect_procs(out);
        }
    }
}

#[derive(Debug)]
pub struct CgroupTree {
    root: CgroupNode,
    next_ino: u64,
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
            root: CgroupNode::new(1),
            next_ino: 2,
            pid_to_path: BTreeMap::new(),
            tid_to_path: BTreeMap::new(),
        }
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
        let norm = Self::normalize(rel_path)?;
        if norm == "/" {
            return Err(-libc::EEXIST);
        }
        let comps = Self::split_components(&norm);
        let name = comps[comps.len() - 1];
        if Self::is_control_file(name) {
            return Err(-libc::EEXIST);
        }
        let parent_path = if comps.len() == 1 {
            "/".to_string()
        } else {
            format!("/{}", comps[..comps.len() - 1].join("/"))
        };
        let ino = self.alloc_ino();
        let parent = self.node_mut(&parent_path).ok_or(-libc::ENOENT)?;
        if parent.children.contains_key(name) {
            return Err(-libc::EEXIST);
        }
        parent.children.insert(name.to_string(), CgroupNode::new(ino));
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
        Ok(())
    }

    pub fn cgroup_of_pid(&self, pid: i32) -> &str {
        self.pid_to_path.get(&pid).map_or("/", String::as_str)
    }

    /// Add or move a process into `rel_path`. Returns any `cgroup.events`
    /// `populated` transitions caused by the move.
    pub fn move_pid(
        &mut self,
        pid: i32,
        rel_path: &str,
    ) -> Result<Vec<CgroupEventChange>, i32> {
        let target = Self::normalize(rel_path)?;
        if self.node(&target).is_none() {
            return Err(-libc::ENOENT);
        }
        let old_path = self.pid_to_path.get(&pid).cloned();
        if old_path.as_deref() == Some(target.as_str()) {
            return Ok(Vec::new());
        }

        // Enforce pids.max on target ancestors when moving into a new subtree.
        if let Some(node) = self.node(&target)
            && let Some(max) = node.pids_max
            && (node.total_procs() as u64) >= max
        {
            return Err(-libc::EAGAIN);
        }

        let mut affected = Self::ancestor_paths(&target);
        if let Some(ref old) = old_path {
            for p in Self::ancestor_paths(old) {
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
        if let Some(dst_node) = self.node_mut(&target) {
            dst_node.procs.insert(pid);
            dst_node.threads.insert(pid);
        }
        self.pid_to_path.insert(pid, target.clone());
        self.tid_to_path.insert(pid, target);

        Ok(self.diff_populated(&before))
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
        let Some(old) = self.pid_to_path.remove(&pid) else {
            return Vec::new();
        };
        self.tid_to_path.remove(&pid);
        let affected = Self::ancestor_paths(&old);
        let before = self.snapshot_populated(&affected);
        if let Some(node) = self.node_mut(&old) {
            node.procs.remove(&pid);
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
                let changes = self.move_pid(pid, &parent_path)?;
                Ok((changes, Vec::new()))
            }
            "cgroup.threads" => {
                let raw: i32 = text.parse().map_err(|_| -libc::EINVAL)?;
                let tid = if raw == 0 { caller_pid } else { raw };
                if tid <= 0 {
                    return Err(-libc::EINVAL);
                }
                if let Some(old) = self.tid_to_path.get(&tid).cloned()
                    && let Some(old_node) = self.node_mut(&old)
                {
                    old_node.threads.remove(&tid);
                }
                if let Some(node) = self.node_mut(&parent_path) {
                    node.threads.insert(tid);
                }
                self.tid_to_path.insert(tid, parent_path);
                Ok((Vec::new(), Vec::new()))
            }
            "cgroup.subtree_control" => {
                let mut adds = Vec::new();
                let mut dels = Vec::new();
                for tok in text.split_whitespace() {
                    let (op, name) = tok.split_at(1);
                    if !CONTROLLERS.contains(&name) {
                        return Err(-libc::ENOENT);
                    }
                    match op {
                        "+" => adds.push(name.to_string()),
                        "-" => dels.push(name.to_string()),
                        _ => return Err(-libc::EINVAL),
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
            "cgroup.type"
            | "cgroup.max.depth"
            | "cgroup.max.descendants"
            | "memory.max"
            | "memory.high"
            | "memory.low"
            | "memory.min"
            | "memory.oom.group"
            | "cpu.weight"
            | "cpu.max"
            | "io.weight" => Ok((Vec::new(), Vec::new())),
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
}

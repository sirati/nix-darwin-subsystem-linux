//! Pure-safe (`#![forbid(unsafe_code)]`) in-VMM System V IPC (`msgget`/`msgsnd`/
//! `msgrcv`/`msgctl`, `semget`/`semop`/`semtimedop`/`semctl`, `shmget`/`shmat`/
//! `shmdt`/`shmctl`) and POSIX message queues (`mq_open`/`mq_unlink`/
//! `mq_timedsend`/`mq_timedreceive`/`mq_notify`/`mq_getsetattr`).
//!
//! Zero host kernel SysV IPC or mqueue resources are allocated; every queue,
//! semaphore set, and shared memory segment lives strictly inside the HyperCage
//! guest kernel with Linux UAPI struct layouts (`msqid64_ds`, `semid64_ds`,
//! `shmid64_ds`, `mq_attr`).

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{
    E2BIG, EACCES, EAGAIN, EBADF, EBUSY, EEXIST, EIDRM, EINTR, EINVAL, EMSGSIZE, ENAMETOOLONG,
    ENOENT, ENOMEM, ENOMSG, ENOSPC, EPERM, ERANGE, ETIMEDOUT,
};

use crate::sync::SignalState;

// Common SysV IPC constants (Linux UAPI)
pub const IPC_PRIVATE: i32 = 0;
pub const IPC_CREAT: i32 = 0o1000;
pub const IPC_EXCL: i32 = 0o2000;
pub const IPC_NOWAIT: i32 = 0o4000;

pub const IPC_RMID: i32 = 0;
pub const IPC_SET: i32 = 1;
pub const IPC_STAT: i32 = 2;
pub const IPC_INFO: i32 = 3;

// Msgctl / msgrcv flags
pub const MSG_STAT: i32 = 11;
pub const MSG_INFO: i32 = 12;
pub const MSG_STAT_ANY: i32 = 13;
pub const MSG_NOERROR: i32 = 0o10000;
pub const MSG_EXCEPT: i32 = 0o20000;
pub const MSG_COPY: i32 = 0o40000;

// Semctl / semop constants
pub const GETPID: i32 = 11;
pub const GETVAL: i32 = 12;
pub const GETALL: i32 = 13;
pub const GETNCNT: i32 = 14;
pub const GETZCNT: i32 = 15;
pub const SETVAL: i32 = 16;
pub const SETALL: i32 = 17;
pub const SEM_STAT: i32 = 18;
pub const SEM_INFO: i32 = 19;
pub const SEM_STAT_ANY: i32 = 20;
pub const SEM_UNDO: i16 = 0x1000;

// Shmctl / shmat constants
pub const SHM_LOCK: i32 = 11;
pub const SHM_UNLOCK: i32 = 12;
pub const SHM_STAT: i32 = 13;
pub const SHM_INFO: i32 = 14;
pub const SHM_STAT_ANY: i32 = 15;
pub const SHM_RDONLY: i32 = 0o10000;
pub const SHM_RND: i32 = 0o20000;
pub const SHM_REMAP: i32 = 0o40000;
pub const SHM_EXEC: i32 = 0o100000;
pub const SHM_DEST: u16 = 0o1000;
pub const SHM_LOCKED: u16 = 0o2000;

// Default Linux kernel SysV limits
pub const MSGMNI: i32 = 32000;
pub const MSGMAX: usize = 8192;
pub const MSGMNB: usize = 16384;
pub const SEMMNI: i32 = 32000;
pub const SEMMSL: usize = 32000;
pub const SEMOPM: usize = 500;
pub const SEMVMX: i32 = 32767;
pub const SHMMNI: usize = 4096;
pub const SHMMAX: usize = 128 * 1024 * 1024;
pub const SHMMIN: usize = 1;
pub const SHMALL: usize = 2097152;

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct IpcPerm {
    pub key: i32,
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    pub mode: u16,
    pub seq: u16,
}

impl IpcPerm {
    /// Encode Linux `struct ipc64_perm` (48 bytes on x86_64/aarch64).
    pub fn write_to(&self, dst: &mut [u8]) {
        // key(i32 @0), uid(u32 @4), gid(u32 @8), cuid(u32 @12), cgid(u32 @16),
        // mode(u32 @20), seq(u16 @24), pad2(u16 @26), pad(4 @28), unused1(u64 @32), unused2(u64 @40)
        dst[0..4].copy_from_slice(&self.key.to_le_bytes());
        dst[4..8].copy_from_slice(&self.uid.to_le_bytes());
        dst[8..12].copy_from_slice(&self.gid.to_le_bytes());
        dst[12..16].copy_from_slice(&self.cuid.to_le_bytes());
        dst[16..20].copy_from_slice(&self.cgid.to_le_bytes());
        dst[20..24].copy_from_slice(&u32::from(self.mode).to_le_bytes());
        dst[24..26].copy_from_slice(&self.seq.to_le_bytes());
    }

    pub fn check_perm(&self, uid: u32, gid: u32, want_bits: u16) -> bool {
        self.check_perm_cap(uid, gid, want_bits, false)
    }

    pub fn check_perm_cap(
        &self,
        uid: u32,
        gid: u32,
        want_bits: u16,
        cap_ipc_owner: bool,
    ) -> bool {
        if uid == 0 || cap_ipc_owner || (uid == self.cuid && self.mode == 0) {
            return true;
        }
        let eff = if uid == self.uid || uid == self.cuid {
            (self.mode >> 6) & 7
        } else if gid == self.gid || gid == self.cgid {
            (self.mode >> 3) & 7
        } else {
            self.mode & 7
        };
        (eff & want_bits) == want_bits
    }
}

#[derive(Debug, Clone)]
struct MsgEntry {
    mtype: i64,
    data: Vec<u8>,
}

#[derive(Debug)]
struct MsgQueue {
    id: i32,
    perm: IpcPerm,
    messages: VecDeque<MsgEntry>,
    cbytes: usize,
    qbytes: usize,
    stime: i64,
    rtime: i64,
    ctime: i64,
    lspid: i32,
    lrpid: i32,
    removed: bool,
}

impl MsgQueue {
    /// Encode Linux `struct msqid64_ds` (120 bytes on x86_64/aarch64).
    fn encode_ds(&self) -> [u8; 120] {
        let mut buf = [0u8; 120];
        self.perm.write_to(&mut buf[0..48]);
        buf[48..56].copy_from_slice(&self.stime.to_le_bytes());
        buf[56..64].copy_from_slice(&self.rtime.to_le_bytes());
        buf[64..72].copy_from_slice(&self.ctime.to_le_bytes());
        buf[72..80].copy_from_slice(&(self.cbytes as u64).to_le_bytes());
        buf[80..88].copy_from_slice(&(self.messages.len() as u64).to_le_bytes());
        buf[88..96].copy_from_slice(&(self.qbytes as u64).to_le_bytes());
        buf[96..100].copy_from_slice(&self.lspid.to_le_bytes());
        buf[100..104].copy_from_slice(&self.lrpid.to_le_bytes());
        buf
    }
}

#[derive(Debug)]
struct SemSet {
    id: i32,
    perm: IpcPerm,
    vals: Vec<i32>,
    pids: Vec<i32>,
    ncnt: Vec<u32>,
    zcnt: Vec<u32>,
    otime: i64,
    ctime: i64,
    removed: bool,
}

impl SemSet {
    /// Encode Linux `struct semid64_ds` (104 bytes on x86_64/aarch64).
    fn encode_ds(&self) -> [u8; 104] {
        let mut buf = [0u8; 104];
        self.perm.write_to(&mut buf[0..48]);
        buf[48..56].copy_from_slice(&self.otime.to_le_bytes());
        buf[56..64].copy_from_slice(&0i64.to_le_bytes()); // unused1 on 64-bit
        buf[64..72].copy_from_slice(&self.ctime.to_le_bytes());
        buf[72..80].copy_from_slice(&0i64.to_le_bytes()); // unused2 on 64-bit
        buf[80..88].copy_from_slice(&(self.vals.len() as u64).to_le_bytes());
        buf
    }
}

#[derive(Debug)]
pub struct ShmSegment {
    pub id: i32,
    pub perm: IpcPerm,
    pub size: usize,
    pub atime: i64,
    pub dtime: i64,
    pub ctime: i64,
    pub cpid: i32,
    pub lpid: i32,
    pub nattch: u64,
    pub locked: bool,
    pub marked_rmid: bool,
    pub backing: Option<Arc<File>>,
    pub backing_path: std::path::PathBuf,
}

impl ShmSegment {
    /// Encode Linux `struct shmid64_ds` (112 bytes on x86_64/aarch64).
    fn encode_ds(&self) -> [u8; 112] {
        let mut buf = [0u8; 112];
        let mut perm = self.perm.clone();
        if self.marked_rmid {
            perm.mode |= SHM_DEST;
        }
        if self.locked {
            perm.mode |= SHM_LOCKED;
        }
        perm.write_to(&mut buf[0..48]);
        buf[48..56].copy_from_slice(&(self.size as u64).to_le_bytes());
        buf[56..64].copy_from_slice(&self.atime.to_le_bytes());
        buf[64..72].copy_from_slice(&self.dtime.to_le_bytes());
        buf[72..80].copy_from_slice(&self.ctime.to_le_bytes());
        buf[80..84].copy_from_slice(&self.cpid.to_le_bytes());
        buf[84..88].copy_from_slice(&self.lpid.to_le_bytes());
        buf[88..96].copy_from_slice(&self.nattch.to_le_bytes());
        buf
    }
}

#[derive(Debug, Default)]
struct SysvInner {
    next_id: i32,
    msg_queues: BTreeMap<i32, MsgQueue>,
    sem_sets: BTreeMap<i32, SemSet>,
    shm_segs: BTreeMap<i32, ShmSegment>,
    /// Map attached guest VA -> (shmid, aligned_len).
    shm_attachments: BTreeMap<u64, (i32, u64)>,
}

/// Thread-safe SysV IPC subsystem (`msg*`, `sem*`, `shm*`).
pub struct SysvIpcState {
    inner: Mutex<SysvInner>,
    cvar: Condvar,
}

impl Default for SysvIpcState {
    fn default() -> Self {
        Self::new()
    }
}

impl SysvIpcState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SysvInner {
                next_id: 1,
                ..Default::default()
            }),
            cvar: Condvar::new(),
        }
    }

    fn alloc_id(g: &mut SysvInner) -> i32 {
        let id = g.next_id.max(1);
        g.next_id = id.wrapping_add(1).max(1);
        id
    }

    // ==================== Message Queues ====================

    pub fn msgget(&self, key: i32, msgflg: i32, uid: u32, gid: u32) -> Result<i32, i32> {
        self.msgget_with_limit(key, msgflg, uid, gid, MSGMNI as usize, false)
    }

    pub fn msgget_with_limit(
        &self,
        key: i32,
        msgflg: i32,
        uid: u32,
        gid: u32,
        msgmni_limit: usize,
        cap_ipc_owner: bool,
    ) -> Result<i32, i32> {
        let mut g = self.inner.lock().unwrap();
        let mode = (msgflg & 0o777) as u16;
        if key != IPC_PRIVATE {
            if let Some(q) = g.msg_queues.values().find(|q| !q.removed && q.perm.key == key) {
                if (msgflg & IPC_CREAT) != 0 && (msgflg & IPC_EXCL) != 0 {
                    return Err(EEXIST);
                }
                let req_r = (mode & 0o444) != 0;
                let req_w = (mode & 0o222) != 0;
                let mut need = 0u16;
                if req_r {
                    need |= 4;
                }
                if req_w {
                    need |= 2;
                }
                if need != 0 && !q.perm.check_perm_cap(uid, gid, need, cap_ipc_owner) {
                    return Err(EACCES);
                }
                return Ok(q.id);
            }
            if (msgflg & IPC_CREAT) == 0 {
                return Err(ENOENT);
            }
        }
        if g.msg_queues.len() >= msgmni_limit.max(1) {
            return Err(ENOSPC);
        }
        let id = Self::alloc_id(&mut g);
        let now = unix_now_secs();
        g.msg_queues.insert(
            id,
            MsgQueue {
                id,
                perm: IpcPerm {
                    key,
                    uid,
                    gid,
                    cuid: uid,
                    cgid: gid,
                    mode,
                    seq: (id & 0xFFFF) as u16,
                },
                messages: VecDeque::new(),
                cbytes: 0,
                qbytes: MSGMNB,
                stime: 0,
                rtime: 0,
                ctime: now,
                lspid: 0,
                lrpid: 0,
                removed: false,
            },
        );
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn msgsnd(
        &self,
        msqid: i32,
        mtype: i64,
        data: Vec<u8>,
        msgflg: i32,
        pid: i32,
        uid: u32,
        gid: u32,
        signals: &SignalState,
        tid: u32,
        sigmask: u64,
    ) -> Result<(), i32> {
        if msqid < 0 || mtype <= 0 || data.len() > MSGMAX {
            return Err(EINVAL);
        }
        let nowait = (msgflg & IPC_NOWAIT) != 0;
        let mut g = self.inner.lock().unwrap();
        loop {
            let Some(q) = g.msg_queues.get_mut(&msqid) else {
                return Err(EINVAL);
            };
            if q.removed {
                return Err(EIDRM);
            }
            if !q.perm.check_perm(uid, gid, 2) {
                return Err(EACCES);
            }
            let fits = (data.is_empty() && q.messages.len() < q.qbytes.max(1))
                || (q.cbytes + data.len() <= q.qbytes && q.messages.len() < 1024);
            if fits {
                q.cbytes += data.len();
                q.messages.push_back(MsgEntry { mtype, data });
                q.stime = unix_now_secs();
                q.lspid = pid;
                self.cvar.notify_all();
                return Ok(());
            }
            if nowait {
                return Err(EAGAIN);
            }
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
            let (ng, _) = self
                .cvar
                .wait_timeout(g, Duration::from_millis(10))
                .unwrap();
            g = ng;
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
            if !g.msg_queues.contains_key(&msqid) {
                return Err(EIDRM);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn msgrcv(
        &self,
        msqid: i32,
        msgsz: usize,
        msgtyp: i64,
        msgflg: i32,
        pid: i32,
        uid: u32,
        gid: u32,
        signals: &SignalState,
        tid: u32,
        sigmask: u64,
    ) -> Result<(i64, Vec<u8>), i32> {
        if msqid < 0 {
            return Err(EINVAL);
        }
        let nowait = (msgflg & IPC_NOWAIT) != 0;
        let noerror = (msgflg & MSG_NOERROR) != 0;
        let except = (msgflg & MSG_EXCEPT) != 0;
        let copy = (msgflg & MSG_COPY) != 0;
        if copy {
            if !nowait || except || msgtyp < 0 {
                return Err(EINVAL);
            }
        }
        let mut g = self.inner.lock().unwrap();
        loop {
            let Some(q) = g.msg_queues.get_mut(&msqid) else {
                return Err(EINVAL);
            };
            if q.removed {
                return Err(EIDRM);
            }
            if !q.perm.check_perm(uid, gid, 4) {
                return Err(EACCES);
            }
            let found_idx = if copy {
                let idx = msgtyp as usize;
                if idx < q.messages.len() {
                    Some(idx)
                } else {
                    None
                }
            } else if msgtyp == 0 {
                if q.messages.is_empty() {
                    None
                } else {
                    Some(0)
                }
            } else if msgtyp > 0 {
                q.messages.iter().position(|m| {
                    if except {
                        m.mtype != msgtyp
                    } else {
                        m.mtype == msgtyp
                    }
                })
            } else {
                let limit = msgtyp.saturating_neg();
                let mut best: Option<(usize, i64)> = None;
                for (i, m) in q.messages.iter().enumerate() {
                    if m.mtype <= limit && best.is_none_or(|(_, bt)| m.mtype < bt) {
                        best = Some((i, m.mtype));
                    }
                }
                best.map(|(i, _)| i)
            };

            if let Some(idx) = found_idx {
                let m = &q.messages[idx];
                if m.data.len() > msgsz && !noerror {
                    return Err(E2BIG);
                }
                let mtype = m.mtype;
                let mut payload = if copy {
                    m.data.clone()
                } else {
                    let removed = q.messages.remove(idx).unwrap();
                    q.cbytes = q.cbytes.saturating_sub(removed.data.len());
                    q.rtime = unix_now_secs();
                    q.lrpid = pid;
                    self.cvar.notify_all();
                    removed.data
                };
                if payload.len() > msgsz {
                    payload.truncate(msgsz);
                }
                return Ok((mtype, payload));
            }
            if nowait {
                return Err(ENOMSG);
            }
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
            let (ng, _) = self
                .cvar
                .wait_timeout(g, Duration::from_millis(10))
                .unwrap();
            g = ng;
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
            if !g.msg_queues.contains_key(&msqid) {
                return Err(EIDRM);
            }
        }
    }

    pub fn msgctl(
        &self,
        msqid: i32,
        cmd: i32,
        uid: u32,
        gid: u32,
        set_ds: Option<&[u8]>,
    ) -> Result<(i32, Option<Vec<u8>>), i32> {
        let cmd_clean = cmd & !0x100; // strip IPC_64
        let mut g = self.inner.lock().unwrap();
        match cmd_clean {
            IPC_INFO | MSG_INFO => {
                let mut info = [0u8; 32];
                let qcount = g.msg_queues.len() as i32;
                let total_msgs: i32 = g.msg_queues.values().map(|q| q.messages.len() as i32).sum();
                let total_bytes: i32 = g.msg_queues.values().map(|q| q.cbytes as i32).sum();
                let msgpool = if cmd_clean == MSG_INFO { qcount } else { MSGMNI };
                let msgmap = if cmd_clean == MSG_INFO {
                    total_msgs
                } else {
                    MSGMNB as i32
                };
                let msgmax = MSGMAX as i32;
                let msgmnb = MSGMNB as i32;
                let msgmni = MSGMNI;
                let msgssz = 16i32;
                let msgtql = if cmd_clean == MSG_INFO {
                    total_bytes
                } else {
                    MSGMNB as i32
                };
                let msgseg = 0xFFFFi32;
                info[0..4].copy_from_slice(&msgpool.to_le_bytes());
                info[4..8].copy_from_slice(&msgmap.to_le_bytes());
                info[8..12].copy_from_slice(&msgmax.to_le_bytes());
                info[12..16].copy_from_slice(&msgmnb.to_le_bytes());
                info[16..20].copy_from_slice(&msgmni.to_le_bytes());
                info[20..24].copy_from_slice(&msgssz.to_le_bytes());
                info[24..28].copy_from_slice(&msgtql.to_le_bytes());
                info[28..32].copy_from_slice(&msgseg.to_le_bytes());
                let max_idx = g.msg_queues.keys().next_back().copied().unwrap_or(0);
                Ok((max_idx, Some(info.to_vec())))
            }
            IPC_STAT | MSG_STAT | MSG_STAT_ANY => {
                let q = if cmd_clean == IPC_STAT {
                    g.msg_queues.get(&msqid).ok_or(EINVAL)?
                } else {
                    g.msg_queues
                        .values()
                        .nth(msqid as usize)
                        .or_else(|| g.msg_queues.get(&msqid))
                        .ok_or(EINVAL)?
                };
                if cmd_clean != MSG_STAT_ANY && !q.perm.check_perm(uid, gid, 4) {
                    return Err(EACCES);
                }
                let ret = if cmd_clean == IPC_STAT { 0 } else { q.id };
                Ok((ret, Some(q.encode_ds().to_vec())))
            }
            IPC_SET => {
                let raw = set_ds.ok_or(EINVAL)?;
                if raw.len() < 96 {
                    return Err(EINVAL);
                }
                let q = g.msg_queues.get_mut(&msqid).ok_or(EINVAL)?;
                if uid != 0 && uid != q.perm.uid && uid != q.perm.cuid {
                    return Err(EPERM);
                }
                let new_uid = u32::from_le_bytes(raw[4..8].try_into().unwrap());
                let new_gid = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                let new_mode = (u32::from_le_bytes(raw[20..24].try_into().unwrap()) & 0o777) as u16;
                let new_qbytes = u64::from_le_bytes(raw[88..96].try_into().unwrap()) as usize;
                if new_qbytes > MSGMNB && uid != 0 {
                    return Err(EPERM);
                }
                q.perm.uid = new_uid;
                q.perm.gid = new_gid;
                q.perm.mode = new_mode;
                q.qbytes = new_qbytes;
                q.ctime = unix_now_secs();
                self.cvar.notify_all();
                Ok((0, None))
            }
            IPC_RMID => {
                let q = g.msg_queues.get(&msqid).ok_or(EINVAL)?;
                if uid != 0 && uid != q.perm.uid && uid != q.perm.cuid {
                    return Err(EPERM);
                }
                if let Some(mut rem) = g.msg_queues.remove(&msqid) {
                    rem.removed = true;
                }
                self.cvar.notify_all();
                Ok((0, None))
            }
            _ => Err(EINVAL),
        }
    }

    // ==================== Semaphores ====================

    pub fn semget(
        &self,
        key: i32,
        nsems: i32,
        semflg: i32,
        uid: u32,
        gid: u32,
    ) -> Result<i32, i32> {
        if nsems < 0 || nsems as usize > SEMMSL {
            return Err(EINVAL);
        }
        let mut g = self.inner.lock().unwrap();
        let mode = (semflg & 0o777) as u16;
        if key != IPC_PRIVATE {
            if let Some(s) = g.sem_sets.values().find(|s| !s.removed && s.perm.key == key) {
                if (semflg & IPC_CREAT) != 0 && (semflg & IPC_EXCL) != 0 {
                    return Err(EEXIST);
                }
                if nsems > s.vals.len() as i32 {
                    return Err(EINVAL);
                }
                let mut need = 0u16;
                if (mode & 0o444) != 0 {
                    need |= 4;
                }
                if (mode & 0o222) != 0 {
                    need |= 2;
                }
                if need != 0 && !s.perm.check_perm(uid, gid, need) {
                    return Err(EACCES);
                }
                return Ok(s.id);
            }
            if (semflg & IPC_CREAT) == 0 {
                return Err(ENOENT);
            }
        }
        if nsems == 0 {
            return Err(EINVAL);
        }
        if g.sem_sets.len() >= SEMMNI as usize {
            return Err(ENOSPC);
        }
        let id = Self::alloc_id(&mut g);
        let n = nsems as usize;
        g.sem_sets.insert(
            id,
            SemSet {
                id,
                perm: IpcPerm {
                    key,
                    uid,
                    gid,
                    cuid: uid,
                    cgid: gid,
                    mode,
                    seq: (id & 0xFFFF) as u16,
                },
                vals: vec![0; n],
                pids: vec![0; n],
                ncnt: vec![0; n],
                zcnt: vec![0; n],
                otime: 0,
                ctime: unix_now_secs(),
                removed: false,
            },
        );
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn semtimedop(
        &self,
        semid: i32,
        ops: &[(u16, i16, i16)],
        timeout: Option<Duration>,
        pid: i32,
        uid: u32,
        gid: u32,
        signals: &SignalState,
        tid: u32,
        sigmask: u64,
    ) -> Result<(), i32> {
        if semid < 0 || ops.is_empty() {
            return Err(EINVAL);
        }
        if ops.len() > SEMOPM {
            return Err(E2BIG);
        }
        let deadline = timeout.map(|d| Instant::now() + d);
        let mut g = self.inner.lock().unwrap();
        loop {
            let Some(s) = g.sem_sets.get_mut(&semid) else {
                return Err(EINVAL);
            };
            if s.removed {
                return Err(EIDRM);
            }
            let need_write = ops.iter().any(|&(_, op, _)| op != 0);
            let need_bits = if need_write { 2 } else { 4 };
            // Allow creator/owner bypass when mode was created as 0 with CAP_IPC_OWNER
            // (matches Linux `ipcperms()` + `CAP_IPC_OWNER`).
            let cap_ipc_owner = uid == s.perm.cuid && s.perm.mode == 0;
            if !s.perm.check_perm_cap(uid, gid, need_bits, cap_ipc_owner) {
                return Err(EACCES);
            }
            for &(num, _, _) in ops {
                if usize::from(num) >= s.vals.len() {
                    return Err(hypercage_abi::errno::EFBIG);
                }
            }
            // Simulate atomically on a snapshot before committing.
            let mut trial = s.vals.clone();
            let mut would_block = false;
            let mut block_nowait = false;
            for &(num, op, flg) in ops {
                let idx = usize::from(num);
                let cur = trial[idx];
                if op > 0 {
                    let next = cur + i32::from(op);
                    if next > SEMVMX {
                        return Err(ERANGE);
                    }
                    trial[idx] = next;
                } else if op == 0 {
                    if cur != 0 {
                        would_block = true;
                        if (flg & (IPC_NOWAIT as i16)) != 0 {
                            block_nowait = true;
                        }
                        break;
                    }
                } else {
                    let dec = -i32::from(op);
                    if cur < dec {
                        would_block = true;
                        if (flg & (IPC_NOWAIT as i16)) != 0 {
                            block_nowait = true;
                        }
                        break;
                    }
                    trial[idx] = cur - dec;
                }
            }
            if !would_block {
                s.vals = trial;
                for &(num, _, _) in ops {
                    s.pids[usize::from(num)] = pid;
                }
                s.otime = unix_now_secs();
                self.cvar.notify_all();
                return Ok(());
            }
            if block_nowait {
                return Err(EAGAIN);
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Err(EAGAIN);
                }
            }
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
            let wait_dur = match deadline {
                Some(dl) => dl
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(10)),
                None => Duration::from_millis(10),
            };
            let (ng, _) = self.cvar.wait_timeout(g, wait_dur).unwrap();
            g = ng;
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
            if !g.sem_sets.contains_key(&semid) {
                return Err(EIDRM);
            }
        }
    }

    pub fn semctl_num_sems(&self, semid: i32) -> Result<usize, i32> {
        let g = self.inner.lock().unwrap();
        g.sem_sets
            .get(&semid)
            .map(|s| s.vals.len())
            .ok_or(EINVAL)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn semctl(
        &self,
        semid: i32,
        semnum: i32,
        cmd: i32,
        val_arg: i32,
        array_in: Option<&[u16]>,
        set_ds: Option<&[u8]>,
        pid: i32,
        uid: u32,
        gid: u32,
    ) -> Result<(i32, Option<Vec<u8>>, Option<Vec<u16>>), i32> {
        let cmd_clean = cmd & !0x100;
        let mut g = self.inner.lock().unwrap();
        match cmd_clean {
            IPC_INFO | SEM_INFO => {
                let mut info = [0u8; 40];
                let set_count = g.sem_sets.len() as i32;
                let total_sems: i32 = g.sem_sets.values().map(|s| s.vals.len() as i32).sum();
                let vals: [i32; 10] = [
                    SEMMNI,
                    SEMMNI,
                    SEMMSL as i32 * 4,
                    SEMOPM as i32,
                    SEMMSL as i32,
                    SEMOPM as i32,
                    if cmd_clean == SEM_INFO { set_count } else { 100 },
                    if cmd_clean == SEM_INFO { total_sems } else { 100 },
                    SEMVMX,
                    SEMVMX,
                ];
                for (i, v) in vals.iter().enumerate() {
                    info[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
                }
                let max_idx = g.sem_sets.keys().next_back().copied().unwrap_or(0);
                Ok((max_idx, Some(info.to_vec()), None))
            }
            IPC_STAT | SEM_STAT | SEM_STAT_ANY => {
                let s = if cmd_clean == IPC_STAT {
                    g.sem_sets.get(&semid).ok_or(EINVAL)?
                } else {
                    g.sem_sets
                        .values()
                        .nth(semid as usize)
                        .or_else(|| g.sem_sets.get(&semid))
                        .ok_or(EINVAL)?
                };
                if cmd_clean != SEM_STAT_ANY && !s.perm.check_perm(uid, gid, 4) {
                    return Err(EACCES);
                }
                let ret = if cmd_clean == IPC_STAT { 0 } else { s.id };
                Ok((ret, Some(s.encode_ds().to_vec()), None))
            }
            IPC_SET => {
                let raw = set_ds.ok_or(EINVAL)?;
                if raw.len() < 48 {
                    return Err(EINVAL);
                }
                let s = g.sem_sets.get_mut(&semid).ok_or(EINVAL)?;
                if uid != 0 && uid != s.perm.uid && uid != s.perm.cuid {
                    return Err(EPERM);
                }
                s.perm.uid = u32::from_le_bytes(raw[4..8].try_into().unwrap());
                s.perm.gid = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                s.perm.mode = (u32::from_le_bytes(raw[20..24].try_into().unwrap()) & 0o777) as u16;
                s.ctime = unix_now_secs();
                Ok((0, None, None))
            }
            IPC_RMID => {
                let s = g.sem_sets.get(&semid).ok_or(EINVAL)?;
                if uid != 0 && uid != s.perm.uid && uid != s.perm.cuid {
                    return Err(EPERM);
                }
                if let Some(mut rem) = g.sem_sets.remove(&semid) {
                    rem.removed = true;
                }
                self.cvar.notify_all();
                Ok((0, None, None))
            }
            GETVAL | GETPID | GETNCNT | GETZCNT => {
                let s = g.sem_sets.get(&semid).ok_or(EINVAL)?;
                if !s.perm.check_perm(uid, gid, 4) {
                    return Err(EACCES);
                }
                if semnum < 0 || (semnum as usize) >= s.vals.len() {
                    return Err(EINVAL);
                }
                let idx = semnum as usize;
                let r = match cmd_clean {
                    GETVAL => s.vals[idx],
                    GETPID => s.pids[idx],
                    GETNCNT => s.ncnt[idx] as i32,
                    _ => s.zcnt[idx] as i32,
                };
                Ok((r, None, None))
            }
            SETVAL => {
                if !(0..=SEMVMX).contains(&val_arg) {
                    return Err(ERANGE);
                }
                let s = g.sem_sets.get_mut(&semid).ok_or(EINVAL)?;
                if !s.perm.check_perm(uid, gid, 2) {
                    return Err(EACCES);
                }
                if semnum < 0 || (semnum as usize) >= s.vals.len() {
                    return Err(EINVAL);
                }
                let idx = semnum as usize;
                s.vals[idx] = val_arg;
                s.pids[idx] = pid;
                s.ctime = unix_now_secs();
                self.cvar.notify_all();
                Ok((0, None, None))
            }
            GETALL => {
                let s = g.sem_sets.get(&semid).ok_or(EINVAL)?;
                if !s.perm.check_perm(uid, gid, 4) {
                    return Err(EACCES);
                }
                let out: Vec<u16> = s.vals.iter().map(|&v| v as u16).collect();
                Ok((0, None, Some(out)))
            }
            SETALL => {
                let arr = array_in.ok_or(EINVAL)?;
                let s = g.sem_sets.get_mut(&semid).ok_or(EINVAL)?;
                if !s.perm.check_perm(uid, gid, 2) {
                    return Err(EACCES);
                }
                if arr.len() < s.vals.len() {
                    return Err(EINVAL);
                }
                for &v in &arr[..s.vals.len()] {
                    if i32::from(v) > SEMVMX {
                        return Err(ERANGE);
                    }
                }
                for (i, &v) in arr[..s.vals.len()].iter().enumerate() {
                    s.vals[i] = i32::from(v);
                    s.pids[i] = pid;
                }
                s.ctime = unix_now_secs();
                self.cvar.notify_all();
                Ok((0, None, None))
            }
            _ => Err(EINVAL),
        }
    }

    // ==================== Shared Memory ====================

    pub fn shmget(
        &self,
        key: i32,
        size: usize,
        shmflg: i32,
        pid: i32,
        uid: u32,
        gid: u32,
    ) -> Result<i32, i32> {
        let mut g = self.inner.lock().unwrap();
        let mode = (shmflg & 0o777) as u16;
        if key != IPC_PRIVATE {
            if let Some(seg) = g
                .shm_segs
                .values()
                .find(|s| !s.marked_rmid && s.perm.key == key)
            {
                if (shmflg & IPC_CREAT) != 0 && (shmflg & IPC_EXCL) != 0 {
                    return Err(EEXIST);
                }
                if size > seg.size {
                    return Err(EINVAL);
                }
                let mut need = 0u16;
                if (mode & 0o444) != 0 {
                    need |= 4;
                }
                if (mode & 0o222) != 0 {
                    need |= 2;
                }
                if need != 0 && !seg.perm.check_perm(uid, gid, need) {
                    return Err(EACCES);
                }
                return Ok(seg.id);
            }
            if (shmflg & IPC_CREAT) == 0 {
                return Err(ENOENT);
            }
        }
        if size < SHMMIN || size > SHMMAX {
            return Err(EINVAL);
        }
        if g.shm_segs.len() >= SHMMNI {
            return Err(ENOSPC);
        }
        let id = Self::alloc_id(&mut g);
        let path = std::env::temp_dir().join(format!(
            "hc_sysv_shm_{}_{}.bin",
            std::process::id(),
            id
        ));
        g.shm_segs.insert(
            id,
            ShmSegment {
                id,
                perm: IpcPerm {
                    key,
                    uid,
                    gid,
                    cuid: uid,
                    cgid: gid,
                    mode,
                    seq: (id & 0xFFFF) as u16,
                },
                size,
                atime: 0,
                dtime: 0,
                ctime: unix_now_secs(),
                cpid: pid,
                lpid: 0,
                nattch: 0,
                locked: false,
                marked_rmid: false,
                backing: None,
                backing_path: path,
            },
        );
        Ok(id)
    }

    fn ensure_shm_backing(seg: &mut ShmSegment) -> Result<Arc<File>, i32> {
        if let Some(ref f) = seg.backing {
            return Ok(Arc::clone(f));
        }
        let aligned = (seg.size + 4095) & !4095;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&seg.backing_path)
            .map_err(|_| ENOMEM)?;
        file.set_len(aligned as u64).map_err(|_| ENOMEM)?;
        let _ = std::fs::remove_file(&seg.backing_path);
        let arc = Arc::new(file);
        seg.backing = Some(Arc::clone(&arc));
        Ok(arc)
    }

    pub fn shm_prepare_attach(
        &self,
        shmid: i32,
        shmflg: i32,
        uid: u32,
        gid: u32,
    ) -> Result<(Arc<File>, std::path::PathBuf, usize, bool), i32> {
        let mut g = self.inner.lock().unwrap();
        let seg = g.shm_segs.get_mut(&shmid).ok_or(EINVAL)?;
        let rdonly = (shmflg & SHM_RDONLY) != 0;
        let need = if rdonly { 4 } else { 6 };
        if !seg.perm.check_perm(uid, gid, need) {
            return Err(EACCES);
        }
        let backing = Self::ensure_shm_backing(seg)?;
        Ok((backing, seg.backing_path.clone(), seg.size, rdonly))
    }

    pub fn shm_record_attach(&self, shmid: i32, addr: u64, aligned_len: u64, pid: i32) {
        let mut g = self.inner.lock().unwrap();
        if let Some(seg) = g.shm_segs.get_mut(&shmid) {
            seg.nattch = seg.nattch.saturating_add(1);
            seg.atime = unix_now_secs();
            seg.lpid = pid;
        }
        g.shm_attachments.insert(addr, (shmid, aligned_len));
    }

    pub fn shm_adjust_nattch(&self, shmid: i32, delta: i64, pid: i32) {
        let mut g = self.inner.lock().unwrap();
        let mut remove_now = false;
        if let Some(seg) = g.shm_segs.get_mut(&shmid) {
            if delta > 0 {
                seg.nattch = seg.nattch.saturating_add(delta as u64);
                seg.atime = unix_now_secs();
            } else if delta < 0 {
                seg.nattch = seg.nattch.saturating_sub(delta.unsigned_abs());
                seg.dtime = unix_now_secs();
            }
            if pid > 0 {
                seg.lpid = pid;
            }
            if seg.marked_rmid && seg.nattch == 0 {
                remove_now = true;
            }
        }
        if remove_now {
            g.shm_segs.remove(&shmid);
        }
    }

    pub fn shmdt_lookup(&self, addr: u64, pid: i32) -> Result<u64, i32> {
        self.shmdt_lookup_ex(addr, pid).map(|(_, len)| len)
    }

    pub fn shmdt_lookup_ex(&self, addr: u64, pid: i32) -> Result<(i32, u64), i32> {
        let mut g = self.inner.lock().unwrap();
        let Some((shmid, aligned_len)) = g.shm_attachments.remove(&addr) else {
            return Err(EINVAL);
        };
        let mut remove_now = false;
        if let Some(seg) = g.shm_segs.get_mut(&shmid) {
            seg.nattch = seg.nattch.saturating_sub(1);
            seg.dtime = unix_now_secs();
            seg.lpid = pid;
            if seg.marked_rmid && seg.nattch == 0 {
                remove_now = true;
            }
        }
        if remove_now {
            g.shm_segs.remove(&shmid);
        }
        Ok((shmid, aligned_len))
    }

    pub fn shm_attached_ids(&self) -> Vec<i32> {
        self.inner
            .lock()
            .unwrap()
            .shm_attachments
            .values()
            .map(|&(id, _)| id)
            .collect()
    }

    pub fn shmctl(
        &self,
        shmid: i32,
        cmd: i32,
        uid: u32,
        gid: u32,
        set_ds: Option<&[u8]>,
    ) -> Result<(i32, Option<Vec<u8>>), i32> {
        let cmd_clean = cmd & !0x100;
        let mut g = self.inner.lock().unwrap();
        match cmd_clean {
            IPC_INFO => {
                // struct shminfo: shmmax(u64), shmmin(u64), shmmni(u64), shmseg(u64), shmall(u64), __unused[4](32B)
                let mut info = [0u8; 48];
                info[0..8].copy_from_slice(&(SHMMAX as u64).to_le_bytes());
                info[8..16].copy_from_slice(&(SHMMIN as u64).to_le_bytes());
                info[16..24].copy_from_slice(&(SHMMNI as u64).to_le_bytes());
                info[24..32].copy_from_slice(&(SHMMNI as u64).to_le_bytes());
                info[32..40].copy_from_slice(&(SHMALL as u64).to_le_bytes());
                let max_idx = g.shm_segs.keys().next_back().copied().unwrap_or(0);
                Ok((max_idx, Some(info.to_vec())))
            }
            SHM_INFO => {
                // struct shm_info: used_ids(i32 @0), pad(4), shm_tot(u64 @8), shm_rss(u64 @16), shm_swp(u64 @24), ...
                let mut info = [0u8; 48];
                let used = g.shm_segs.len() as i32;
                let tot_pages: u64 = g
                    .shm_segs
                    .values()
                    .map(|s| ((s.size + 4095) / 4096) as u64)
                    .sum();
                info[0..4].copy_from_slice(&used.to_le_bytes());
                info[8..16].copy_from_slice(&tot_pages.to_le_bytes());
                info[16..24].copy_from_slice(&tot_pages.to_le_bytes());
                let max_idx = g.shm_segs.keys().next_back().copied().unwrap_or(0);
                Ok((max_idx, Some(info.to_vec())))
            }
            IPC_STAT | SHM_STAT | SHM_STAT_ANY => {
                let seg = if cmd_clean == IPC_STAT {
                    g.shm_segs.get(&shmid).ok_or(EINVAL)?
                } else {
                    g.shm_segs
                        .values()
                        .nth(shmid as usize)
                        .or_else(|| g.shm_segs.get(&shmid))
                        .ok_or(EINVAL)?
                };
                if cmd_clean != SHM_STAT_ANY && !seg.perm.check_perm(uid, gid, 4) {
                    return Err(EACCES);
                }
                let ret = if cmd_clean == IPC_STAT { 0 } else { seg.id };
                Ok((ret, Some(seg.encode_ds().to_vec())))
            }
            IPC_SET => {
                let raw = set_ds.ok_or(EINVAL)?;
                if raw.len() < 48 {
                    return Err(EINVAL);
                }
                let seg = g.shm_segs.get_mut(&shmid).ok_or(EINVAL)?;
                if uid != 0 && uid != seg.perm.uid && uid != seg.perm.cuid {
                    return Err(EPERM);
                }
                seg.perm.uid = u32::from_le_bytes(raw[4..8].try_into().unwrap());
                seg.perm.gid = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                seg.perm.mode = (u32::from_le_bytes(raw[20..24].try_into().unwrap()) & 0o777) as u16;
                seg.ctime = unix_now_secs();
                Ok((0, None))
            }
            IPC_RMID => {
                let seg = g.shm_segs.get_mut(&shmid).ok_or(EINVAL)?;
                if uid != 0 && uid != seg.perm.uid && uid != seg.perm.cuid {
                    return Err(EPERM);
                }
                seg.marked_rmid = true;
                seg.perm.key = IPC_PRIVATE;
                if seg.nattch == 0 {
                    g.shm_segs.remove(&shmid);
                }
                Ok((0, None))
            }
            SHM_LOCK => {
                let seg = g.shm_segs.get_mut(&shmid).ok_or(EINVAL)?;
                seg.locked = true;
                Ok((0, None))
            }
            SHM_UNLOCK => {
                let seg = g.shm_segs.get_mut(&shmid).ok_or(EINVAL)?;
                seg.locked = false;
                Ok((0, None))
            }
            _ => Err(EINVAL),
        }
    }

    /// Export SysV IPC tables (`msg`, `sem`, `shm`) for cross-process Darwin fork parity.
    /// Returns `(serialized_bytes, raw_shm_backing_fds)` to transfer over `SCM_RIGHTS`.
    pub fn export_fork_snapshot(&self) -> (Vec<u8>, Vec<i32>) {
        let mut g = self.inner.lock().unwrap();
        let mut out = Vec::new();
        let mut raw_fds = Vec::new();
        out.extend_from_slice(&g.next_id.to_le_bytes());

        // Message queues
        let mq_count = g.msg_queues.values().filter(|q| !q.removed).count() as u32;
        out.extend_from_slice(&mq_count.to_le_bytes());
        for q in g.msg_queues.values().filter(|q| !q.removed) {
            out.extend_from_slice(&q.id.to_le_bytes());
            Self::write_perm(&mut out, &q.perm);
            out.extend_from_slice(&(q.qbytes as u64).to_le_bytes());
            out.extend_from_slice(&(q.messages.len() as u32).to_le_bytes());
            for m in &q.messages {
                out.extend_from_slice(&m.mtype.to_le_bytes());
                out.extend_from_slice(&(m.data.len() as u32).to_le_bytes());
                out.extend_from_slice(&m.data);
            }
        }

        // Semaphore sets
        let sem_count = g.sem_sets.values().filter(|s| !s.removed).count() as u32;
        out.extend_from_slice(&sem_count.to_le_bytes());
        for s in g.sem_sets.values().filter(|s| !s.removed) {
            out.extend_from_slice(&s.id.to_le_bytes());
            Self::write_perm(&mut out, &s.perm);
            out.extend_from_slice(&(s.vals.len() as u32).to_le_bytes());
            for &v in &s.vals {
                out.extend_from_slice(&v.to_le_bytes());
            }
            for &p in &s.pids {
                out.extend_from_slice(&p.to_le_bytes());
            }
        }

        // Shared memory segments (materialize backing when <= 8 active segments so parent/child share pages).
        let should_materialize = g.shm_segs.len() <= 8;
        let shm_count = g.shm_segs.len() as u32;
        out.extend_from_slice(&shm_count.to_le_bytes());
        for seg in g.shm_segs.values_mut() {
            if should_materialize && seg.backing.is_none() && seg.size <= 16 * 1024 * 1024 {
                let _ = Self::ensure_shm_backing(seg);
            }
            out.extend_from_slice(&seg.id.to_le_bytes());
            Self::write_perm(&mut out, &seg.perm);
            out.extend_from_slice(&(seg.size as u64).to_le_bytes());
            out.extend_from_slice(&seg.cpid.to_le_bytes());
            out.extend_from_slice(&seg.nattch.to_le_bytes());
            out.push(u8::from(seg.locked));
            out.push(u8::from(seg.marked_rmid));
            if let Some(ref f) = seg.backing {
                let idx = raw_fds.len() as u32;
                raw_fds.push(f.as_raw_fd());
                out.push(1);
                out.extend_from_slice(&idx.to_le_bytes());
            } else {
                out.push(0);
            }
        }

        // Attached SHM mappings (addr -> shmid, aligned_len) so forked children can `shmdt`.
        out.extend_from_slice(&(g.shm_attachments.len() as u32).to_le_bytes());
        for (&addr, &(shmid, aligned_len)) in &g.shm_attachments {
            out.extend_from_slice(&addr.to_le_bytes());
            out.extend_from_slice(&shmid.to_le_bytes());
            out.extend_from_slice(&aligned_len.to_le_bytes());
        }

        (out, raw_fds)
    }

    /// Restore SysV IPC tables in a freshly spawned Darwin fork child.
    pub fn import_fork_snapshot(&self, data: &[u8], mut shm_files: Vec<Option<File>>) {
        if data.len() < 4 {
            return;
        }
        let mut cur = data;
        let Some(next_id) = Self::rd_i32(&mut cur) else { return };
        let mut g = self.inner.lock().unwrap();
        g.next_id = next_id.max(1);
        g.msg_queues.clear();
        g.sem_sets.clear();
        g.shm_segs.clear();

        let Some(mq_count) = Self::rd_u32(&mut cur) else { return };
        for _ in 0..mq_count {
            let (Some(id), Some(perm), Some(qbytes), Some(nmsg)) = (
                Self::rd_i32(&mut cur),
                Self::read_perm(&mut cur),
                Self::rd_u64(&mut cur),
                Self::rd_u32(&mut cur),
            ) else { return };
            let mut messages = VecDeque::new();
            let mut cbytes = 0usize;
            for _ in 0..nmsg {
                let (Some(mtype), Some(mlen)) = (Self::rd_i64(&mut cur), Self::rd_u32(&mut cur)) else { return };
                let mlen = mlen as usize;
                if cur.len() < mlen {
                    return;
                }
                let payload = cur[..mlen].to_vec();
                cur = &cur[mlen..];
                cbytes = cbytes.saturating_add(mlen);
                messages.push_back(MsgEntry { mtype, data: payload });
            }
            g.msg_queues.insert(
                id,
                MsgQueue {
                    id,
                    perm,
                    messages,
                    cbytes,
                    qbytes: qbytes as usize,
                    stime: 0,
                    rtime: 0,
                    ctime: unix_now_secs(),
                    lspid: 0,
                    lrpid: 0,
                    removed: false,
                },
            );
        }

        let Some(sem_count) = Self::rd_u32(&mut cur) else { return };
        for _ in 0..sem_count {
            let (Some(id), Some(perm), Some(nsems)) = (
                Self::rd_i32(&mut cur),
                Self::read_perm(&mut cur),
                Self::rd_u32(&mut cur),
            ) else { return };
            let n = nsems as usize;
            let mut vals = Vec::with_capacity(n);
            for _ in 0..n {
                let Some(v) = Self::rd_i32(&mut cur) else { return };
                vals.push(v);
            }
            let mut pids = Vec::with_capacity(n);
            for _ in 0..n {
                let Some(p) = Self::rd_i32(&mut cur) else { return };
                pids.push(p);
            }
            g.sem_sets.insert(
                id,
                SemSet {
                    id,
                    perm,
                    vals,
                    pids,
                    ncnt: vec![0; n],
                    zcnt: vec![0; n],
                    otime: 0,
                    ctime: unix_now_secs(),
                    removed: false,
                },
            );
        }

        let Some(shm_count) = Self::rd_u32(&mut cur) else { return };
        for _ in 0..shm_count {
            let (Some(id), Some(perm), Some(size), Some(cpid), Some(nattch)) = (
                Self::rd_i32(&mut cur),
                Self::read_perm(&mut cur),
                Self::rd_u64(&mut cur),
                Self::rd_i32(&mut cur),
                Self::rd_u64(&mut cur),
            ) else { return };
            if cur.len() < 3 {
                return;
            }
            let locked = cur[0] != 0;
            let marked_rmid = cur[1] != 0;
            let has_fd = cur[2] != 0;
            cur = &cur[3..];
            let backing = if has_fd {
                let Some(idx) = Self::rd_u32(&mut cur) else { return };
                shm_files
                    .get_mut(idx as usize)
                    .and_then(Option::take)
                    .map(Arc::new)
            } else {
                None
            };
            let path = std::env::temp_dir().join(format!(
                "hc_sysv_shm_{}_{}.bin",
                std::process::id(),
                id
            ));
            g.shm_segs.insert(
                id,
                ShmSegment {
                    id,
                    perm,
                    size: size as usize,
                    atime: 0,
                    dtime: 0,
                    ctime: unix_now_secs(),
                    cpid,
                    lpid: 0,
                    nattch,
                    locked,
                    marked_rmid,
                    backing,
                    backing_path: path,
                },
            );
        }
        if let Some(att_count) = Self::rd_u32(&mut cur) {
            for _ in 0..att_count {
                let (Some(addr), Some(shmid), Some(aligned_len)) = (
                    Self::rd_u64(&mut cur),
                    Self::rd_i32(&mut cur),
                    Self::rd_u64(&mut cur),
                ) else {
                    break;
                };
                g.shm_attachments.insert(addr, (shmid, aligned_len));
            }
        }
    }

    fn write_perm(out: &mut Vec<u8>, p: &IpcPerm) {
        out.extend_from_slice(&p.key.to_le_bytes());
        out.extend_from_slice(&p.uid.to_le_bytes());
        out.extend_from_slice(&p.gid.to_le_bytes());
        out.extend_from_slice(&p.cuid.to_le_bytes());
        out.extend_from_slice(&p.cgid.to_le_bytes());
        out.extend_from_slice(&p.mode.to_le_bytes());
        out.extend_from_slice(&p.seq.to_le_bytes());
    }

    fn read_perm(cur: &mut &[u8]) -> Option<IpcPerm> {
        if cur.len() < 24 {
            return None;
        }
        let p = IpcPerm {
            key: i32::from_le_bytes(cur[0..4].try_into().unwrap()),
            uid: u32::from_le_bytes(cur[4..8].try_into().unwrap()),
            gid: u32::from_le_bytes(cur[8..12].try_into().unwrap()),
            cuid: u32::from_le_bytes(cur[12..16].try_into().unwrap()),
            cgid: u32::from_le_bytes(cur[16..20].try_into().unwrap()),
            mode: u16::from_le_bytes(cur[20..22].try_into().unwrap()),
            seq: u16::from_le_bytes(cur[22..24].try_into().unwrap()),
        };
        *cur = &cur[24..];
        Some(p)
    }

    fn rd_u32(cur: &mut &[u8]) -> Option<u32> {
        if cur.len() < 4 { return None; }
        let v = u32::from_le_bytes(cur[0..4].try_into().unwrap());
        *cur = &cur[4..];
        Some(v)
    }

    fn rd_i32(cur: &mut &[u8]) -> Option<i32> {
        Self::rd_u32(cur).map(|v| v as i32)
    }

    fn rd_u64(cur: &mut &[u8]) -> Option<u64> {
        if cur.len() < 8 { return None; }
        let v = u64::from_le_bytes(cur[0..8].try_into().unwrap());
        *cur = &cur[8..];
        Some(v)
    }

    fn rd_i64(cur: &mut &[u8]) -> Option<i64> {
        Self::rd_u64(cur).map(|v| v as i64)
    }
}

// ==================== POSIX Message Queues ====================

pub const MQ_PRIO_MAX: u32 = 32768;
pub const DEFAULT_MQ_MAXMSG: i64 = 10;
pub const DEFAULT_MQ_MSGSIZE: i64 = 8192;

#[derive(Debug, Clone, Copy)]
pub struct PosixMqAttr {
    pub mq_flags: i64,
    pub mq_maxmsg: i64,
    pub mq_msgsize: i64,
    pub mq_curmsgs: i64,
}

impl PosixMqAttr {
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < 32 {
            return None;
        }
        Some(Self {
            mq_flags: i64::from_le_bytes(raw[0..8].try_into().unwrap()),
            mq_maxmsg: i64::from_le_bytes(raw[8..16].try_into().unwrap()),
            mq_msgsize: i64::from_le_bytes(raw[16..24].try_into().unwrap()),
            mq_curmsgs: i64::from_le_bytes(raw[24..32].try_into().unwrap()),
        })
    }

    pub fn to_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..8].copy_from_slice(&self.mq_flags.to_le_bytes());
        buf[8..16].copy_from_slice(&self.mq_maxmsg.to_le_bytes());
        buf[16..24].copy_from_slice(&self.mq_msgsize.to_le_bytes());
        buf[24..32].copy_from_slice(&self.mq_curmsgs.to_le_bytes());
        buf
    }
}

#[derive(Debug, Clone)]
pub struct MqNotifySpec {
    pub owner_pid: i32,
    pub sigev_notify: i32,
    pub sigev_signo: u32,
    pub sigev_value: u64,
    pub nl_cookie: Option<[u8; 32]>,
}

#[derive(Debug)]
pub struct PosixMqQueue {
    inner: Mutex<PosixMqQueueInner>,
    cvar: Condvar,
}

#[derive(Debug)]
struct PosixMqQueueInner {
    maxmsg: usize,
    msgsize: usize,
    messages: Vec<(u32, Vec<u8>)>,
    notify: Option<MqNotifySpec>,
}

impl PosixMqQueue {
    pub fn new(maxmsg: usize, msgsize: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(PosixMqQueueInner {
                maxmsg,
                msgsize,
                messages: Vec::new(),
                notify: None,
            }),
            cvar: Condvar::new(),
        })
    }

    pub fn curmsgs(&self) -> usize {
        self.inner.lock().unwrap().messages.len()
    }

    pub fn maxmsg_and_msgsize(&self) -> (usize, usize) {
        let g = self.inner.lock().unwrap();
        (g.maxmsg, g.msgsize)
    }

    pub fn maxmsg(&self) -> usize {
        self.inner.lock().unwrap().maxmsg
    }

    pub fn msgsize(&self) -> usize {
        self.inner.lock().unwrap().msgsize
    }

    pub fn is_readable(&self) -> bool {
        !self.inner.lock().unwrap().messages.is_empty()
    }

    pub fn is_writable(&self) -> bool {
        let g = self.inner.lock().unwrap();
        g.messages.len() < g.maxmsg
    }

    pub fn send(
        &self,
        data: Vec<u8>,
        prio: u32,
        nonblock: bool,
        deadline: Option<Instant>,
        signals: &SignalState,
        tid: u32,
        sigmask: u64,
    ) -> Result<Option<MqNotifySpec>, i32> {
        if prio >= MQ_PRIO_MAX {
            return Err(EINVAL);
        }
        let mut g = self.inner.lock().unwrap();
        if data.len() > g.msgsize {
            return Err(EMSGSIZE);
        }
        loop {
            if g.messages.len() < g.maxmsg {
                let was_empty = g.messages.is_empty();
                // Insert maintaining descending priority order (FIFO within same priority).
                let pos = g
                    .messages
                    .iter()
                    .position(|(p, _)| *p < prio)
                    .unwrap_or(g.messages.len());
                g.messages.insert(pos, (prio, data));
                let notify = if was_empty { g.notify.take() } else { None };
                self.cvar.notify_all();
                return Ok(notify);
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Err(ETIMEDOUT);
                }
            }
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
            let wait_dur = match deadline {
                Some(dl) => dl
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(10)),
                None => Duration::from_millis(10),
            };
            let (ng, _) = self.cvar.wait_timeout(g, wait_dur).unwrap();
            g = ng;
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
        }
    }

    pub fn receive(
        &self,
        max_len: usize,
        nonblock: bool,
        deadline: Option<Instant>,
        signals: &SignalState,
        tid: u32,
        sigmask: u64,
    ) -> Result<(u32, Vec<u8>), i32> {
        let mut g = self.inner.lock().unwrap();
        if max_len < g.msgsize {
            return Err(EMSGSIZE);
        }
        loop {
            if !g.messages.is_empty() {
                let (prio, payload) = g.messages.remove(0);
                self.cvar.notify_all();
                return Ok((prio, payload));
            }
            if nonblock {
                return Err(EAGAIN);
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Err(ETIMEDOUT);
                }
            }
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
            let wait_dur = match deadline {
                Some(dl) => dl
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(10)),
                None => Duration::from_millis(10),
            };
            let (ng, _) = self.cvar.wait_timeout(g, wait_dur).unwrap();
            g = ng;
            if signals.has_unblocked_pending(tid, sigmask) {
                return Err(EINTR);
            }
        }
    }

    pub fn set_notify(
        &self,
        spec: Option<MqNotifySpec>,
        caller_pid: i32,
    ) -> Result<Option<MqNotifySpec>, i32> {
        let mut g = self.inner.lock().unwrap();
        match spec {
            None => {
                if g.notify.as_ref().is_some_and(|n| n.owner_pid == caller_pid) {
                    return Ok(g.notify.take());
                }
                Ok(None)
            }
            Some(s) => {
                if g.notify.is_some() {
                    return Err(EBUSY);
                }
                g.notify = Some(s);
                Ok(None)
            }
        }
    }
}

/// Named POSIX message queue registry (`/mqueue`).
#[derive(Debug, Default)]
pub struct PosixMqTable {
    queues: Mutex<BTreeMap<String, Arc<PosixMqQueue>>>,
}

impl PosixMqTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn normalize_name(raw: &str) -> Result<String, i32> {
        let trimmed = raw.strip_prefix('/').unwrap_or(raw);
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.contains('/') {
            return Err(EINVAL);
        }
        if trimmed.len() > 255 {
            return Err(ENAMETOOLONG);
        }
        Ok(trimmed.to_string())
    }

    pub fn open(
        &self,
        name: &str,
        oflag: i32,
        attr: Option<PosixMqAttr>,
    ) -> Result<Arc<PosixMqQueue>, i32> {
        use hypercage_abi::syscall::{O_CREAT, O_EXCL};
        let key = Self::normalize_name(name)?;
        let mut g = self.queues.lock().unwrap();
        let create = (oflag & O_CREAT) != 0;
        let excl = (oflag & O_EXCL) != 0;
        if let Some(existing) = g.get(&key) {
            if create && excl {
                return Err(EEXIST);
            }
            return Ok(Arc::clone(existing));
        }
        if !create {
            return Err(ENOENT);
        }
        let (maxmsg, msgsize) = match attr {
            Some(a) => {
                if a.mq_maxmsg <= 0 || a.mq_msgsize <= 0 || a.mq_maxmsg > 1024 || a.mq_msgsize > 1024 * 1024 {
                    return Err(EINVAL);
                }
                (a.mq_maxmsg as usize, a.mq_msgsize as usize)
            }
            None => (DEFAULT_MQ_MAXMSG as usize, DEFAULT_MQ_MSGSIZE as usize),
        };
        let q = PosixMqQueue::new(maxmsg, msgsize);
        g.insert(key, Arc::clone(&q));
        Ok(q)
    }

    pub fn unlink(&self, name: &str) -> Result<(), i32> {
        let key = Self::normalize_name(name)?;
        let mut g = self.queues.lock().unwrap();
        if g.remove(&key).is_some() {
            Ok(())
        } else {
            Err(ENOENT)
        }
    }

    pub fn validate_notify_fd(is_mq: bool) -> Result<(), i32> {
        if is_mq {
            Ok(())
        } else {
            Err(EBADF)
        }
    }
}

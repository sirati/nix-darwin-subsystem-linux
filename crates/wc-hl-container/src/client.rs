//! Client library used by `crates/wc-hyperlinux` (embedded inside each `hl`
//! process) to talk to the container's native Rust manager daemon (`wc-hl-manager`).

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use dwsl_drm::cuse::IoVec;
use dwsl_drm::drm::DrmNodeKind;

use crate::binder::{
    BinderDomain, BinderLooperOp, BinderMsg, BinderMsgKind, BinderRefEvent, MAX_BINDER_OFFSETS,
};
use crate::cgroup::{VfsDirEntry, VfsStat};
use crate::drm::{
    DrmDumbMmapInfo, DrmIoctlReply, PrimeExportInfo, drm_kind_from_u8, drm_kind_to_u8,
};
use crate::evdev::EvdevKind;
#[cfg(test)]
use crate::eventfd::CrossEventFd;
use crate::host_exec::{HostExecConfig, HostExecDecision, HostExecPolicy, HostExecRlimits};
use crate::macos_apps::LaunchedMacApp;
use crate::protocol::{
    self, Decoder, Encoder, OP_BINDER_ABORT_TXN, OP_BINDER_ASYNC_DONE, OP_BINDER_CLEAR_DEATH,
    OP_BINDER_CLOSE, OP_BINDER_CLOSE_V2, OP_BINDER_HANDLE_REF, OP_BINDER_LOOPER, OP_BINDER_OPEN,
    OP_BINDER_OPEN_V2, OP_BINDER_RECV, OP_BINDER_RECV_V2, OP_BINDER_REPLY, OP_BINDER_REPLY_V2,
    OP_BINDER_REQUEST_DEATH, OP_BINDER_SET_CONTEXT_MGR, OP_BINDER_SET_CONTEXT_MGR_V2,
    OP_BINDER_SET_MAX_THREADS, OP_BINDER_SET_MAX_THREADS_V2, OP_BINDER_TRANSACT,
    OP_BINDER_TRANSACT_V2, OP_CGROUP_MKDIR, OP_CGROUP_READ, OP_CGROUP_READDIR,
    OP_CGROUP_RMDIR, OP_CGROUP_STAT, OP_CGROUP_WATCH, OP_CGROUP_WRITE, OP_DRM_ATTACH, OP_DRM_CLOSE,
    OP_DRM_DUMB_MMAP, OP_DRM_IOCTL, OP_DRM_OPEN, OP_DRM_POLL_FD, OP_DRM_READ_EVENTS,
    OP_DRM_TRANSFER_REF, OP_EVDEV_ATTACH, OP_EVDEV_CLOSE, OP_EVDEV_INJECT, OP_EVDEV_IOCTL,
    OP_EVDEV_OPEN, OP_EVDEV_POLL, OP_EVDEV_READ, OP_EVDEV_TRANSFER_REF, EVDEV_INJECT_ABS_MOTION,
    EVDEV_INJECT_BUTTON, EVDEV_INJECT_KEY,
    OP_EXEC, OP_EXIT, OP_GET_PEER_CRED, OP_GET_SUBREAPER,
    OP_HOST_EXEC_DROP_CAP, OP_HOST_EXEC_EVAL, OP_HOST_EXEC_REGISTER_CHILD, OP_HOST_EXEC_SET_CONFIG,
    OP_LIST_BINDS, OP_MACOS_LAUNCH_APP, OP_MACOS_LIST_LAUNCHED, OP_MOUNT, OP_PID_EXISTS, OP_PING,
    OP_PROC_READ, OP_PROC_READDIR, OP_PROC_READLINK, OP_PROC_WRITE, OP_REGISTER, OP_RESOLVE_PID,
    OP_ROUTE_BROADCAST, OP_ROUTE_SUBSCRIBE, OP_SECCOMP_META,
    OP_SET_CRED, OP_SETHOSTNAME, OP_SET_SUBREAPER, OP_UEVENT_SUBSCRIBE, OP_UMOUNT, OP_UNSHARE,
    OP_WAIT_CHILD,
};

pub struct ContainerClient {
    stream: UnixStream,
}

impl ContainerClient {
    pub fn connect(socket_path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(socket_path)?;
        protocol::tune_stream_socket(&stream);
        let sock = stream.as_raw_fd();
        let expected_uid = wc_unix_ipc::current_euid();
        let peer = protocol::peer_uid(sock)?;
        if peer != expected_uid {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        Ok(Self { stream })
    }

    fn call(
        &mut self,
        op: u16,
        build: impl FnOnce(&mut Encoder),
    ) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
        self.call_with_fds(op, &[], build)
    }

    fn call_with_fds(
        &mut self,
        op: u16,
        send_fds: &[i32],
        build: impl FnOnce(&mut Encoder),
    ) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
        let mut enc = Encoder::new();
        enc.u16(op);
        build(&mut enc);
        let sock = self.stream.as_raw_fd();
        protocol::send_frame(sock, &enc.finish(), send_fds)
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
        let (raw, fds) = protocol::recv_frame(sock)
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
        let mut dec = Decoder::new(&raw);
        let status = dec.i32()?;
        let body = dec.bytes()?.to_vec();
        if status != 0 {
            return Err(status);
        }
        Ok((body, fds))
    }

    pub fn ping(&mut self) -> Result<String, i32> {
        let (body, _) = self.call(OP_PING, |_| {})?;
        Decoder::new(&body).str()
    }

    pub fn register_process(
        &mut self,
        host_pid: i32,
        parent_vpid: Option<i32>,
        clone_flags: u64,
        comm: &str,
        exe: &str,
        cmdline: &[String],
    ) -> Result<i32, i32> {
        let (body, _) = self.call(OP_REGISTER, |e| {
            e.i32(host_pid);
            e.i32(parent_vpid.unwrap_or(0));
            e.u64(clone_flags);
            e.str(comm);
            e.str(exe);
            e.str_list(cmdline);
        })?;
        Decoder::new(&body).i32()
    }

    pub fn process_exit(&mut self, vpid: i32, wait_status: i32) -> Result<i32, i32> {
        let (body, _) = self.call(OP_EXIT, |e| {
            e.i32(vpid);
            e.i32(wait_status);
        })?;
        Decoder::new(&body).i32()
    }

    pub fn update_exec(
        &mut self,
        vpid: i32,
        comm: &str,
        exe: &str,
        cmdline: &[String],
    ) -> Result<(), i32> {
        self.call(OP_EXEC, |e| {
            e.i32(vpid);
            e.str(comm);
            e.str(exe);
            e.str_list(cmdline);
        })?;
        Ok(())
    }

    pub fn unshare(&mut self, vpid: i32, flags: u64) -> Result<(), i32> {
        self.call(OP_UNSHARE, |e| {
            e.i32(vpid);
            e.u64(flags);
        })?;
        Ok(())
    }

    pub fn set_subreaper(&mut self, vpid: i32, enable: bool) -> Result<(), i32> {
        self.call(OP_SET_SUBREAPER, |e| {
            e.i32(vpid);
            e.u8(u8::from(enable));
        })?;
        Ok(())
    }

    pub fn get_subreaper(&mut self, vpid: i32) -> Result<bool, i32> {
        let (body, _) = self.call(OP_GET_SUBREAPER, |e| e.i32(vpid))?;
        Ok(Decoder::new(&body).u8()? != 0)
    }

    pub fn wait_child(&mut self, caller: i32, target: i32) -> Result<Option<(i32, i32)>, i32> {
        let (body, _) = self.call(OP_WAIT_CHILD, |e| {
            e.i32(caller);
            e.i32(target);
        })?;
        let mut dec = Decoder::new(&body);
        if dec.u8()? == 0 {
            Ok(None)
        } else {
            Ok(Some((dec.i32()?, dec.i32()?)))
        }
    }

    pub fn resolve_host_pid(&mut self, vpid: i32) -> Result<i32, i32> {
        let (body, _) = self.call(OP_RESOLVE_PID, |e| e.i32(vpid))?;
        Decoder::new(&body).i32()
    }

    /// Non-disclosing PID-namespace visibility and liveness check.
    /// Returns `Ok(true)` if `vpid` is alive and visible to the caller's PID
    /// namespace, or `Err(-ESRCH)` if absent/invisible (never returns host PID).
    pub fn pid_exists(&mut self, vpid: i32) -> Result<bool, i32> {
        self.call(OP_PID_EXISTS, |e| e.i32(vpid))?;
        Ok(true)
    }

    pub fn sethostname(&mut self, vpid: i32, name: &str) -> Result<(), i32> {
        self.call(OP_SETHOSTNAME, |e| {
            e.i32(vpid);
            e.str(name);
        })?;
        Ok(())
    }

    pub fn mount(
        &mut self,
        vpid: i32,
        source: &str,
        target: &str,
        fstype: &str,
        options: &str,
    ) -> Result<(), i32> {
        self.call(OP_MOUNT, |e| {
            e.i32(vpid);
            e.str(source);
            e.str(target);
            e.str(fstype);
            e.str(options);
        })?;
        Ok(())
    }

    pub fn umount(&mut self, vpid: i32, target: &str) -> Result<(), i32> {
        self.call(OP_UMOUNT, |e| {
            e.i32(vpid);
            e.str(target);
        })?;
        Ok(())
    }

    pub fn list_binds(&mut self, vpid: i32) -> Result<Vec<(String, String)>, i32> {
        let (body, _) = self.call(OP_LIST_BINDS, |e| e.i32(vpid))?;
        let mut dec = Decoder::new(&body);
        let n = dec.u32()? as usize;
        if n > 1024 {
            return Err(-libc::EINVAL);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let guest_path = dec.str()?;
            let host_path = dec.str()?;
            out.push((guest_path, host_path));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_cred(
        &mut self,
        vpid: i32,
        ruid: u32,
        euid: u32,
        suid: u32,
        rgid: u32,
        egid: u32,
        sgid: u32,
    ) -> Result<(), i32> {
        self.call(OP_SET_CRED, |e| {
            e.i32(vpid);
            e.u32(ruid);
            e.u32(euid);
            e.u32(suid);
            e.u32(rgid);
            e.u32(egid);
            e.u32(sgid);
        })?;
        Ok(())
    }

    pub fn get_peer_cred(&mut self, host_pid: i32) -> Result<(i32, u32, u32), i32> {
        let (body, _) = self.call(OP_GET_PEER_CRED, |e| e.i32(host_pid))?;
        let mut dec = Decoder::new(&body);
        let vpid = dec.i32()?;
        let uid = dec.u32()?;
        let gid = dec.u32()?;
        Ok((vpid, uid, gid))
    }

    pub fn cgroup_mkdir(&mut self, rel_path: &str) -> Result<u64, i32> {
        let (body, _) = self.call(OP_CGROUP_MKDIR, |e| e.str(rel_path))?;
        Decoder::new(&body).u64()
    }

    pub fn cgroup_rmdir(&mut self, rel_path: &str) -> Result<(), i32> {
        self.call(OP_CGROUP_RMDIR, |e| e.str(rel_path))?;
        Ok(())
    }

    pub fn cgroup_stat(&mut self, rel_path: &str) -> Result<VfsStat, i32> {
        let (body, _) = self.call(OP_CGROUP_STAT, |e| e.str(rel_path))?;
        Decoder::new(&body).stat()
    }

    pub fn cgroup_readdir(&mut self, rel_path: &str) -> Result<Vec<VfsDirEntry>, i32> {
        let (body, _) = self.call(OP_CGROUP_READDIR, |e| e.str(rel_path))?;
        Decoder::new(&body).dir_entries()
    }

    pub fn cgroup_read(&mut self, rel_path: &str) -> Result<Vec<u8>, i32> {
        let (body, _) = self.call(OP_CGROUP_READ, |e| e.str(rel_path))?;
        Ok(Decoder::new(&body).bytes()?.to_vec())
    }

    pub fn cgroup_write(
        &mut self,
        caller_vpid: i32,
        rel_path: &str,
        data: &[u8],
    ) -> Result<Vec<i32>, i32> {
        let (body, _) = self.call(OP_CGROUP_WRITE, |e| {
            e.i32(caller_vpid);
            e.str(rel_path);
            e.bytes(data);
        })?;
        let mut dec = Decoder::new(&body);
        let n = dec.u32()? as usize;
        if n > 65536 || n > dec.remaining() / 4 {
            return Err(-libc::EINVAL);
        }
        let mut kills = Vec::with_capacity(n);
        for _ in 0..n {
            kills.push(dec.i32()?);
        }
        Ok(kills)
    }

    /// Returns a readable non-blocking pipe fd that becomes readable whenever
    /// `cgroup.events` changes on `rel_path`.
    pub fn cgroup_watch(&mut self, rel_path: &str) -> Result<OwnedFd, i32> {
        let (_, mut fds) = self.call(OP_CGROUP_WATCH, |e| e.str(rel_path))?;
        if fds.len() != 1 {
            return Err(-libc::EIO);
        }
        Ok(fds.remove(0))
    }

    pub fn proc_read(&mut self, caller_vpid: i32, path: &str) -> Result<Vec<u8>, i32> {
        let (body, _) = self.call(OP_PROC_READ, |e| {
            e.i32(caller_vpid);
            e.str(path);
        })?;
        Ok(Decoder::new(&body).bytes()?.to_vec())
    }

    pub fn proc_write(
        &mut self,
        caller_vpid: i32,
        path: &str,
        data: &[u8],
    ) -> Result<(), i32> {
        self.call(OP_PROC_WRITE, |e| {
            e.i32(caller_vpid);
            e.str(path);
            e.bytes(data);
        })?;
        Ok(())
    }

    pub fn proc_readlink(&mut self, caller_vpid: i32, path: &str) -> Result<String, i32> {
        let (body, _) = self.call(OP_PROC_READLINK, |e| {
            e.i32(caller_vpid);
            e.str(path);
        })?;
        Decoder::new(&body).str()
    }

    pub fn proc_readdir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, i32> {
        let (body, _) = self.call(OP_PROC_READDIR, |e| e.str(path))?;
        Decoder::new(&body).dir_entries()
    }

    pub fn update_seccomp_meta(
        &mut self,
        vpid: i32,
        no_new_privs: bool,
        mode: u8,
        filters: u32,
    ) -> Result<(), i32> {
        self.call(OP_SECCOMP_META, |e| {
            e.i32(vpid);
            e.u8(u8::from(no_new_privs));
            e.u8(mode);
            e.u32(filters);
        })?;
        Ok(())
    }

    pub fn binder_open(&mut self, domain: BinderDomain, vpid: i32) -> Result<OwnedFd, i32> {
        let (_, mut fds) = self.call(OP_BINDER_OPEN, |e| {
            e.u8(domain as u8);
            e.i32(vpid);
        })?;
        if fds.len() != 1 {
            return Err(-libc::EIO);
        }
        Ok(fds.remove(0))
    }

    pub fn binder_close(&mut self, domain: BinderDomain, vpid: i32) -> Result<(), i32> {
        self.call(OP_BINDER_CLOSE, |e| {
            e.u8(domain as u8);
            e.i32(vpid);
        })?;
        Ok(())
    }

    pub fn binder_set_max_threads(
        &mut self,
        domain: BinderDomain,
        vpid: i32,
        max_threads: u32,
    ) -> Result<(), i32> {
        self.call(OP_BINDER_SET_MAX_THREADS, |e| {
            e.u8(domain as u8);
            e.i32(vpid);
            e.u32(max_threads);
        })?;
        Ok(())
    }

    pub fn binder_set_context_mgr(&mut self, domain: BinderDomain, vpid: i32) -> Result<(), i32> {
        self.call(OP_BINDER_SET_CONTEXT_MGR, |e| {
            e.u8(domain as u8);
            e.i32(vpid);
        })?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn binder_transact(
        &mut self,
        domain: BinderDomain,
        sender_vpid: i32,
        sender_uid: u32,
        target_handle: u32,
        code: u32,
        flags: u32,
        payload: &[u8],
        offsets: &[u64],
        send_fds: &[i32],
    ) -> Result<i32, i32> {
        let (body, _) = self.call_with_fds(OP_BINDER_TRANSACT, send_fds, |e| {
            e.u8(domain as u8);
            e.i32(sender_vpid);
            e.u32(sender_uid);
            e.u32(target_handle);
            e.u32(code);
            e.u32(flags);
            e.bytes(payload);
            e.u32(offsets.len() as u32);
            for &off in offsets {
                e.u64(off);
            }
        })?;
        Decoder::new(&body).i32()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn binder_reply(
        &mut self,
        domain: BinderDomain,
        sender_vpid: i32,
        sender_uid: u32,
        code: u32,
        flags: u32,
        payload: &[u8],
        offsets: &[u64],
        send_fds: &[i32],
    ) -> Result<i32, i32> {
        let (body, _) = self.call_with_fds(OP_BINDER_REPLY, send_fds, |e| {
            e.u8(domain as u8);
            e.i32(sender_vpid);
            e.u32(sender_uid);
            e.u32(code);
            e.u32(flags);
            e.bytes(payload);
            e.u32(offsets.len() as u32);
            for &off in offsets {
                e.u64(off);
            }
        })?;
        Decoder::new(&body).i32()
    }

    pub fn binder_recv(&mut self, domain: BinderDomain, vpid: i32) -> Result<Option<BinderMsg>, i32> {
        let (body, fds) = self.call(OP_BINDER_RECV, |e| {
            e.u8(domain as u8);
            e.i32(vpid);
        })?;
        let mut dec = Decoder::new(&body);
        if dec.u8()? == 0 {
            return Ok(None);
        }
        let is_reply = dec.u8()? != 0;
        let sender_vpid = dec.i32()?;
        let sender_uid = dec.u32()?;
        let target_ptr = dec.u64()?;
        let cookie = dec.u64()?;
        let code = dec.u32()?;
        let flags = dec.u32()?;
        let payload = dec.bytes()?.to_vec();
        let noff = dec.u32()? as usize;
        if noff > MAX_BINDER_OFFSETS || noff > dec.remaining() / 8 {
            return Err(-libc::EINVAL);
        }
        let mut offsets = Vec::with_capacity(noff);
        for _ in 0..noff {
            offsets.push(dec.u64()?);
        }
        let kind = if is_reply {
            if code == u32::MAX {
                BinderMsgKind::DeadReply
            } else {
                BinderMsgKind::Reply
            }
        } else {
            BinderMsgKind::Transaction
        };
        Ok(Some(BinderMsg {
            kind,
            is_reply,
            sender_vpid,
            sender_uid,
            target_ptr,
            cookie,
            code,
            flags,
            payload,
            offsets,
            sg_buf: Vec::new(),
            fds,
            has_more: false,
            spawn_looper: false,
            death_cookie: 0,
            async_token: 0,
            ref_events: Vec::new(),
        }))
    }

    pub fn binder_open_v2(
        &mut self,
        domain: BinderDomain,
        vpid: i32,
    ) -> Result<(u64, OwnedFd), i32> {
        let (body, mut fds) = self.call(OP_BINDER_OPEN_V2, |e| {
            e.u8(domain as u8);
            e.i32(vpid);
        })?;
        let client_id = Decoder::new(&body).u64()?;
        if fds.len() != 1 {
            return Err(-libc::EIO);
        }
        Ok((client_id, fds.remove(0)))
    }

    pub fn binder_close_v2(&mut self, domain: BinderDomain, client_id: u64) -> Result<(), i32> {
        self.call(OP_BINDER_CLOSE_V2, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
        })?;
        Ok(())
    }

    pub fn binder_set_max_threads_v2(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        max_threads: u32,
    ) -> Result<(), i32> {
        self.call(OP_BINDER_SET_MAX_THREADS_V2, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(vpid);
            e.u32(max_threads);
        })?;
        Ok(())
    }

    pub fn binder_set_context_mgr_v2(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
    ) -> Result<(), i32> {
        self.call(OP_BINDER_SET_CONTEXT_MGR_V2, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(vpid);
        })?;
        Ok(())
    }

    pub fn binder_looper(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        vtid: i32,
        op: BinderLooperOp,
    ) -> Result<(), i32> {
        self.call(OP_BINDER_LOOPER, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(vpid);
            e.i32(vtid);
            e.u8(op as u8);
        })?;
        Ok(())
    }

    pub fn binder_request_death(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        handle: u32,
        cookie: u64,
    ) -> Result<(), i32> {
        self.call(OP_BINDER_REQUEST_DEATH, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(vpid);
            e.u32(handle);
            e.u64(cookie);
        })?;
        Ok(())
    }

    pub fn binder_clear_death(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        handle: u32,
        cookie: u64,
    ) -> Result<(), i32> {
        self.call(OP_BINDER_CLEAR_DEATH, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(vpid);
            e.u32(handle);
            e.u64(cookie);
        })?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn binder_transact_v2(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        sender_vpid: i32,
        sender_vtid: i32,
        sender_uid: u32,
        target_handle: u32,
        code: u32,
        flags: u32,
        payload: &[u8],
        offsets: &[u64],
        sg_buf: &[u8],
        send_fds: &[i32],
    ) -> Result<i32, i32> {
        let (body, _) = self.call_with_fds(OP_BINDER_TRANSACT_V2, send_fds, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(sender_vpid);
            e.i32(sender_vtid);
            e.u32(sender_uid);
            e.u32(target_handle);
            e.u32(code);
            e.u32(flags);
            e.bytes(payload);
            e.u32(offsets.len() as u32);
            for &off in offsets {
                e.u64(off);
            }
            e.bytes(sg_buf);
        })?;
        Decoder::new(&body).i32()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn binder_reply_v2(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        sender_vpid: i32,
        sender_vtid: i32,
        sender_uid: u32,
        code: u32,
        flags: u32,
        payload: &[u8],
        offsets: &[u64],
        sg_buf: &[u8],
        send_fds: &[i32],
    ) -> Result<i32, i32> {
        let (body, _) = self.call_with_fds(OP_BINDER_REPLY_V2, send_fds, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(sender_vpid);
            e.i32(sender_vtid);
            e.u32(sender_uid);
            e.u32(code);
            e.u32(flags);
            e.bytes(payload);
            e.u32(offsets.len() as u32);
            for &off in offsets {
                e.u64(off);
            }
            e.bytes(sg_buf);
        })?;
        Decoder::new(&body).i32()
    }

    pub fn binder_recv_v2(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        vtid: i32,
    ) -> Result<Option<BinderMsg>, i32> {
        let (body, fds) = self.call(OP_BINDER_RECV_V2, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(vpid);
            e.i32(vtid);
        })?;
        let mut dec = Decoder::new(&body);
        if dec.u8()? == 0 {
            return Ok(None);
        }
        let kind = BinderMsgKind::from_u8(dec.u8()?)?;
        let is_reply = dec.u8()? != 0;
        let has_more = dec.u8()? != 0;
        let spawn_looper = dec.u8()? != 0;
        let sender_vpid = dec.i32()?;
        let sender_uid = dec.u32()?;
        let target_ptr = dec.u64()?;
        let cookie = dec.u64()?;
        let death_cookie = dec.u64()?;
        let code = dec.u32()?;
        let flags = dec.u32()?;
        let payload = dec.bytes()?.to_vec();
        let noff = dec.u32()? as usize;
        if noff > MAX_BINDER_OFFSETS || noff > dec.remaining() / 8 {
            return Err(-libc::EINVAL);
        }
        let mut offsets = Vec::with_capacity(noff);
        for _ in 0..noff {
            offsets.push(dec.u64()?);
        }
        let sg_buf = dec.bytes()?.to_vec();
        let nrefs = dec.u32()? as usize;
        // Minimum encoded BinderRefEvent: u64 + u64 + u8 = 17 bytes.
        if nrefs > 4096 || nrefs > dec.remaining() / 17 {
            return Err(-libc::EINVAL);
        }
        let mut ref_events = Vec::with_capacity(nrefs);
        for _ in 0..nrefs {
            let binder_ptr = dec.u64()?;
            let ref_cookie = dec.u64()?;
            let strong = dec.u8()? != 0;
            ref_events.push(BinderRefEvent {
                binder_ptr,
                cookie: ref_cookie,
                strong,
            });
        }
        let async_token = if dec.has_remaining() { dec.u64()? } else { 0 };
        Ok(Some(BinderMsg {
            kind,
            is_reply,
            sender_vpid,
            sender_uid,
            target_ptr,
            cookie,
            code,
            flags,
            payload,
            offsets,
            sg_buf,
            fds,
            has_more,
            spawn_looper,
            death_cookie,
            async_token,
            ref_events,
        }))
    }

    pub fn binder_async_done(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        async_token: u64,
    ) -> Result<(), i32> {
        self.call(OP_BINDER_ASYNC_DONE, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.u64(async_token);
        })?;
        Ok(())
    }

    pub fn binder_handle_ref(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        handle: u32,
        strong_delta: i32,
        weak_delta: i32,
    ) -> Result<(), i32> {
        self.call(OP_BINDER_HANDLE_REF, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(vpid);
            e.u32(handle);
            e.i32(strong_delta);
            e.i32(weak_delta);
        })?;
        Ok(())
    }

    pub fn binder_abort_txn(
        &mut self,
        domain: BinderDomain,
        client_id: u64,
        vpid: i32,
        vtid: i32,
    ) -> Result<(), i32> {
        self.call(OP_BINDER_ABORT_TXN, |e| {
            e.u8(domain as u8);
            e.u64(client_id);
            e.i32(vpid);
            e.i32(vtid);
        })?;
        Ok(())
    }

    pub fn set_host_exec_config(&mut self, config: &HostExecConfig) -> Result<(), i32> {
        self.call(OP_HOST_EXEC_SET_CONFIG, |e| {
            e.u32(config.policy as u32);
            e.u8(u8::from(config.allow_host_exec));
            e.u8(u8::from(config.network_isolated));
            e.u32(config.bind_mounts.len() as u32);
            for m in &config.bind_mounts {
                e.str(&m.host_path);
                e.str(&m.container_path);
                e.u8(u8::from(m.read_only));
                e.u8(u8::from(m.no_exec));
            }
            e.str_list(&config.allowed_unix_sockets);
            e.str_list(&config.allowed_mach_service_prefixes);
            e.host_exec_rlimits(&config.rlimits);
        })?;
        Ok(())
    }

    pub fn drop_host_exec_cap(&mut self, vpid: i32) -> Result<(), i32> {
        self.call(OP_HOST_EXEC_DROP_CAP, |e| {
            e.i32(vpid);
        })?;
        Ok(())
    }

    pub fn evaluate_host_exec(
        &mut self,
        vpid: i32,
        target_binary: Option<&str>,
    ) -> Result<HostExecDecision, i32> {
        let (body, _) = self.call(OP_HOST_EXEC_EVAL, |e| {
            e.i32(vpid);
            e.str(target_binary.unwrap_or(""));
        })?;
        let mut dec = Decoder::new(&body);
        let policy = HostExecPolicy::from_u32(dec.u32()?)?;
        let sbpl = dec.str()?;
        let rlimits = if dec.has_remaining() {
            dec.host_exec_rlimits()?
        } else {
            HostExecRlimits::default()
        };
        match policy {
            HostExecPolicy::Unrestricted => Ok(HostExecDecision::AllowUnrestricted),
            HostExecPolicy::Sandboxed => Ok(HostExecDecision::AllowSandboxed { sbpl, rlimits }),
            HostExecPolicy::Denied => Err(-libc::EPERM),
        }
    }

    pub fn register_native_child(
        &mut self,
        parent_vpid: i32,
        child_host_pid: i32,
        comm: &str,
        exe: &str,
    ) -> Result<i32, i32> {
        let (body, _) = self.call(OP_HOST_EXEC_REGISTER_CHILD, |e| {
            e.i32(parent_vpid);
            e.i32(child_host_pid);
            e.str(comm);
            e.str(exe);
        })?;
        Decoder::new(&body).i32()
    }

    pub fn macos_launch_app(
        &mut self,
        caller_vpid: i32,
        bundle_id: &str,
        app_path: &str,
        wayland_display: &str,
        args: &[String],
    ) -> Result<(i32, i32), i32> {
        let (body, _) = self.call(OP_MACOS_LAUNCH_APP, |e| {
            e.i32(caller_vpid);
            e.str(bundle_id);
            e.str(app_path);
            e.str(wayland_display);
            e.str_list(args);
        })?;
        let mut dec = Decoder::new(&body);
        let launched_host_pid = dec.i32()?;
        let registered_vpid = dec.i32()?;
        Ok((launched_host_pid, registered_vpid))
    }

    pub fn macos_list_launched(&mut self) -> Result<Vec<LaunchedMacApp>, i32> {
        let (body, _) = self.call(OP_MACOS_LIST_LAUNCHED, |_| {})?;
        let mut dec = Decoder::new(&body);
        let count = dec.u32()? as usize;
        if count > 4096 {
            return Err(-libc::EINVAL);
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(LaunchedMacApp {
                host_pid: dec.i32()?,
                vpid: dec.i32()?,
                bundle_id: dec.str()?,
                app_path: dec.str()?,
                wayland_display: dec.str()?,
            });
        }
        Ok(out)
    }

    pub fn drm_open(
        &mut self,
        kind: DrmNodeKind,
        uid: u32,
        pid: u32,
    ) -> Result<(u64, OwnedFd, OwnedFd), i32> {
        let (body, mut fds) = self.call(OP_DRM_OPEN, |e| {
            e.u8(drm_kind_to_u8(kind));
            e.u32(uid);
            e.u32(pid);
        })?;
        let fh = Decoder::new(&body).u64()?;
        if fds.len() != 2 {
            return Err(-libc::EIO);
        }
        let transfer_fd = fds.pop().ok_or(-libc::EIO)?;
        let wake_rfd = fds.pop().ok_or(-libc::EIO)?;
        Ok((fh, wake_rfd, transfer_fd))
    }

    pub fn drm_attach(&mut self, fh: u64) -> Result<(DrmNodeKind, OwnedFd), i32> {
        let (body, mut fds) = self.call(OP_DRM_ATTACH, |e| {
            e.u64(fh);
        })?;
        let kind = drm_kind_from_u8(Decoder::new(&body).u8()?)?;
        if fds.len() != 1 {
            return Err(-libc::EIO);
        }
        let wake_rfd = fds.pop().ok_or(-libc::EIO)?;
        Ok((kind, wake_rfd))
    }

    pub fn drm_attach_with_fd(
        &mut self,
        fh: u64,
        transfer_fd: i32,
    ) -> Result<(DrmNodeKind, OwnedFd), i32> {
        let (body, mut fds) = self.call_with_fds(OP_DRM_ATTACH, &[transfer_fd], |e| {
            e.u64(fh);
        })?;
        let kind = drm_kind_from_u8(Decoder::new(&body).u8()?)?;
        if fds.len() != 1 {
            return Err(-libc::EIO);
        }
        let wake_rfd = fds.pop().ok_or(-libc::EIO)?;
        Ok((kind, wake_rfd))
    }

    pub fn drm_close(&mut self, fh: u64) -> Result<(), i32> {
        self.call(OP_DRM_CLOSE, |e| {
            e.u64(fh);
        })?;
        Ok(())
    }

    pub fn drm_transfer_ref(&mut self, fh: u64, delta: i32) -> Result<(), i32> {
        if delta != 1 && delta != -1 {
            return Err(-libc::EINVAL);
        }
        self.call(OP_DRM_TRANSFER_REF, |e| {
            e.u64(fh);
            e.i32(delta);
        })?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn drm_ioctl(
        &mut self,
        fh: u64,
        uid: u32,
        pid: u32,
        cmd: u32,
        arg: u64,
        out_size: u32,
        in_data: &[u8],
        prime_token: &[u8],
        prime_host_fd: Option<i32>,
    ) -> Result<DrmIoctlReply, i32> {
        let send_fds: Vec<i32> = prime_host_fd.into_iter().collect();
        let (body, mut fds) = self.call_with_fds(OP_DRM_IOCTL, &send_fds, |e| {
            e.u64(fh);
            e.u32(uid);
            e.u32(pid);
            e.u32(cmd);
            e.u64(arg);
            e.u32(out_size);
            e.bytes(in_data);
            e.bytes(prime_token);
        })?;
        let mut dec = Decoder::new(&body);
        match dec.u8()? {
            0 => {
                let result = dec.i32()?;
                let out_data = dec.bytes()?.to_vec();
                Ok(DrmIoctlReply::Done { result, out_data })
            }
            1 => {
                let n_in = dec.u32()? as usize;
                if n_in > 256 {
                    return Err(-libc::EINVAL);
                }
                let mut input = Vec::with_capacity(n_in);
                for _ in 0..n_in {
                    input.push(IoVec {
                        base: dec.u64()?,
                        len: dec.u64()?,
                    });
                }
                let n_out = dec.u32()? as usize;
                if n_out > 256 {
                    return Err(-libc::EINVAL);
                }
                let mut output = Vec::with_capacity(n_out);
                for _ in 0..n_out {
                    output.push(IoVec {
                        base: dec.u64()?,
                        len: dec.u64()?,
                    });
                }
                Ok(DrmIoctlReply::Retry { input, output })
            }
            2 => {
                let result = dec.i32()?;
                let out_data = dec.bytes()?.to_vec();
                let is_dumb = dec.u8()? != 0;
                let flags = dec.u32()?;
                let gem_id = dec.u64()?;
                let dumb_size = dec.u64()?;
                let token_bytes = dec.bytes()?.to_vec();
                if fds.len() != 1 {
                    return Err(-libc::EIO);
                }
                let fd = fds.remove(0);
                Ok(DrmIoctlReply::PrimeExportDone {
                    result,
                    out_data,
                    export: PrimeExportInfo {
                        fd,
                        is_dumb,
                        flags,
                        gem_id,
                        dumb_size,
                        token_bytes,
                    },
                })
            }
            _ => Err(-libc::EINVAL),
        }
    }

    pub fn drm_read_events(&mut self, fh: u64, max_bytes: u32) -> Result<Vec<u8>, i32> {
        let (body, _) = self.call(OP_DRM_READ_EVENTS, |e| {
            e.u64(fh);
            e.u32(max_bytes);
        })?;
        Ok(Decoder::new(&body).bytes()?.to_vec())
    }

    pub fn drm_poll_fd(&mut self, fh: u64) -> Result<u32, i32> {
        let (body, _) = self.call(OP_DRM_POLL_FD, |e| {
            e.u64(fh);
        })?;
        Decoder::new(&body).u32()
    }

    pub fn drm_dumb_mmap(&mut self, fh: u64, offset: u64) -> Result<DrmDumbMmapInfo, i32> {
        let (body, mut fds) = self.call(OP_DRM_DUMB_MMAP, |e| {
            e.u64(fh);
            e.u64(offset);
        })?;
        if fds.len() != 1 {
            return Err(-libc::EIO);
        }
        let mut dec = Decoder::new(&body);
        Ok(DrmDumbMmapInfo {
            gem_id: dec.u64()?,
            width: dec.u32()?,
            height: dec.u32()?,
            bpp: dec.u32()?,
            pitch: dec.u32()?,
            size: dec.u64()?,
            mmap_offset: dec.u64()?,
            backing_fd: fds.remove(0),
        })
    }

    pub fn evdev_open(&mut self, kind: EvdevKind) -> Result<(u64, OwnedFd, OwnedFd), i32> {
        let (body, mut fds) = self.call(OP_EVDEV_OPEN, |e| {
            e.u8(kind as u8);
        })?;
        let id = Decoder::new(&body).u64()?;
        if fds.len() != 2 {
            return Err(-libc::EIO);
        }
        let transfer_fd = fds.pop().ok_or(-libc::EIO)?;
        let wake_rfd = fds.pop().ok_or(-libc::EIO)?;
        Ok((id, wake_rfd, transfer_fd))
    }

    pub fn evdev_attach(&mut self, id: u64) -> Result<(EvdevKind, OwnedFd), i32> {
        let (body, mut fds) = self.call(OP_EVDEV_ATTACH, |e| {
            e.u64(id);
        })?;
        let kind = EvdevKind::from_u8(Decoder::new(&body).u8()?)?;
        if fds.len() != 1 {
            return Err(-libc::EIO);
        }
        let wake_rfd = fds.pop().ok_or(-libc::EIO)?;
        Ok((kind, wake_rfd))
    }

    pub fn evdev_attach_with_fd(
        &mut self,
        id: u64,
        transfer_fd: i32,
    ) -> Result<(EvdevKind, OwnedFd), i32> {
        let (body, mut fds) = self.call_with_fds(OP_EVDEV_ATTACH, &[transfer_fd], |e| {
            e.u64(id);
        })?;
        let kind = EvdevKind::from_u8(Decoder::new(&body).u8()?)?;
        if fds.len() != 1 {
            return Err(-libc::EIO);
        }
        let wake_rfd = fds.pop().ok_or(-libc::EIO)?;
        Ok((kind, wake_rfd))
    }

    pub fn evdev_close(&mut self, id: u64) -> Result<(), i32> {
        self.call(OP_EVDEV_CLOSE, |e| {
            e.u64(id);
        })?;
        Ok(())
    }

    pub fn evdev_transfer_ref(&mut self, id: u64, delta: i32) -> Result<(), i32> {
        if delta != 1 && delta != -1 {
            return Err(-libc::EINVAL);
        }
        self.call(OP_EVDEV_TRANSFER_REF, |e| {
            e.u64(id);
            e.i32(delta);
        })?;
        Ok(())
    }

    pub fn evdev_ioctl(
        &mut self,
        id: u64,
        cmd: u32,
        in_data: &[u8],
        out_cap: u32,
    ) -> Result<(i32, Vec<u8>), i32> {
        let (body, _) = self.call(OP_EVDEV_IOCTL, |e| {
            e.u64(id);
            e.u32(cmd);
            e.bytes(in_data);
            e.u32(out_cap);
        })?;
        let mut dec = Decoder::new(&body);
        let result = dec.i32()?;
        let out_data = dec.bytes()?.to_vec();
        Ok((result, out_data))
    }

    pub fn evdev_read(&mut self, id: u64, max_bytes: u32) -> Result<Vec<u8>, i32> {
        let (body, _) = self.call(OP_EVDEV_READ, |e| {
            e.u64(id);
            e.u32(max_bytes);
        })?;
        Ok(Decoder::new(&body).bytes()?.to_vec())
    }

    pub fn evdev_poll(&mut self, id: u64) -> Result<u32, i32> {
        let (body, _) = self.call(OP_EVDEV_POLL, |e| {
            e.u64(id);
        })?;
        Decoder::new(&body).u32()
    }

    pub fn evdev_inject_key(&mut self, code: u16, pressed: bool) -> Result<(), i32> {
        self.call(OP_EVDEV_INJECT, |e| {
            e.u8(EVDEV_INJECT_KEY);
            e.u16(code);
            e.u8(u8::from(pressed));
        })?;
        Ok(())
    }

    pub fn evdev_inject_abs_motion(&mut self, abs_x: i32, abs_y: i32) -> Result<(), i32> {
        self.call(OP_EVDEV_INJECT, |e| {
            e.u8(EVDEV_INJECT_ABS_MOTION);
            e.i32(abs_x);
            e.i32(abs_y);
        })?;
        Ok(())
    }

    pub fn evdev_inject_button(&mut self, code: u16, pressed: bool) -> Result<(), i32> {
        self.call(OP_EVDEV_INJECT, |e| {
            e.u8(EVDEV_INJECT_BUTTON);
            e.u16(code);
            e.u8(u8::from(pressed));
        })?;
        Ok(())
    }

    pub fn uevent_subscribe(&mut self, nl_groups: u32) -> Result<OwnedFd, i32> {
        let (_, mut fds) = self.call(OP_UEVENT_SUBSCRIBE, |e| {
            e.u32(nl_groups);
        })?;
        if fds.len() != 1 {
            return Err(-libc::EIO);
        }
        Ok(fds.remove(0))
    }

    pub fn route_subscribe(
        &mut self,
        sub_id: u64,
        nl_groups: u32,
        reply_fd: Option<i32>,
    ) -> Result<u64, i32> {
        let fd_buf = [reply_fd.unwrap_or(-1)];
        let send_fds: &[i32] = if reply_fd.is_some_and(|fd| fd >= 0) {
            &fd_buf[..1]
        } else {
            &[]
        };
        let (body, _) = self.call_with_fds(OP_ROUTE_SUBSCRIBE, send_fds, |e| {
            e.u64(sub_id);
            e.u32(nl_groups);
        })?;
        Decoder::new(&body).u64()
    }

    pub fn route_broadcast(&mut self, group_bit: u32, payload: &[u8]) -> Result<u32, i32> {
        let (body, _) = self.call(OP_ROUTE_BROADCAST, |e| {
            e.u32(group_bit);
            e.bytes(payload);
        })?;
        Decoder::new(&body).u32()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::ContainerDaemon;
    use std::os::fd::AsFd;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_sock(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("wc-hl-mgr-{tag}-{}-{nanos}.sock", std::process::id()))
    }

    #[test]
    fn isolated_containers_and_systemd_cgroup_watch_e2e() {
        let s1 = tmp_sock("c1");
        let s2 = tmp_sock("c2");
        let d1 = ContainerDaemon::spawn("desktop".into(), s1.clone()).unwrap();
        let d2 = ContainerDaemon::spawn("lepton".into(), s2.clone()).unwrap();

        let mut c1_init = ContainerClient::connect(&s1).unwrap();
        let mut c2_init = ContainerClient::connect(&s2).unwrap();
        assert_eq!(c1_init.ping().unwrap(), "desktop");
        assert_eq!(c2_init.ping().unwrap(), "lepton");

        let p1 = c1_init
            .register_process(
                std::process::id() as i32,
                None,
                0,
                "systemd",
                "/sbin/init",
                &["/sbin/init".into()],
            )
            .unwrap();
        assert_eq!(p1, 1);

        // Container 2 is completely isolated: its PID 1 is separate and sees no c1 cgroups.
        let p2_init = c2_init
            .register_process(200, None, 0, "init", "/system/bin/init", &[])
            .unwrap();
        assert_eq!(p2_init, 1);

        c1_init.cgroup_mkdir("/system.slice").unwrap();
        c1_init.cgroup_mkdir("/system.slice/pipewire.service").unwrap();
        assert_eq!(c2_init.cgroup_stat("/system.slice"), Err(-libc::ENOENT));

        let watch_fd = c1_init.cgroup_watch("/system.slice/pipewire.service").unwrap();

        // Spawn a worker in a second client connection (simulating a second hl box).
        let mut c1_pw = ContainerClient::connect(&s1).unwrap();
        let pw_pid = c1_pw
            .register_process(101, Some(1), 0, "pipewire", "/usr/bin/pipewire", &[])
            .unwrap();
        c1_init
            .cgroup_write(1, "/system.slice/pipewire.service/cgroup.procs", format!("{pw_pid}\n").as_bytes())
            .unwrap();

        // Watch fd immediately wakes on populated 0 -> 1.
        let mut pfd = [wc_unix_ipc::PollEntry::new(watch_fd.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 200).unwrap(), 1);
        let mut byte = [0u8; 8];
        // SAFETY: The destination buffer is writable for the requested byte count.
        let n = unsafe { libc::read(watch_fd.as_raw_fd(), byte.as_mut_ptr().cast(), byte.len()) };
        assert!(n >= 1);

        // PipeWire creates a local peer-to-peer CrossEventFd; probe_backing_fd
        // identifies it for direct 3-FD SCM_RIGHTS adoption without manager RPCs.
        let efd_pw = CrossEventFd::new_local(0, 0).unwrap();
        let efd_id = efd_pw.id();
        assert_ne!(efd_id, 0);
        assert_eq!(
            CrossEventFd::probe_backing_fd(efd_pw.backing_raw_fd()),
            Some(efd_id)
        );
        let (b_fd, r_fd, w_fd) = efd_pw.try_clone_fds().unwrap();
        let efd_app = CrossEventFd::from_fds(b_fd, r_fd, w_fd).unwrap();
        efd_app.write(5).unwrap();
        assert_eq!(efd_pw.try_read().unwrap(), 5);

        // Simulate PipeWire process crashing (dropping its socket without OP_EXIT).
        drop(c1_pw);

        // Watch fd wakes on populated 1 -> 0 after automatic crash cleanup!
        pfd[0].revents = 0;
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 500).unwrap(), 1);
        let ev_txt = String::from_utf8(
            c1_init
                .cgroup_read("/system.slice/pipewire.service/cgroup.events")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ev_txt, "populated 0\nfrozen 0\n");

        // systemd (PID 1) can reap the crashed service process (status 9 = SIGKILL).
        assert_eq!(c1_init.wait_child(1, -1).unwrap(), Some((pw_pid, 9)));

        drop(d1);
        drop(d2);
    }

    #[test]
    fn binder_cross_box_service_and_fd_passing_e2e() {
        use crate::binder::{BINDER_TYPE_FD, FLAT_BINDER_OBJ_SIZE, TF_ACCEPT_FDS};

        let sock = tmp_sock("binder");
        let daemon = ContainerDaemon::spawn("lepton-arm".into(), sock.clone()).unwrap();

        let mut mgr = ContainerClient::connect(&sock).unwrap();
        let mgr_pid = mgr
            .register_process(500, None, 0, "servicemanager", "/system/bin/servicemanager", &[])
            .unwrap();
        let mgr_wake = mgr.binder_open(BinderDomain::Binder, mgr_pid).unwrap();
        mgr.binder_set_context_mgr(BinderDomain::Binder, mgr_pid).unwrap();

        let mut app = ContainerClient::connect(&sock).unwrap();
        let app_pid = app
            .register_process(501, None, 0, "android-app", "/system/bin/app_process64", &[])
            .unwrap();
        let app_wake = app.binder_open(BinderDomain::Binder, app_pid).unwrap();

        // App sends a synchronous Binder transaction with an attached pipe fd to servicemanager.
        let mut pipe_fds = [0i32; 2];
        // SAFETY: The output array contains exactly two writable descriptor slots.
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        assert_eq!(
            // SAFETY: The source buffer is readable for the supplied byte count.
            unsafe { libc::write(pipe_fds[1], b"lepton".as_ptr().cast(), 6) },
            6
        );
        let mut obj = [0u8; FLAT_BINDER_OBJ_SIZE];
        obj[0..4].copy_from_slice(&BINDER_TYPE_FD.to_le_bytes());
        app.binder_transact(
            BinderDomain::Binder,
            app_pid,
            1000,
            0,
            42,
            TF_ACCEPT_FDS,
            &obj,
            &[0],
            &[pipe_fds[0]],
        )
        .unwrap();
        // SAFETY: This scope owns the raw descriptor and does not use it after close.
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }

        let mut pfd = [wc_unix_ipc::PollEntry::new(mgr_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 200).unwrap(), 1);
        let msg = mgr
            .binder_recv(BinderDomain::Binder, mgr_pid)
            .unwrap()
            .unwrap();
        assert!(!msg.is_reply);
        assert_eq!(msg.code, 42);
        assert_eq!(msg.fds.len(), 1);
        let mut buf = [0u8; 6];
        assert_eq!(
            // SAFETY: The destination buffer is writable for the requested byte count.
            unsafe { libc::read(msg.fds[0].as_raw_fd(), buf.as_mut_ptr().cast(), 6) },
            6
        );
        assert_eq!(&buf, b"lepton");

        // Manager sends synchronous reply; app wakes and receives it.
        mgr.binder_reply(
            BinderDomain::Binder,
            mgr_pid,
            0,
            0,
            0,
            b"READY".as_slice(),
            &[],
            &[],
        )
        .unwrap();
        let mut apfd = [wc_unix_ipc::PollEntry::new(app_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut apfd, 200).unwrap(), 1);
        let rep = app
            .binder_recv(BinderDomain::Binder, app_pid)
            .unwrap()
            .unwrap();
        assert!(rep.is_reply);
        assert_eq!(rep.payload, b"READY");

        drop(daemon);
    }

    #[test]
    fn macos_launch_app_and_list_launched_and_cap_denial_e2e() {
        let sock = tmp_sock("macos-launch");
        let daemon = ContainerDaemon::spawn("desktop-macos".into(), sock.clone()).unwrap();

        let mut client = ContainerClient::connect(&sock).unwrap();
        let p1 = client
            .register_process(1000, None, 0, "kwin_wayland", "/usr/bin/kwin_wayland", &[])
            .unwrap();
        let p2 = client
            .register_process(1001, Some(p1), 0, "sandboxed", "/usr/bin/sandboxed", &[])
            .unwrap();

        // Default container policy is Denied -> -EPERM.
        assert_eq!(
            client.macos_launch_app(
                p1,
                "com.apple.calculator",
                "/System/Applications/Calculator.app",
                "wayland-0",
                &[],
            ),
            Err(-libc::EPERM)
        );
        assert!(client.macos_list_launched().unwrap().is_empty());

        // Enable sandboxed host-exec on the container.
        client
            .set_host_exec_config(&HostExecConfig {
                policy: HostExecPolicy::Sandboxed,
                allow_host_exec: true,
                network_isolated: false,
                ..HostExecConfig::default()
            })
            .unwrap();

        // Invalid app paths rejected with -EINVAL.
        assert_eq!(
            client.macos_launch_app(p1, "com.bad.notapp", "/usr/bin/sh", "wayland-0", &[]),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            client.macos_launch_app(p1, "com.bad.rel", "Calculator.app", "wayland-0", &[]),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            client.macos_launch_app(
                p1,
                "com.bad.trav",
                "/Applications/../Evil.app",
                "wayland-0",
                &[],
            ),
            Err(-libc::EINVAL)
        );

        // Move p1 into a dedicated cgroup so we can verify cgroup.kill tracks the launched app.
        client.cgroup_mkdir("/apps.slice").unwrap();
        client
            .cgroup_write(p1, "/apps.slice/cgroup.procs", format!("{p1}\n").as_bytes())
            .unwrap();

        // Valid launch succeeds, registers native child in caller's cgroup, and records entry.
        let (host_pid, reg_vpid) = client
            .macos_launch_app(
                p1,
                "com.apple.calculator",
                "/System/Applications/Calculator.app",
                "wayland-0",
                &["--open".into(), "demo.txt".into()],
            )
            .unwrap();
        assert!(host_pid > 0);
        assert!(reg_vpid > p2);
        assert_eq!(client.resolve_host_pid(reg_vpid).unwrap(), host_pid);

        let launched = client.macos_list_launched().unwrap();
        assert_eq!(
            launched,
            vec![LaunchedMacApp {
                host_pid,
                vpid: reg_vpid,
                bundle_id: "com.apple.calculator".into(),
                app_path: "/System/Applications/Calculator.app".into(),
                wayland_display: "wayland-0".into(),
            }]
        );

        // cgroup.kill on /apps.slice returns both p1's host PID and the launched app's host PID.
        let kills = client.cgroup_write(p1, "/apps.slice/cgroup.kill", b"1").unwrap();
        assert!(kills.contains(&host_pid));

        // Dropping WC_HL_CAP_MACOS_EXEC on p2 denies launch with -EPERM.
        client.drop_host_exec_cap(p2).unwrap();
        assert_eq!(
            client.macos_launch_app(
                p2,
                "com.apple.TextEdit",
                "/System/Applications/TextEdit.app",
                "wayland-0",
                &[],
            ),
            Err(-libc::EPERM)
        );

        // p1 still holds WC_HL_CAP_MACOS_EXEC and can launch another app.
        let (host_pid2, reg_vpid2) = client
            .macos_launch_app(
                p1,
                "com.apple.TextEdit",
                "/System/Applications/TextEdit.app",
                "wayland-1",
                &[],
            )
            .unwrap();
        assert!(host_pid2 > 0);
        assert_ne!(host_pid2, host_pid);
        assert_ne!(reg_vpid2, reg_vpid);
        assert_eq!(client.macos_list_launched().unwrap().len(), 2);

        drop(daemon);
    }

    #[test]
    fn binder_v2_hidl_scatter_gather_ptr_fda_native_handle_e2e() {
        use crate::binder::{
            BINDER_BUFFER_OBJ_SIZE, BINDER_FD_ARRAY_OBJ_SIZE, BINDER_TYPE_FDA, BINDER_TYPE_PTR,
            TF_ACCEPT_FDS,
        };

        let sock = tmp_sock("binder-sg");
        let daemon = ContainerDaemon::spawn("android13".into(), sock.clone()).unwrap();

        let mut hwmgr = ContainerClient::connect(&sock).unwrap();
        let hwmgr_pid = hwmgr
            .register_process(600, None, 0, "hwservicemanager", "/system/bin/hwservicemanager", &[])
            .unwrap();
        let (hw_cid, hw_wake) = hwmgr
            .binder_open_v2(BinderDomain::HwBinder, hwmgr_pid)
            .unwrap();
        hwmgr
            .binder_set_context_mgr_v2(BinderDomain::HwBinder, hw_cid, hwmgr_pid)
            .unwrap();

        let mut gralloc = ContainerClient::connect(&sock).unwrap();
        let gr_pid = gralloc
            .register_process(601, None, 0, "allocator", "/vendor/bin/hw/allocator", &[])
            .unwrap();
        let (gr_cid, _gr_wake) = gralloc
            .binder_open_v2(BinderDomain::HwBinder, gr_pid)
            .unwrap();

        // Build 3 pipes representing gralloc buffer + fence fds in a native_handle_t.
        let mut raw_read_fds = Vec::new();
        let mut raw_write_fds = Vec::new();
        for tag in [b"bufA", b"bufB", b"sync"] {
            let mut p = [0i32; 2];
            // SAFETY: The output array contains exactly two writable descriptor slots.
            assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
            assert_eq!(
                // SAFETY: The source buffer is readable for the supplied byte count.
                unsafe { libc::write(p[1], tag.as_ptr().cast(), tag.len()) },
                tag.len() as isize
            );
            raw_read_fds.push(p[0]);
            raw_write_fds.push(p[1]);
        }

        // Payload: BINDER_TYPE_PTR (40 bytes) + BINDER_TYPE_FDA (32 bytes).
        let mut payload = vec![0u8; BINDER_BUFFER_OBJ_SIZE + BINDER_FD_ARRAY_OBJ_SIZE];
        payload[0..4].copy_from_slice(&BINDER_TYPE_PTR.to_le_bytes());
        payload[8..16].copy_from_slice(&0x1234_0000u64.to_le_bytes()); // buffer ptr
        payload[16..24].copy_from_slice(&32u64.to_le_bytes()); // length = 32 (native_handle_t)

        let fda_off = BINDER_BUFFER_OBJ_SIZE;
        payload[fda_off..fda_off + 4].copy_from_slice(&BINDER_TYPE_FDA.to_le_bytes());
        payload[fda_off + 8..fda_off + 16].copy_from_slice(&3u64.to_le_bytes()); // num_fds
        payload[fda_off + 16..fda_off + 24].copy_from_slice(&0u64.to_le_bytes()); // parent = 0
        payload[fda_off + 24..fda_off + 32].copy_from_slice(&12u64.to_le_bytes()); // parent_offset = 12

        // native_handle_t: version=12, numFds=3, numInts=2, data[0..3]=fds, data[3..5]=ints
        let mut sg_buf = vec![0u8; 32];
        sg_buf[0..4].copy_from_slice(&12u32.to_le_bytes());
        sg_buf[4..8].copy_from_slice(&3u32.to_le_bytes());
        sg_buf[8..12].copy_from_slice(&2u32.to_le_bytes());
        sg_buf[24..28].copy_from_slice(&1920u32.to_le_bytes()); // width
        sg_buf[28..32].copy_from_slice(&1080u32.to_le_bytes()); // height

        gralloc
            .binder_transact_v2(
                BinderDomain::HwBinder,
                gr_cid,
                gr_pid,
                6011,
                1000,
                0,
                1,
                TF_ACCEPT_FDS,
                &payload,
                &[0, fda_off as u64],
                &sg_buf,
                &raw_read_fds,
            )
            .unwrap();
        for fd in raw_read_fds.into_iter().chain(raw_write_fds) {
            // SAFETY: This scope owns the raw descriptor and does not use it after close.
            unsafe { libc::close(fd) };
        }

        let mut pfd = [wc_unix_ipc::PollEntry::new(hw_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 200).unwrap(), 1);
        let msg = hwmgr
            .binder_recv_v2(BinderDomain::HwBinder, hw_cid, hwmgr_pid, 6001)
            .unwrap()
            .unwrap();
        assert_eq!(msg.kind, BinderMsgKind::Transaction);
        assert_eq!(msg.fds.len(), 3);
        assert_eq!(u32::from_le_bytes(msg.sg_buf[12..16].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(msg.sg_buf[16..20].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(msg.sg_buf[20..24].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(msg.sg_buf[24..28].try_into().unwrap()), 1920);
        assert_eq!(u32::from_le_bytes(msg.sg_buf[28..32].try_into().unwrap()), 1080);

        for (i, expected) in [b"bufA", b"bufB", b"sync"].iter().enumerate() {
            let mut b = [0u8; 4];
            assert_eq!(
                // SAFETY: The destination buffer is writable for the requested byte count.
                unsafe { libc::read(msg.fds[i].as_raw_fd(), b.as_mut_ptr().cast(), 4) },
                4
            );
            assert_eq!(&b, *expected);
        }

        drop(daemon);
    }

    #[test]
    fn binder_v2_multithreaded_sync_nested_callback_and_spawn_looper_e2e() {
        use crate::binder::{BINDER_TYPE_BINDER, FLAT_BINDER_OBJ_SIZE};

        let sock = tmp_sock("binder-mt");
        let daemon = ContainerDaemon::spawn("android13-mt".into(), sock.clone()).unwrap();

        let mut sf = ContainerClient::connect(&sock).unwrap();
        let sf_pid = sf
            .register_process(700, None, 0, "surfaceflinger", "/system/bin/surfaceflinger", &[])
            .unwrap();
        let (sf_cid, _sf_wake) = sf.binder_open_v2(BinderDomain::Binder, sf_pid).unwrap();
        sf.binder_set_context_mgr_v2(BinderDomain::Binder, sf_cid, sf_pid)
            .unwrap();
        sf.binder_set_max_threads_v2(BinderDomain::Binder, sf_cid, sf_pid, 4)
            .unwrap();
        sf.binder_looper(BinderDomain::Binder, sf_cid, sf_pid, 7001, BinderLooperOp::Enter)
            .unwrap();

        let mut app = ContainerClient::connect(&sock).unwrap();
        let app_pid = app
            .register_process(701, None, 0, "system_server", "/system/bin/app_process64", &[])
            .unwrap();
        let (app_cid, _app_wake) = app.binder_open_v2(BinderDomain::Binder, app_pid).unwrap();

        // Thread 7011 sends a callback node; thread 7012 sends a concurrent request.
        let mut cb_obj = [0u8; FLAT_BINDER_OBJ_SIZE];
        cb_obj[0..4].copy_from_slice(&BINDER_TYPE_BINDER.to_le_bytes());
        cb_obj[8..16].copy_from_slice(&0xfeed_0001u64.to_le_bytes());
        cb_obj[16..24].copy_from_slice(&0xcafe_0002u64.to_le_bytes());

        app.binder_transact_v2(
            BinderDomain::Binder,
            app_cid,
            app_pid,
            7011,
            1000,
            0,
            10,
            0,
            &cb_obj,
            &[0],
            &[],
            &[],
        )
        .unwrap();
        app.binder_transact_v2(
            BinderDomain::Binder,
            app_cid,
            app_pid,
            7012,
            1000,
            0,
            20,
            0,
            b"t2-req",
            &[],
            &[],
            &[],
        )
        .unwrap();

        // SF looper 7001 receives t1 -> all loopers busy -> spawn_looper == true, has_more == true.
        let m1 = sf
            .binder_recv_v2(BinderDomain::Binder, sf_cid, sf_pid, 7001)
            .unwrap()
            .unwrap();
        assert!(m1.spawn_looper);
        assert!(m1.has_more);
        let cb_handle = u64::from_le_bytes(m1.payload[8..16].try_into().unwrap()) as u32;

        // SF spawns looper 7002 and handles t2 first, replying out-of-order.
        sf.binder_looper(
            BinderDomain::Binder,
            sf_cid,
            sf_pid,
            7002,
            BinderLooperOp::Register,
        )
        .unwrap();
        let m2 = sf
            .binder_recv_v2(BinderDomain::Binder, sf_cid, sf_pid, 7002)
            .unwrap()
            .unwrap();
        assert_eq!(m2.payload, b"t2-req");
        assert!(!m2.has_more);
        sf.binder_reply_v2(
            BinderDomain::Binder,
            sf_cid,
            sf_pid,
            7002,
            0,
            0,
            0,
            b"t2-rep",
            &[],
            &[],
            &[],
        )
        .unwrap();

        // App thread 7011 drains its RefNotify, then receives nothing (cannot steal t2-rep!).
        let rn = app
            .binder_recv_v2(BinderDomain::Binder, app_cid, app_pid, 7011)
            .unwrap()
            .unwrap();
        assert_eq!(rn.kind, BinderMsgKind::RefNotify);
        assert_eq!(
            rn.ref_events,
            vec![
                BinderRefEvent {
                    binder_ptr: 0xfeed_0001,
                    cookie: 0xcafe_0002,
                    strong: false,
                },
                BinderRefEvent {
                    binder_ptr: 0xfeed_0001,
                    cookie: 0xcafe_0002,
                    strong: true,
                },
            ]
        );
        assert!(
            app.binder_recv_v2(BinderDomain::Binder, app_cid, app_pid, 7011)
                .unwrap()
                .is_none()
        );

        // App thread 7012 receives its exact reply.
        let r2 = app
            .binder_recv_v2(BinderDomain::Binder, app_cid, app_pid, 7012)
            .unwrap()
            .unwrap();
        assert_eq!(r2.kind, BinderMsgKind::Reply);
        assert_eq!(r2.payload, b"t2-rep");

        // SF 7001 does nested callback to app via cb_handle -> delivered to app thread 7011!
        sf.binder_transact_v2(
            BinderDomain::Binder,
            sf_cid,
            sf_pid,
            7001,
            0,
            cb_handle,
            77,
            0,
            b"vsync-cb",
            &[],
            &[],
            &[],
        )
        .unwrap();
        let cb = app
            .binder_recv_v2(BinderDomain::Binder, app_cid, app_pid, 7011)
            .unwrap()
            .unwrap();
        assert_eq!(cb.kind, BinderMsgKind::Transaction);
        assert_eq!(cb.target_ptr, 0xfeed_0001);
        assert_eq!(cb.cookie, 0xcafe_0002);
        assert_eq!(cb.payload, b"vsync-cb");
        app.binder_reply_v2(
            BinderDomain::Binder,
            app_cid,
            app_pid,
            7011,
            1000,
            0,
            0,
            b"vsync-ack",
            &[],
            &[],
            &[],
        )
        .unwrap();

        let cb_rep = sf
            .binder_recv_v2(BinderDomain::Binder, sf_cid, sf_pid, 7001)
            .unwrap()
            .unwrap();
        assert_eq!(cb_rep.kind, BinderMsgKind::Reply);
        assert_eq!(cb_rep.payload, b"vsync-ack");

        sf.binder_reply_v2(
            BinderDomain::Binder,
            sf_cid,
            sf_pid,
            7001,
            0,
            0,
            0,
            b"t1-done",
            &[],
            &[],
            &[],
        )
        .unwrap();
        let r1 = app
            .binder_recv_v2(BinderDomain::Binder, app_cid, app_pid, 7011)
            .unwrap()
            .unwrap();
        assert_eq!(r1.kind, BinderMsgKind::Reply);
        assert_eq!(r1.payload, b"t1-done");

        drop(daemon);
    }

    #[test]
    fn binder_v2_death_notification_on_owner_crash_e2e() {
        use crate::binder::{BINDER_TYPE_BINDER, FLAT_BINDER_OBJ_SIZE, TF_ONE_WAY};

        let sock = tmp_sock("binder-death");
        let daemon = ContainerDaemon::spawn("android13-death".into(), sock.clone()).unwrap();

        let mut mgr = ContainerClient::connect(&sock).unwrap();
        let mgr_pid = mgr
            .register_process(800, None, 0, "servicemanager", "/system/bin/servicemanager", &[])
            .unwrap();
        let (mgr_cid, mgr_wake) = mgr.binder_open_v2(BinderDomain::Binder, mgr_pid).unwrap();
        mgr.binder_set_context_mgr_v2(BinderDomain::Binder, mgr_cid, mgr_pid)
            .unwrap();

        let mut svc = ContainerClient::connect(&sock).unwrap();
        let svc_pid = svc
            .register_process(801, None, 0, "hwcomposer", "/vendor/bin/hwcomposer", &[])
            .unwrap();
        let (svc_cid, _svc_wake) = svc.binder_open_v2(BinderDomain::Binder, svc_pid).unwrap();

        let mut obj = [0u8; FLAT_BINDER_OBJ_SIZE];
        obj[0..4].copy_from_slice(&BINDER_TYPE_BINDER.to_le_bytes());
        obj[8..16].copy_from_slice(&0x9999u64.to_le_bytes());
        obj[16..24].copy_from_slice(&0x8888u64.to_le_bytes());
        svc.binder_transact_v2(
            BinderDomain::Binder,
            svc_cid,
            svc_pid,
            8011,
            1000,
            0,
            1,
            TF_ONE_WAY,
            &obj,
            &[0],
            &[],
            &[],
        )
        .unwrap();

        let reg = mgr
            .binder_recv_v2(BinderDomain::Binder, mgr_cid, mgr_pid, 8001)
            .unwrap()
            .unwrap();
        let svc_handle = u64::from_le_bytes(reg.payload[8..16].try_into().unwrap()) as u32;

        // Drain mgr_wake before subscribing.
        let mut drain = [0u8; 64];
        // SAFETY: The destination buffer is writable for the requested byte count.
        while unsafe { libc::read(mgr_wake.as_raw_fd(), drain.as_mut_ptr().cast(), drain.len()) }
            > 0
        {}

        let death_cookie = 0x1337_c0de_dead_0042u64;
        mgr.binder_request_death(
            BinderDomain::Binder,
            mgr_cid,
            mgr_pid,
            svc_handle,
            death_cookie,
        )
        .unwrap();

        // Simulate hwcomposer crashing (drop socket without OP_EXIT or binder_close).
        drop(svc);

        let mut pfd = [wc_unix_ipc::PollEntry::new(mgr_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 500).unwrap(), 1);
        let msg = mgr
            .binder_recv_v2(BinderDomain::Binder, mgr_cid, mgr_pid, 8001)
            .unwrap()
            .unwrap();
        assert_eq!(msg.kind, BinderMsgKind::DeadBinder);
        assert_eq!(msg.death_cookie, death_cookie);
        assert_eq!(msg.cookie, death_cookie);

        drop(daemon);
    }

    #[test]
    fn binder_v2_large_256kb_parcel_and_ref_acquire_e2e() {
        use crate::binder::{BINDER_TYPE_BINDER, FLAT_BINDER_OBJ_SIZE};

        let sock = tmp_sock("binder-large");
        let daemon = ContainerDaemon::spawn("android13-large".into(), sock.clone()).unwrap();

        let mut srv = ContainerClient::connect(&sock).unwrap();
        let srv_pid = srv
            .register_process(900, None, 0, "system_server", "/system/bin/app_process64", &[])
            .unwrap();
        let (srv_cid, _srv_wake) = srv.binder_open_v2(BinderDomain::Binder, srv_pid).unwrap();
        srv.binder_set_context_mgr_v2(BinderDomain::Binder, srv_cid, srv_pid)
            .unwrap();

        let mut cli = ContainerClient::connect(&sock).unwrap();
        let cli_pid = cli
            .register_process(901, None, 0, "gms", "/system/bin/app_process64", &[])
            .unwrap();
        let (cli_cid, _cli_wake) = cli.binder_open_v2(BinderDomain::Binder, cli_pid).unwrap();

        // 256 KB parcel starting with a BINDER_TYPE_BINDER object and deterministic fill bytes.
        let mut big_payload = vec![0u8; 256 * 1024];
        big_payload[0..4].copy_from_slice(&BINDER_TYPE_BINDER.to_le_bytes());
        big_payload[8..16].copy_from_slice(&0x4444_0000u64.to_le_bytes());
        big_payload[16..24].copy_from_slice(&0x5555_0000u64.to_le_bytes());
        for (i, byte) in big_payload[FLAT_BINDER_OBJ_SIZE..].iter_mut().enumerate() {
            *byte = ((i * 31 + 7) & 0xff) as u8;
        }

        cli.binder_transact_v2(
            BinderDomain::Binder,
            cli_cid,
            cli_pid,
            9011,
            1000,
            0,
            3,
            0,
            &big_payload,
            &[0],
            &[],
            &[],
        )
        .unwrap();

        let recv = srv
            .binder_recv_v2(BinderDomain::Binder, srv_cid, srv_pid, 9001)
            .unwrap()
            .unwrap();
        assert_eq!(recv.payload.len(), 256 * 1024);
        assert_eq!(
            &recv.payload[FLAT_BINDER_OBJ_SIZE..],
            &big_payload[FLAT_BINDER_OBJ_SIZE..]
        );

        // Server sends a 256 KB reply back; client receives both the 256 KB reply AND BR_INCREFS/BR_ACQUIRE!
        let big_reply = vec![0xA5u8; 256 * 1024];
        srv.binder_reply_v2(
            BinderDomain::Binder,
            srv_cid,
            srv_pid,
            9001,
            0,
            0,
            0,
            &big_reply,
            &[],
            &[],
            &[],
        )
        .unwrap();

        let rep = cli
            .binder_recv_v2(BinderDomain::Binder, cli_cid, cli_pid, 9011)
            .unwrap()
            .unwrap();
        assert_eq!(rep.kind, BinderMsgKind::Reply);
        assert_eq!(rep.payload.len(), 256 * 1024);
        assert!(rep.payload.iter().all(|&b| b == 0xA5));
        assert_eq!(
            rep.ref_events,
            vec![
                BinderRefEvent {
                    binder_ptr: 0x4444_0000,
                    cookie: 0x5555_0000,
                    strong: false,
                },
                BinderRefEvent {
                    binder_ptr: 0x4444_0000,
                    cookie: 0x5555_0000,
                    strong: true,
                },
            ]
        );

        drop(daemon);
    }

    #[test]
    fn binder_v2_high_fd_count_scm_rights_over_16_fds_e2e() {
        use crate::binder::{
            BINDER_BUFFER_OBJ_SIZE, BINDER_FD_ARRAY_OBJ_SIZE, BINDER_TYPE_FDA, BINDER_TYPE_PTR,
            TF_ACCEPT_FDS, TF_ONE_WAY,
        };

        let sock = tmp_sock("binder-48fds");
        let daemon = ContainerDaemon::spawn("android13-fds".into(), sock.clone()).unwrap();

        let mut srv = ContainerClient::connect(&sock).unwrap();
        let srv_pid = srv
            .register_process(950, None, 0, "hwcomposer", "/vendor/bin/hwcomposer", &[])
            .unwrap();
        let (srv_cid, _srv_wake) = srv.binder_open_v2(BinderDomain::HwBinder, srv_pid).unwrap();
        srv.binder_set_context_mgr_v2(BinderDomain::HwBinder, srv_cid, srv_pid)
            .unwrap();

        let mut cli = ContainerClient::connect(&sock).unwrap();
        let cli_pid = cli
            .register_process(951, None, 0, "sf", "/system/bin/surfaceflinger", &[])
            .unwrap();
        let (cli_cid, _cli_wake) = cli.binder_open_v2(BinderDomain::HwBinder, cli_pid).unwrap();

        const N_FDS: usize = 32;
        let mut r_fds = Vec::with_capacity(N_FDS);
        let mut w_fds = Vec::with_capacity(N_FDS);
        for i in 0..N_FDS {
            let mut p = [0i32; 2];
            // SAFETY: The output array contains exactly two writable descriptor slots.
            assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
            let b = [i as u8];
            // SAFETY: The source buffer is readable for the supplied byte count.
            assert_eq!(unsafe { libc::write(p[1], b.as_ptr().cast(), 1) }, 1);
            r_fds.push(p[0]);
            w_fds.push(p[1]);
        }

        let sg_len = N_FDS * 4;
        let mut payload = vec![0u8; BINDER_BUFFER_OBJ_SIZE + BINDER_FD_ARRAY_OBJ_SIZE];
        payload[0..4].copy_from_slice(&BINDER_TYPE_PTR.to_le_bytes());
        payload[16..24].copy_from_slice(&(sg_len as u64).to_le_bytes());
        let fda_off = BINDER_BUFFER_OBJ_SIZE;
        payload[fda_off..fda_off + 4].copy_from_slice(&BINDER_TYPE_FDA.to_le_bytes());
        payload[fda_off + 8..fda_off + 16].copy_from_slice(&(N_FDS as u64).to_le_bytes());
        payload[fda_off + 16..fda_off + 24].copy_from_slice(&0u64.to_le_bytes());
        payload[fda_off + 24..fda_off + 32].copy_from_slice(&0u64.to_le_bytes());
        let sg_buf = vec![0u8; sg_len];

        cli.binder_transact_v2(
            BinderDomain::HwBinder,
            cli_cid,
            cli_pid,
            9511,
            1000,
            0,
            5,
            TF_ONE_WAY | TF_ACCEPT_FDS,
            &payload,
            &[0, fda_off as u64],
            &sg_buf,
            &r_fds,
        )
        .unwrap();
        for fd in r_fds.into_iter().chain(w_fds) {
            // SAFETY: This scope owns the raw descriptor and does not use it after close.
            unsafe { libc::close(fd) };
        }

        let msg = srv
            .binder_recv_v2(BinderDomain::HwBinder, srv_cid, srv_pid, 9501)
            .unwrap()
            .unwrap();
        assert_eq!(msg.fds.len(), N_FDS);
        for i in 0..N_FDS {
            let idx = u32::from_le_bytes(msg.sg_buf[i * 4..i * 4 + 4].try_into().unwrap());
            assert_eq!(idx, i as u32);
            let mut b = [0u8; 1];
            assert_eq!(
                // SAFETY: The destination buffer is writable for the requested byte count.
                unsafe { libc::read(msg.fds[i].as_raw_fd(), b.as_mut_ptr().cast(), 1) },
                1
            );
            assert_eq!(b[0], i as u8);
        }

        drop(daemon);
    }

    #[test]
    fn dynamic_bind_mounts_and_virtual_peer_creds_e2e() {
        let sock = tmp_sock("android-binds-cred");
        let daemon = ContainerDaemon::spawn("android13".into(), sock.clone()).unwrap();

        let mut init = ContainerClient::connect(&sock).unwrap();
        let init_host_pid = std::process::id() as i32;
        let init_vpid = init
            .register_process(init_host_pid, None, 0, "init", "/system/bin/init", &[])
            .unwrap();
        assert_eq!(init_vpid, 1);

        // Initial dynamic bind mounts are empty.
        assert!(init.list_binds(init_vpid).unwrap().is_empty());

        // Android init.rc sequence: bootstrap -> /linkerconfig, then replace with default.
        init.mount(
            init_vpid,
            "/linkerconfig/bootstrap",
            "/linkerconfig",
            "bind",
            "/host/rootfs/linkerconfig/bootstrap",
        )
        .unwrap();
        init.mount(
            init_vpid,
            "/data/data",
            "/data/user/0",
            "bind",
            "/host/rootfs/data/data",
        )
        .unwrap();
        assert_eq!(
            init.list_binds(init_vpid).unwrap(),
            vec![
                (
                    "/linkerconfig".to_string(),
                    "/host/rootfs/linkerconfig/bootstrap".to_string()
                ),
                (
                    "/data/user/0".to_string(),
                    "/host/rootfs/data/data".to_string()
                ),
            ]
        );

        // Upsert /linkerconfig to default.
        init.mount(
            init_vpid,
            "/linkerconfig/default",
            "/linkerconfig/",
            "bind",
            "/host/rootfs/linkerconfig/default",
        )
        .unwrap();

        // Virtual root init (uid 0) spawns servicemanager (uid 1000) and app (uid 10042).
        init.set_cred(init_vpid, 0, 0, 0, 0, 0, 0).unwrap();
        assert_eq!(init.get_peer_cred(init_host_pid).unwrap(), (1, 0, 0));

        let mut svc = ContainerClient::connect(&sock).unwrap();
        let svc_vpid = svc
            .register_process(5002, Some(init_vpid), 0, "servicemanager", "/system/bin/servicemanager", &[])
            .unwrap();
        // Child sees updated bind mounts and inherits parent's virtual cred until changed.
        assert_eq!(
            svc.list_binds(svc_vpid).unwrap(),
            vec![
                (
                    "/data/user/0".to_string(),
                    "/host/rootfs/data/data".to_string()
                ),
                (
                    "/linkerconfig".to_string(),
                    "/host/rootfs/linkerconfig/default".to_string()
                ),
            ]
        );
        assert_eq!(svc.get_peer_cred(5002).unwrap(), (svc_vpid, 0, 0));

        svc.set_cred(svc_vpid, 1000, 1000, 1000, 1000, 1000, 1000)
            .unwrap();
        assert_eq!(init.get_peer_cred(5002).unwrap(), (svc_vpid, 1000, 1000));

        let status = String::from_utf8(init.proc_read(init_vpid, &format!("/proc/{svc_vpid}/status")).unwrap()).unwrap();
        assert!(status.contains("Uid:\t1000\t1000\t1000\t1000\n"));
        assert!(status.contains("Gid:\t1000\t1000\t1000\t1000\n"));

        // Unmount removes it from list_binds.
        init.umount(init_vpid, "/data/user/0").unwrap();
        assert_eq!(
            svc.list_binds(svc_vpid).unwrap(),
            vec![(
                "/linkerconfig".to_string(),
                "/host/rootfs/linkerconfig/default".to_string()
            )]
        );

        drop(daemon);
    }

    #[test]
    fn subreaper_ipc_reparent_and_wait_child() {
        let sock = tmp_sock("subreaper-ipc");
        let daemon = ContainerDaemon::spawn("desktop".into(), sock.clone()).unwrap();

        // PID 1 (e.g. system dbus-daemon) + PID 2 (systemd --user subreaper).
        let mut init = ContainerClient::connect(&sock).unwrap();
        let init_vpid = init
            .register_process(6001, None, 0, "dbus-daemon", "/bin/dbus-daemon", &[])
            .unwrap();
        assert_eq!(init_vpid, 1);

        let mut sr = ContainerClient::connect(&sock).unwrap();
        let sr_vpid = sr
            .register_process(
                6002,
                None,
                0,
                "systemd",
                "/usr/lib/systemd/systemd",
                &["systemd".to_string(), "--user".to_string()],
            )
            .unwrap();
        assert_eq!(sr_vpid, 2);
        assert!(!sr.get_subreaper(sr_vpid).unwrap());
        sr.set_subreaper(sr_vpid, true).unwrap();
        assert!(sr.get_subreaper(sr_vpid).unwrap());

        // subreaper -> intermediate -> grandchild (pre-registered by parent on its connection).
        let mid_vpid = sr
            .register_process(6003, Some(sr_vpid), 0, "sh", "/bin/sh", &[])
            .unwrap();
        let gc_vpid = sr
            .register_process(6004, Some(mid_vpid), 0, "pipewire", "/bin/pipewire", &[])
            .unwrap();

        // Intermediate exits -> grandchild reparents to systemd --user (sr_vpid).
        assert_eq!(sr.process_exit(mid_vpid, 0).unwrap(), sr_vpid);
        assert_eq!(sr.wait_child(sr_vpid, mid_vpid).unwrap(), Some((mid_vpid, 0)));

        let stat = String::from_utf8(
            sr.proc_read(sr_vpid, &format!("/proc/{gc_vpid}/stat")).unwrap(),
        )
        .unwrap();
        let ppid: i32 = stat
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(ppid, sr_vpid);
        let status = String::from_utf8(
            sr.proc_read(sr_vpid, &format!("/proc/{gc_vpid}/status")).unwrap(),
        )
        .unwrap();
        assert!(status.contains(&format!("PPid:\t{sr_vpid}\n")));

        // Grandchild exits -> subreaper receives exit status via wait_child.
        assert_eq!(sr.process_exit(gc_vpid, 0x0500).unwrap(), sr_vpid);
        assert_eq!(sr.wait_child(sr_vpid, -1).unwrap(), Some((gc_vpid, 0x0500)));

        drop(daemon);
    }

    struct MockGuestMem {
        regions: std::collections::BTreeMap<u64, Vec<u8>>,
        next_addr: u64,
    }

    impl MockGuestMem {
        fn new() -> Self {
            Self {
                regions: std::collections::BTreeMap::new(),
                next_addr: 0x1000_0000,
            }
        }

        fn alloc(&mut self, bytes: Vec<u8>) -> u64 {
            let addr = self.next_addr;
            self.next_addr += ((bytes.len() as u64).max(1) + 0xfff) & !0xfff;
            self.regions.insert(addr, bytes);
            addr
        }

        fn read(&self, addr: u64, len: usize) -> Vec<u8> {
            for (&base, buf) in &self.regions {
                if addr >= base && (addr - base) as usize + len <= buf.len() {
                    let off = (addr - base) as usize;
                    return buf[off..off + len].to_vec();
                }
            }
            panic!("unmapped guest read at {addr:#x} len {len}");
        }

        fn write(&mut self, addr: u64, data: &[u8]) {
            for (&base, buf) in &mut self.regions {
                if addr >= base && (addr - base) as usize + data.len() <= buf.len() {
                    let off = (addr - base) as usize;
                    buf[off..off + data.len()].copy_from_slice(data);
                    return;
                }
            }
            panic!("unmapped guest write at {addr:#x} len {}", data.len());
        }
    }

    fn run_drm_ioctl(
        client: &mut ContainerClient,
        mem: &mut MockGuestMem,
        fh: u64,
        cmd: u32,
        arg: u64,
        prime_token: &[u8],
        prime_host_fd: Option<i32>,
    ) -> Result<(i32, Option<PrimeExportInfo>), i32> {
        let mut inputs: Vec<IoVec> = Vec::new();
        let mut outputs: Vec<IoVec> = Vec::new();
        for _ in 0..8 {
            let mut in_data = Vec::new();
            for v in &inputs {
                in_data.extend_from_slice(&mem.read(v.base, v.len as usize));
            }
            let out_size: u32 = outputs.iter().map(|v| v.len as u32).sum();
            let send_tok = if in_data.is_empty() { &[][..] } else { prime_token };
            let send_fd = if in_data.is_empty() { None } else { prime_host_fd };
            match client.drm_ioctl(fh, 0, 100, cmd, arg, out_size, &in_data, send_tok, send_fd)? {
                DrmIoctlReply::Retry { input, output } => {
                    inputs = input;
                    outputs = output;
                }
                DrmIoctlReply::Done { result, out_data } => {
                    let mut off = 0usize;
                    for v in outputs {
                        let n = (v.len as usize).min(out_data.len() - off);
                        mem.write(v.base, &out_data[off..off + n]);
                        off += n;
                    }
                    return Ok((result, None));
                }
                DrmIoctlReply::PrimeExportDone {
                    result,
                    out_data,
                    export,
                } => {
                    let mut off = 0usize;
                    for v in outputs {
                        let n = (v.len as usize).min(out_data.len() - off);
                        mem.write(v.base, &out_data[off..off + n]);
                        off += n;
                    }
                    return Ok((result, Some(export)));
                }
            }
        }
        Err(-libc::ELOOP)
    }

    #[test]
    fn drm_cross_box_logind_master_atomic_modeset_dumb_mmap_and_drop_master_e2e() {
        use std::sync::{Arc, Mutex};
        use dwsl_drm::drm::{DRM_SET_CLIENT_CAP, drm_ioc};
        use dwsl_drm::kms::{
            ATOMIC_SIZE, CONNECTOR_ID, CREATE_BLOB_SIZE, CREATE_DUMB_SIZE, CRTC_ID,
            DRM_CLIENT_CAP_ATOMIC, DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_DROP_MASTER,
            DRM_EVENT_FLIP_COMPLETE, DRM_FORMAT_XRGB8888, DRM_MODE_ADDFB2, DRM_MODE_ATOMIC,
            DRM_MODE_ATOMIC_ALLOW_MODESET, DRM_MODE_CREATE_DUMB, DRM_MODE_CREATEPROPBLOB,
            DRM_MODE_MAP_DUMB, DRM_MODE_PAGE_FLIP_EVENT, DRM_SET_MASTER, DrmEventVblank,
            DrmModeInfo, FB_CMD2_SIZE, GemBacking, KmsScanoutCommit, MAP_DUMB_SIZE,
            PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W, PROP_CRTC_X,
            PROP_CRTC_Y, PROP_FB_ID, PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W, PROP_SRC_X, PROP_SRC_Y,
        };
        use crate::drm::{DEV_TRANSFER_MAGIC, DevTransferKind, probe_transfer_fd};

        let sock = tmp_sock("drm-logind");
        let daemon = ContainerDaemon::spawn("kms-logind".into(), sock.clone()).unwrap();

        let commits: Arc<Mutex<Vec<KmsScanoutCommit>>> = Arc::new(Mutex::new(Vec::new()));
        let commits_cb = Arc::clone(&commits);
        daemon.set_kms_commit_sink(Some(Arc::new(move |c: &KmsScanoutCommit| {
            commits_cb.lock().unwrap().push(c.clone());
        })));

        // Box 1 (systemd-logind): open /dev/dri/card0 and acquire DRM master.
        let mut logind = ContainerClient::connect(&sock).unwrap();
        let (fh, _logind_wake, logind_xfer) =
            logind.drm_open(DrmNodeKind::Primary, 0, 10).unwrap();
        let hdr = probe_transfer_fd(logind_xfer.as_raw_fd()).unwrap();
        assert_eq!(hdr.magic, DEV_TRANSFER_MAGIC);
        assert_eq!(hdr.transfer_kind(), Some(DevTransferKind::DrmPrimary));
        assert_eq!((hdr.dev_major, hdr.dev_minor), (226, 0));
        assert_eq!(hdr.handle_id, fh);

        let mut logind_mem = MockGuestMem::new();
        run_drm_ioctl(
            &mut logind,
            &mut logind_mem,
            fh,
            drm_ioc(0, DRM_SET_MASTER, 0),
            0,
            &[],
            None,
        )
        .unwrap();

        // Box 2 (compositor): attach to the exact same fh via OP_DRM_ATTACH
        // proving possession of logind_xfer received via SCM_RIGHTS.
        logind.drm_transfer_ref(fh, 1).unwrap();
        let mut comp = ContainerClient::connect(&sock).unwrap();
        assert_eq!(comp.drm_attach(fh).err(), Some(-libc::EPERM));
        let (kind, comp_wake) = comp
            .drm_attach_with_fd(fh, logind_xfer.as_raw_fd())
            .unwrap();
        assert_eq!(kind, DrmNodeKind::Primary);
        assert_eq!(daemon.drm().lock().unwrap().refs_for(fh), Some(2));

        let mut mem = MockGuestMem::new();

        // Enable UNIVERSAL_PLANES + ATOMIC client caps.
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut buf = [0u8; 16];
            buf[0..8].copy_from_slice(&cap.to_ne_bytes());
            buf[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let addr = mem.alloc(buf.to_vec());
            run_drm_ioctl(
                &mut comp,
                &mut mem,
                fh,
                drm_ioc(1, DRM_SET_CLIENT_CAP, 16),
                addr,
                &[],
                None,
            )
            .unwrap();
        }

        // CREATE_DUMB 640x480x32
        let mut dumb_req = [0u8; CREATE_DUMB_SIZE];
        dumb_req[0..4].copy_from_slice(&480u32.to_ne_bytes()); // height
        dumb_req[4..8].copy_from_slice(&640u32.to_ne_bytes()); // width
        dumb_req[8..12].copy_from_slice(&32u32.to_ne_bytes()); // bpp
        let dumb_addr = mem.alloc(dumb_req.to_vec());
        run_drm_ioctl(
            &mut comp,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
            dumb_addr,
            &[],
            None,
        )
        .unwrap();
        let dumb_out = mem.read(dumb_addr, CREATE_DUMB_SIZE);
        let handle = u32::from_ne_bytes(dumb_out[16..20].try_into().unwrap());
        let pitch = u32::from_ne_bytes(dumb_out[20..24].try_into().unwrap());
        let size = u64::from_ne_bytes(dumb_out[24..32].try_into().unwrap());
        assert_eq!(pitch, 640 * 4);
        assert_eq!(size, 640 * 4 * 480);

        // MAP_DUMB -> OP_DRM_DUMB_MMAP -> write recognizable pixel pattern
        let mut map_req = [0u8; MAP_DUMB_SIZE];
        map_req[0..4].copy_from_slice(&handle.to_ne_bytes());
        let map_addr = mem.alloc(map_req.to_vec());
        run_drm_ioctl(
            &mut comp,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
            map_addr,
            &[],
            None,
        )
        .unwrap();
        let map_out = mem.read(map_addr, MAP_DUMB_SIZE);
        let mmap_offset = u64::from_ne_bytes(map_out[8..16].try_into().unwrap());

        let dumb_mmap = comp.drm_dumb_mmap(fh, mmap_offset).unwrap();
        assert_eq!(dumb_mmap.width, 640);
        assert_eq!(dumb_mmap.height, 480);
        assert_eq!(dumb_mmap.pitch, pitch);
        assert_eq!(dumb_mmap.size, size);
        let pattern = [0xdeu8, 0xad, 0xbe, 0xef];
        assert_eq!(
            // SAFETY: The source slice covers the requested byte count for the entire call.
            unsafe {
                libc::pwrite(
                    dumb_mmap.backing_fd.as_raw_fd(),
                    pattern.as_ptr().cast(),
                    4,
                    0,
                )
            },
            4
        );

        // ADDFB2
        let mut fb_req = [0u8; FB_CMD2_SIZE];
        fb_req[4..8].copy_from_slice(&640u32.to_ne_bytes());
        fb_req[8..12].copy_from_slice(&480u32.to_ne_bytes());
        fb_req[12..16].copy_from_slice(&DRM_FORMAT_XRGB8888.to_ne_bytes());
        fb_req[20..24].copy_from_slice(&handle.to_ne_bytes());
        fb_req[36..40].copy_from_slice(&pitch.to_ne_bytes());
        let fb_addr = mem.alloc(fb_req.to_vec());
        run_drm_ioctl(
            &mut comp,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
            fb_addr,
            &[],
            None,
        )
        .unwrap();
        let fb_id = u32::from_ne_bytes(mem.read(fb_addr, 4).try_into().unwrap());
        assert_ne!(fb_id, 0);

        // CREATEPROPBLOB for 640x480 mode
        let mode_bytes = DrmModeInfo::new(640, 480, 60, true).to_bytes();
        let mode_ptr = mem.alloc(mode_bytes.to_vec());
        let mut blob_req = [0u8; CREATE_BLOB_SIZE];
        blob_req[0..8].copy_from_slice(&mode_ptr.to_ne_bytes());
        blob_req[8..12].copy_from_slice(&(mode_bytes.len() as u32).to_ne_bytes());
        let blob_addr = mem.alloc(blob_req.to_vec());
        run_drm_ioctl(
            &mut comp,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32),
            blob_addr,
            &[],
            None,
        )
        .unwrap();
        let mode_blob_id = u32::from_ne_bytes(mem.read(blob_addr, CREATE_BLOB_SIZE)[12..16].try_into().unwrap());
        assert_ne!(mode_blob_id, 0);

        // ATOMIC modeset commit with PAGE_FLIP_EVENT
        let objs: [u32; 3] = [CONNECTOR_ID, CRTC_ID, PRIMARY_PLANE_ID];
        let count_props: [u32; 3] = [1, 2, 10];
        let props_vec: [u32; 13] = [
            PROP_CRTC_ID,
            PROP_ACTIVE,
            PROP_MODE_ID,
            PROP_FB_ID,
            PROP_CRTC_ID,
            PROP_SRC_X,
            PROP_SRC_Y,
            PROP_SRC_W,
            PROP_SRC_H,
            PROP_CRTC_X,
            PROP_CRTC_Y,
            PROP_CRTC_W,
            PROP_CRTC_H,
        ];
        let values: [u64; 13] = [
            CRTC_ID as u64,
            1,
            mode_blob_id as u64,
            fb_id as u64,
            CRTC_ID as u64,
            0,
            0,
            640u64 << 16,
            480u64 << 16,
            0,
            0,
            640,
            480,
        ];
        let objs_ptr = mem.alloc(objs.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let cnt_ptr = mem.alloc(count_props.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let props_ptr = mem.alloc(props_vec.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let vals_ptr = mem.alloc(values.iter().flat_map(|v| v.to_ne_bytes()).collect());

        let mut atomic_req = [0u8; ATOMIC_SIZE];
        let atomic_flags = DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_PAGE_FLIP_EVENT;
        atomic_req[0..4].copy_from_slice(&atomic_flags.to_ne_bytes());
        atomic_req[4..8].copy_from_slice(&(objs.len() as u32).to_ne_bytes());
        atomic_req[8..16].copy_from_slice(&objs_ptr.to_ne_bytes());
        atomic_req[16..24].copy_from_slice(&cnt_ptr.to_ne_bytes());
        atomic_req[24..32].copy_from_slice(&props_ptr.to_ne_bytes());
        atomic_req[32..40].copy_from_slice(&vals_ptr.to_ne_bytes());
        atomic_req[48..56].copy_from_slice(&0x1234_5678u64.to_ne_bytes()); // user_data
        let atomic_addr = mem.alloc(atomic_req.to_vec());

        run_drm_ioctl(
            &mut comp,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
            atomic_addr,
            &[],
            None,
        )
        .unwrap();

        // KmsCommitSink received the commit and DrmBroker exposes the dumb backing with our pixels.
        {
            let got = commits.lock().unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].fb_id, fb_id);
            assert!(got[0].is_modeset);
            assert!(matches!(got[0].backing, Some(GemBacking::Dumb(_))));
            let presenter_fd = daemon
                .drm()
                .lock()
                .unwrap()
                .dumb_backing_fd(got[0].gem_id)
                .expect("dumb backing fd");
            let mut verify = [0u8; 4];
            assert_eq!(
                // SAFETY: The output buffer covers the requested byte count at this offset.
                unsafe { libc::pread(presenter_fd.as_raw_fd(), verify.as_mut_ptr().cast(), 4, 0) },
                4
            );
            assert_eq!(verify, pattern);
        }

        // Wake pipe signaled and OP_DRM_READ_EVENTS delivers 32-byte DRM_EVENT_FLIP_COMPLETE.
        let mut pfd = [wc_unix_ipc::PollEntry::new(comp_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 200).unwrap(), 1);
        assert_ne!(pfd[0].revents & libc::POLLIN, 0);
        assert_eq!(
            comp.drm_poll_fd(fh).unwrap(),
            (libc::POLLIN | libc::POLLRDNORM) as u32
        );

        let ev_bytes = comp.drm_read_events(fh, 256).unwrap();
        let ev = DrmEventVblank::from_bytes(&ev_bytes).expect("valid flip event");
        assert_eq!(ev.event_type, DRM_EVENT_FLIP_COMPLETE);
        assert_eq!(ev.user_data, 0x1234_5678);
        assert_eq!(comp.drm_read_events(fh, 256), Err(-libc::EAGAIN));
        assert_eq!(comp.drm_poll_fd(fh).unwrap(), 0);

        // Box 1 (logind) calls DROP_MASTER -> Box 2 loses master and atomic commit fails with -EACCES!
        run_drm_ioctl(
            &mut logind,
            &mut logind_mem,
            fh,
            drm_ioc(0, DRM_DROP_MASTER, 0),
            0,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(daemon.drm().lock().unwrap().active_master(), None);

        let denied = run_drm_ioctl(
            &mut comp,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
            atomic_addr,
            &[],
            None,
        );
        assert_eq!(denied.unwrap_err(), -libc::EACCES);

        comp.drm_close(fh).unwrap();
        logind.drm_close(fh).unwrap();
        assert_eq!(daemon.drm().lock().unwrap().open_count(), 0);
        drop(daemon);
    }

    #[test]
    fn drm_cross_client_prime_render_to_card0_addfb2_e2e() {
        use dwsl_drm::drm::{DRM_PRIME_FD_TO_HANDLE, DRM_PRIME_HANDLE_TO_FD, drm_ioc};
        use dwsl_drm::kms::{DRM_FORMAT_ARGB8888, DRM_MODE_ADDFB2, FB_CMD2_SIZE, GemBacking};
        use dwsl_drm::token_wire::Token;

        let sock = tmp_sock("drm-prime");
        let daemon = ContainerDaemon::spawn("kms-prime".into(), sock.clone()).unwrap();

        let mut render_cli = ContainerClient::connect(&sock).unwrap();
        let (render_fh, _, _) = render_cli.drm_open(DrmNodeKind::Render, 1000, 200).unwrap();

        let mut card_cli = ContainerClient::connect(&sock).unwrap();
        let (card_fh, _, _) = card_cli.drm_open(DrmNodeKind::Primary, 0, 201).unwrap();

        // Create a real native host PRIME token backing file.
        let token = Token {
            size: 128 * 128 * 4,
            nonce: [0x42u8; 16],
            name: "/tmp/sv-prime-test-alloc".into(),
            record: String::new(),
        };
        let encoded = token.encode();
        let native_fd =
            crate::drm::create_unlinked_file(b"/tmp/wc-test-prime-XXXXXX\0", token.size).unwrap();
        crate::drm::pwrite_all(native_fd.as_raw_fd(), &encoded, 0).unwrap();
        use std::os::unix::fs::MetadataExt;
        let orig_st = std::fs::File::from(native_fd.try_clone().unwrap()).metadata().unwrap();

        // Client 1 (renderD128): PRIME_FD_TO_HANDLE
        let mut rmem = MockGuestMem::new();
        let mut prime_in = [0u8; 12];
        prime_in[8..12].copy_from_slice(&7i32.to_ne_bytes()); // fake guest fd
        let p_addr = rmem.alloc(prime_in.to_vec());
        run_drm_ioctl(
            &mut render_cli,
            &mut rmem,
            render_fh,
            drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12),
            p_addr,
            &encoded,
            Some(native_fd.as_raw_fd()),
        )
        .unwrap();
        let r_handle = u32::from_ne_bytes(rmem.read(p_addr, 4).try_into().unwrap());
        assert_ne!(r_handle, 0);

        // Client 1 (renderD128): PRIME_HANDLE_TO_FD -> returns PrimeExportDone with same host inode!
        let mut exp_in = [0u8; 12];
        exp_in[0..4].copy_from_slice(&r_handle.to_ne_bytes());
        exp_in[4..8].copy_from_slice(&0o200_0002u32.to_ne_bytes());
        let exp_addr = rmem.alloc(exp_in.to_vec());
        let (_rc, export) = run_drm_ioctl(
            &mut render_cli,
            &mut rmem,
            render_fh,
            drm_ioc(3, DRM_PRIME_HANDLE_TO_FD, 12),
            exp_addr,
            &[],
            None,
        )
        .unwrap();
        let export = export.expect("PrimeExportDone");
        assert!(!export.is_dumb);
        assert_eq!(export.token_bytes, encoded);
        assert_eq!(export.dumb_size, token.size);
        let exp_st = std::fs::File::from(export.fd.try_clone().unwrap()).metadata().unwrap();
        assert_eq!(
            (exp_st.dev(), exp_st.ino()),
            (orig_st.dev(), orig_st.ino())
        );

        // Client 2 (card0): import exported PRIME fd -> ADDFB2 succeeds using shared GEM object!
        let mut cmem = MockGuestMem::new();
        let mut card_prime = [0u8; 12];
        card_prime[8..12].copy_from_slice(&9i32.to_ne_bytes());
        let cp_addr = cmem.alloc(card_prime.to_vec());
        run_drm_ioctl(
            &mut card_cli,
            &mut cmem,
            card_fh,
            drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12),
            cp_addr,
            &export.token_bytes,
            Some(export.fd.as_raw_fd()),
        )
        .unwrap();
        let card_handle = u32::from_ne_bytes(cmem.read(cp_addr, 4).try_into().unwrap());
        assert_ne!(card_handle, 0);

        let mut fb_req = [0u8; FB_CMD2_SIZE];
        fb_req[4..8].copy_from_slice(&128u32.to_ne_bytes());
        fb_req[8..12].copy_from_slice(&128u32.to_ne_bytes());
        fb_req[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        fb_req[20..24].copy_from_slice(&card_handle.to_ne_bytes());
        fb_req[36..40].copy_from_slice(&(128u32 * 4).to_ne_bytes());
        let fb_addr = cmem.alloc(fb_req.to_vec());
        run_drm_ioctl(
            &mut card_cli,
            &mut cmem,
            card_fh,
            drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
            fb_addr,
            &[],
            None,
        )
        .unwrap();
        let fb_id = u32::from_ne_bytes(cmem.read(fb_addr, 4).try_into().unwrap());
        assert_ne!(fb_id, 0);

        // DrmBroker retains the native host fd by nonce for Slice C's zero-copy presenter.
        let retained = daemon
            .drm()
            .lock()
            .unwrap()
            .prime_fd_by_nonce(&token.nonce)
            .expect("retained prime fd");
        let ret_st = std::fs::File::from(retained.try_clone().unwrap()).metadata().unwrap();
        assert_eq!(
            (ret_st.dev(), ret_st.ino()),
            (orig_st.dev(), orig_st.ino())
        );
        assert!(matches!(
            daemon.shared_drm().gem_object(export.gem_id).map(|g| g.backing),
            Some(GemBacking::Prime(ref t)) if t.nonce == token.nonce
        ));

        // Reject non-regular fd (pipe) on PRIME_FD_TO_HANDLE.
        let (rfd, _wfd) = crate::drm::create_nonblock_pipe().unwrap();
        let bad_addr = cmem.alloc(card_prime.to_vec());
        let err = run_drm_ioctl(
            &mut card_cli,
            &mut cmem,
            card_fh,
            drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12),
            bad_addr,
            &encoded,
            Some(rfd.as_raw_fd()),
        );
        assert_eq!(err.unwrap_err(), -libc::EINVAL);

        drop(daemon);
    }

    #[test]
    fn drm_client_crash_cleanup_drops_refs_and_releases_master_e2e() {
        use std::time::Duration;
        use dwsl_drm::drm::drm_ioc;
        use dwsl_drm::kms::DRM_SET_MASTER;

        let sock = tmp_sock("drm-crash");
        let daemon = ContainerDaemon::spawn("kms-crash".into(), sock.clone()).unwrap();

        let mut c1 = ContainerClient::connect(&sock).unwrap();
        let (fh, _, xfer1) = c1.drm_open(DrmNodeKind::Primary, 0, 300).unwrap();
        assert_eq!(daemon.drm().lock().unwrap().active_master(), Some(fh));

        c1.drm_transfer_ref(fh, 1).unwrap();
        let mut c2 = ContainerClient::connect(&sock).unwrap();
        assert_eq!(c2.drm_attach(fh).err(), Some(-libc::EPERM));
        let _ = c2.drm_attach_with_fd(fh, xfer1.as_raw_fd()).unwrap();
        assert_eq!(daemon.drm().lock().unwrap().refs_for(fh), Some(2));

        // Simulate box 1 crashing without calling OP_DRM_CLOSE.
        drop(c1);
        let mut dropped_to_1 = false;
        for _ in 0..50 {
            if daemon.drm().lock().unwrap().refs_for(fh) == Some(1) {
                dropped_to_1 = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(dropped_to_1, "refs should drop to 1 after box 1 crash");
        assert_eq!(daemon.drm().lock().unwrap().active_master(), Some(fh));

        // Simulate box 2 crashing -> refs hits 0, master released cleanly.
        drop(c2);
        let mut released = false;
        for _ in 0..50 {
            let d = daemon.drm();
            let guard = d.lock().unwrap();
            if guard.open_count() == 0 && guard.active_master().is_none() {
                released = true;
                break;
            }
            drop(guard);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(released, "DRM handle and master must release after last client crashes");

        // Box 3 can now open card0 and acquire DRM master cleanly.
        let mut c3 = ContainerClient::connect(&sock).unwrap();
        let (fh3, _, _) = c3.drm_open(DrmNodeKind::Primary, 0, 302).unwrap();
        let mut mem = MockGuestMem::new();
        run_drm_ioctl(
            &mut c3,
            &mut mem,
            fh3,
            drm_ioc(0, DRM_SET_MASTER, 0),
            0,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(daemon.drm().lock().unwrap().active_master(), Some(fh3));

        drop(daemon);
    }

    #[test]
    fn uevent_subscribe_receives_kernel_and_libudev_hotplug_on_mode_resize_e2e() {
        use dwsl_drm::drm::drm_ioc;
        use dwsl_drm::kms::{
            CONNECTOR_ID, DRM_MODE_GETCONNECTOR, DrmModeInfo, GET_CONNECTOR_SIZE, MODEINFO_SIZE,
        };
        use crate::uevent::{
            UDEV_MONITOR_HEADER_SIZE, UDEV_MONITOR_MAGIC, UEVENT_GROUP_KERNEL, UEVENT_GROUP_UDEV,
            murmur_hash2,
        };

        let sock = tmp_sock("uevent-hotplug");
        let daemon = ContainerDaemon::spawn("kms-uevent".into(), sock.clone()).unwrap();

        let mut c_kernel = ContainerClient::connect(&sock).unwrap();
        let kfd = c_kernel.uevent_subscribe(UEVENT_GROUP_KERNEL).unwrap();

        let mut c_udev = ContainerClient::connect(&sock).unwrap();
        let ufd = c_udev.uevent_subscribe(UEVENT_GROUP_UDEV).unwrap();

        // Update display modes and broadcast hotplug via daemon hook (used by Slice C).
        let sent = daemon.set_kms_modes_and_hotplug(vec![
            DrmModeInfo::new(1600, 900, 60, true),
            DrmModeInfo::new(1280, 800, 60, false),
        ]);
        assert_eq!(sent, 2);

        let mut kbuf = [0u8; 2048];
        // SAFETY: The receive buffer is writable for the supplied length.
        let kn = unsafe { libc::recv(kfd.as_raw_fd(), kbuf.as_mut_ptr().cast(), kbuf.len(), 0) };
        assert!(kn > 0);
        let ktext = String::from_utf8_lossy(&kbuf[..kn as usize]);
        assert!(ktext.contains("HOTPLUG=1\0"));
        assert!(ktext.contains("SUBSYSTEM=drm\0"));

        let mut ubuf = [0u8; 2048];
        // SAFETY: The receive buffer is writable for the supplied length.
        let un = unsafe { libc::recv(ufd.as_raw_fd(), ubuf.as_mut_ptr().cast(), ubuf.len(), 0) };
        assert!(un as usize > UDEV_MONITOR_HEADER_SIZE);
        let umsg = &ubuf[..un as usize];
        assert_eq!(&umsg[0..8], b"libudev\0");
        assert_eq!(
            u32::from_be_bytes(umsg[8..12].try_into().unwrap()),
            UDEV_MONITOR_MAGIC
        );
        assert_eq!(
            u32::from_be_bytes(umsg[24..28].try_into().unwrap()),
            murmur_hash2(b"drm", 0)
        );
        let utext = String::from_utf8_lossy(&umsg[40..]);
        assert!(utext.contains("HOTPLUG=1\0"));
        assert!(utext.contains("ID_SEAT=seat0\0"));

        // Verify GETCONNECTOR on card0 now advertises 1600x900 as the preferred first mode.
        let mut comp = ContainerClient::connect(&sock).unwrap();
        let (fh, _, _) = comp.drm_open(DrmNodeKind::Primary, 0, 400).unwrap();
        let mut mem = MockGuestMem::new();
        let modes_ptr = mem.alloc(vec![0u8; MODEINFO_SIZE * 4]);
        let mut req = [0u8; GET_CONNECTOR_SIZE];
        req[8..16].copy_from_slice(&modes_ptr.to_ne_bytes());
        req[32..36].copy_from_slice(&4u32.to_ne_bytes()); // count_modes
        req[48..52].copy_from_slice(&CONNECTOR_ID.to_ne_bytes());
        let addr = mem.alloc(req.to_vec());
        run_drm_ioctl(
            &mut comp,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_GETCONNECTOR, GET_CONNECTOR_SIZE as u32),
            addr,
            &[],
            None,
        )
        .unwrap();
        let out_modes = mem.read(modes_ptr, MODEINFO_SIZE);
        let first_mode = DrmModeInfo::from_bytes(&out_modes).unwrap();
        assert_eq!((first_mode.hdisplay, first_mode.vdisplay), (1600, 900));

        drop(daemon);
    }

    #[test]
    fn evdev_cross_client_open_attach_inject_read_and_revoke_e2e() {
        use std::time::Duration;
        use crate::drm::{DEV_TRANSFER_MAGIC, DevTransferKind, probe_transfer_fd};
        use crate::evdev::{
            ABS_X, ABS_Y, BTN_LEFT, EV_ABS, EV_KEY, EV_REL, EV_SYN, EV_VERSION, EVIOCGVERSION,
            EVIOCREVOKE, EVIOCSCLOCKID, LINUX_CLOCK_MONOTONIC, LinuxInputAbsInfo, LinuxInputEvent,
            REL_HWHEEL, REL_HWHEEL_HI_RES, REL_WHEEL, REL_WHEEL_HI_RES, SYN_REPORT, eviocgabs,
            eviocgname,
        };

        let sock = tmp_sock("evdev-e2e");
        let daemon = ContainerDaemon::spawn("kms-evdev".into(), sock.clone()).unwrap();

        // Box 1 (systemd-logind): open event0 (keyboard) and event1 (pointer).
        let mut logind = ContainerClient::connect(&sock).unwrap();
        let (kbd_id, _kwake1, kxfer) = logind.evdev_open(EvdevKind::Keyboard).unwrap();
        let (ptr_id, _pwake1, pxfer) = logind.evdev_open(EvdevKind::Pointer).unwrap();

        let khdr = probe_transfer_fd(kxfer.as_raw_fd()).unwrap();
        assert_eq!(khdr.magic, DEV_TRANSFER_MAGIC);
        assert_eq!(khdr.transfer_kind(), Some(DevTransferKind::EvdevKeyboard));
        assert_eq!((khdr.dev_major, khdr.dev_minor), (13, 64));
        assert_eq!(khdr.handle_id, kbd_id);

        let phdr = probe_transfer_fd(pxfer.as_raw_fd()).unwrap();
        assert_eq!(phdr.transfer_kind(), Some(DevTransferKind::EvdevPointer));
        assert_eq!((phdr.dev_major, phdr.dev_minor), (13, 65));
        assert_eq!(phdr.handle_id, ptr_id);

        // Box 2 (compositor): attach to both handles via OP_EVDEV_ATTACH with
        // transfer_fd proof received over SCM_RIGHTS.
        logind.evdev_transfer_ref(kbd_id, 1).unwrap();
        logind.evdev_transfer_ref(ptr_id, 1).unwrap();
        let mut comp = ContainerClient::connect(&sock).unwrap();
        assert_eq!(comp.evdev_attach(kbd_id).err(), Some(-libc::EPERM));
        let (kkind, kwake2) = comp
            .evdev_attach_with_fd(kbd_id, kxfer.as_raw_fd())
            .unwrap();
        let (pkind, pwake2) = comp
            .evdev_attach_with_fd(ptr_id, pxfer.as_raw_fd())
            .unwrap();
        assert_eq!(kkind, EvdevKind::Keyboard);
        assert_eq!(pkind, EvdevKind::Pointer);
        assert_eq!(daemon.evdev().lock().unwrap().refs_for(kbd_id), Some(2));
        assert_eq!(daemon.evdev().lock().unwrap().refs_for(ptr_id), Some(2));

        // Verify ioctls over RPC.
        let (rc, ver) = comp.evdev_ioctl(kbd_id, EVIOCGVERSION, &[], 4).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(u32::from_le_bytes(ver.try_into().unwrap()), EV_VERSION);

        let (rc, name) = comp.evdev_ioctl(ptr_id, eviocgname(64), &[], 64).unwrap();
        assert_eq!(rc as usize, name.len());
        assert_eq!(name, b"Waycompose Virtual Pointer\0");

        comp.evdev_ioctl(kbd_id, EVIOCSCLOCKID, &LINUX_CLOCK_MONOTONIC.to_le_bytes(), 0)
            .unwrap();

        // Empty read -> -EAGAIN, too-small buffer -> -EINVAL.
        assert_eq!(comp.evdev_read(kbd_id, 240), Err(-libc::EAGAIN));
        assert_eq!(comp.evdev_read(kbd_id, 16), Err(-libc::EINVAL));
        assert_eq!(comp.evdev_poll(kbd_id).unwrap(), 0);

        // Inject keyboard + pointer events via daemon.evdev() (Slice C hook).
        {
            let ev = daemon.evdev();
            let mut broker = ev.lock().unwrap();
            broker.inject_key(30, true);
            broker.release_all_keys();
            broker.inject_abs_motion(32768, 16384);
            broker.inject_button(BTN_LEFT, true);
            broker.inject_wheel(120, -120, 1, -1);
        }

        // Keyboard wake pipe + read exact 24-byte LinuxInputEvent records ending in SYN_REPORT.
        let mut kpfd = [wc_unix_ipc::PollEntry::new(kwake2.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut kpfd, 200).unwrap(), 1);
        assert_ne!(kpfd[0].revents & libc::POLLIN, 0);
        assert_eq!(
            comp.evdev_poll(kbd_id).unwrap(),
            (libc::POLLIN | libc::POLLRDNORM) as u32
        );
        let kraw = comp.evdev_read(kbd_id, 240).unwrap();
        assert_eq!(kraw.len(), 4 * 24);
        let kevs: Vec<LinuxInputEvent> = kraw
            .chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect();
        assert_eq!((kevs[0].type_, kevs[0].code, kevs[0].value), (EV_KEY, 30, 1));
        assert_eq!((kevs[1].type_, kevs[1].code, kevs[1].value), (EV_SYN, SYN_REPORT, 0));
        assert_eq!((kevs[2].type_, kevs[2].code, kevs[2].value), (EV_KEY, 30, 0));
        assert_eq!((kevs[3].type_, kevs[3].code, kevs[3].value), (EV_SYN, SYN_REPORT, 0));

        // Pointer wake pipe + read abs motion, button, and wheel batches.
        let mut ppfd = [wc_unix_ipc::PollEntry::new(pwake2.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut ppfd, 200).unwrap(), 1);
        assert_ne!(ppfd[0].revents & libc::POLLIN, 0);
        let praw = comp.evdev_read(ptr_id, 480).unwrap();
        let pevs: Vec<LinuxInputEvent> = praw
            .chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect();
        assert_eq!(pevs.len(), 10);
        assert_eq!((pevs[0].type_, pevs[0].code, pevs[0].value), (EV_ABS, ABS_X, 32768));
        assert_eq!((pevs[1].type_, pevs[1].code, pevs[1].value), (EV_ABS, ABS_Y, 16384));
        assert_eq!((pevs[2].type_, pevs[2].code, pevs[2].value), (EV_SYN, SYN_REPORT, 0));
        assert_eq!((pevs[3].type_, pevs[3].code, pevs[3].value), (EV_KEY, BTN_LEFT, 1));
        assert_eq!((pevs[4].type_, pevs[4].code, pevs[4].value), (EV_SYN, SYN_REPORT, 0));
        assert_eq!(
            (pevs[5].type_, pevs[5].code, pevs[5].value),
            (EV_REL, REL_WHEEL_HI_RES, 120)
        );
        assert_eq!((pevs[6].type_, pevs[6].code, pevs[6].value), (EV_REL, REL_WHEEL, 1));
        assert_eq!(
            (pevs[7].type_, pevs[7].code, pevs[7].value),
            (EV_REL, REL_HWHEEL_HI_RES, -120)
        );
        assert_eq!((pevs[8].type_, pevs[8].code, pevs[8].value), (EV_REL, REL_HWHEEL, -1));
        assert_eq!((pevs[9].type_, pevs[9].code, pevs[9].value), (EV_SYN, SYN_REPORT, 0));

        let (_rc, abs_x_bytes) = comp.evdev_ioctl(ptr_id, eviocgabs(ABS_X as u32), &[], 24).unwrap();
        assert_eq!(LinuxInputAbsInfo::from_bytes(&abs_x_bytes).unwrap().value, 32768);

        // Box 1 (logind) revokes kbd_id -> Box 2 immediately observes POLLHUP and -ENODEV.
        logind
            .evdev_ioctl(kbd_id, EVIOCREVOKE, &0i32.to_le_bytes(), 0)
            .unwrap();
        let mut hup_pfd = [wc_unix_ipc::PollEntry::new(kwake2.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut hup_pfd, 200).unwrap(), 1);
        assert_ne!(hup_pfd[0].revents & libc::POLLHUP, 0);
        assert_eq!(
            comp.evdev_poll(kbd_id).unwrap(),
            (libc::POLLHUP | libc::POLLERR) as u32
        );
        assert_eq!(comp.evdev_read(kbd_id, 240), Err(-libc::ENODEV));
        assert_eq!(
            comp.evdev_ioctl(kbd_id, EVIOCGVERSION, &[], 4),
            Err(-libc::ENODEV)
        );

        // Dropping both clients automatically cleans up all evdev opens.
        drop(comp);
        drop(logind);
        let mut cleaned = false;
        for _ in 0..50 {
            if daemon.evdev().lock().unwrap().open_count() == 0 {
                cleaned = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(cleaned, "evdev opens must be cleaned up on client disconnect");
        drop(daemon);
    }

    #[test]
    fn drm_and_evdev_inflight_transfer_ref_rpc_roundtrip() {
        let sock = tmp_sock("inflight-xfer");
        let daemon = ContainerDaemon::spawn("inflight-xfer".into(), sock.clone()).unwrap();

        let mut sender = ContainerClient::connect(&sock).unwrap();
        let mut receiver = ContainerClient::connect(&sock).unwrap();

        // DRM: sender opens, bumps in-flight ref (+1), closes before receiver attaches.
        let (fh, _dwake1, dxfer1) = sender.drm_open(DrmNodeKind::Primary, 1000, 10).unwrap();
        sender.drm_transfer_ref(fh, 1).unwrap();
        sender.drm_close(fh).unwrap();
        assert_eq!(daemon.drm().lock().unwrap().open_count(), 1);
        assert_eq!(daemon.drm().lock().unwrap().refs_for(fh), Some(0));

        // Unauthenticated attach without transfer_fd is rejected even during in_flight!
        assert_eq!(receiver.drm_attach(fh).err(), Some(-libc::EPERM));

        // Receiver attaches successfully with transfer_fd after sender already closed.
        let (kind, _dwake2) = receiver
            .drm_attach_with_fd(fh, dxfer1.as_raw_fd())
            .unwrap();
        assert_eq!(kind, DrmNodeKind::Primary);
        assert_eq!(daemon.drm().lock().unwrap().refs_for(fh), Some(1));

        // Invalid delta is rejected.
        assert_eq!(receiver.drm_transfer_ref(fh, 0), Err(-libc::EINVAL));
        assert_eq!(receiver.drm_transfer_ref(fh, 2), Err(-libc::EINVAL));

        // Cancel (-1) undoes an uncommitted transfer ref so close releases immediately.
        receiver.drm_transfer_ref(fh, 1).unwrap();
        receiver.drm_transfer_ref(fh, -1).unwrap();
        receiver.drm_close(fh).unwrap();
        assert_eq!(daemon.drm().lock().unwrap().open_count(), 0);

        // Evdev: same send-then-close-before-attach + cancel roundtrip.
        let (ev_id, _ewake1, exfer1) = sender.evdev_open(EvdevKind::Keyboard).unwrap();
        sender.evdev_transfer_ref(ev_id, 1).unwrap();
        sender.evdev_close(ev_id).unwrap();
        assert_eq!(daemon.evdev().lock().unwrap().open_count(), 1);
        assert_eq!(daemon.evdev().lock().unwrap().refs_for(ev_id), Some(0));

        // Unauthenticated attach without transfer_fd is rejected even during in_flight!
        assert_eq!(receiver.evdev_attach(ev_id).err(), Some(-libc::EPERM));

        let (ev_kind, _ewake2) = receiver
            .evdev_attach_with_fd(ev_id, exfer1.as_raw_fd())
            .unwrap();
        assert_eq!(ev_kind, EvdevKind::Keyboard);
        assert_eq!(daemon.evdev().lock().unwrap().refs_for(ev_id), Some(1));

        assert_eq!(receiver.evdev_transfer_ref(ev_id, 0), Err(-libc::EINVAL));
        receiver.evdev_transfer_ref(ev_id, 1).unwrap();
        receiver.evdev_transfer_ref(ev_id, -1).unwrap();
        receiver.evdev_close(ev_id).unwrap();
        assert_eq!(daemon.evdev().lock().unwrap().open_count(), 0);

        drop(receiver);
        drop(sender);
        drop(daemon);
    }

    #[test]
    fn route_multicast_cross_process_subscribe_filter_and_prune() {
        use crate::route::{RTMGRP_IPV4_IFADDR, RTMGRP_IPV4_ROUTE, RTMGRP_LINK};
        use std::os::fd::FromRawFd;

        let sock = tmp_sock("route-multicast");
        let daemon = ContainerDaemon::spawn("route-test".into(), sock.clone()).unwrap();

        let make_pair = || {
            let mut fds = [-1i32; 2];
            assert_eq!(
                // SAFETY: The output array contains two writable socket descriptor slots.
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
                0
            );
            // SAFETY: The successful syscall transferred a fresh descriptor, adopted exactly once.
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
        };
        let recv_nb = |fd: i32| -> Option<Vec<u8>> {
            let mut buf = vec![0u8; 2048];
            // SAFETY: The receive buffer is writable for the supplied length.
            let n =
                unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
            if n > 0 {
                buf.truncate(n as usize);
                Some(buf)
            } else {
                None
            }
        };

        let (r_netstack, w_netstack) = make_pair();
        let (r_other, w_other) = make_pair();

        let mut c_netstack = ContainerClient::connect(&sock).unwrap();
        let sub_ns = c_netstack
            .route_subscribe(0, RTMGRP_IPV4_IFADDR | RTMGRP_LINK, Some(w_netstack.as_raw_fd()))
            .unwrap();
        assert!(sub_ns > 0);
        // Drop local write end; daemon now holds its own duplicated write end via SCM_RIGHTS.
        drop(w_netstack);

        let mut c_other = ContainerClient::connect(&sock).unwrap();
        let sub_other = c_other
            .route_subscribe(0, RTMGRP_IPV4_ROUTE, Some(w_other.as_raw_fd()))
            .unwrap();
        assert!(sub_other > 0);
        drop(w_other);

        // Simulate netd broadcasting RTM_NEWADDR on RTMGRP_IPV4_IFADDR.
        let mut c_netd = ContainerClient::connect(&sock).unwrap();
        let _netd_vpid = c_netd
            .register_process(3200, None, 0, "netd", "/system/bin/netd", &[])
            .unwrap();
        let rtm_newaddr = [20u8, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 24, 0, 0];
        assert_eq!(c_netd.route_broadcast(RTMGRP_IPV4_IFADDR, &rtm_newaddr).unwrap(), 1);
        assert_eq!(recv_nb(r_netstack.as_raw_fd()).as_deref(), Some(&rtm_newaddr[..]));
        assert_eq!(recv_nb(r_other.as_raw_fd()), None);

        // Simulate NETLINK_ADD_MEMBERSHIP on c_other adding RTMGRP_IPV4_IFADDR.
        assert_eq!(
            c_other
                .route_subscribe(sub_other, RTMGRP_IPV4_ROUTE | RTMGRP_IPV4_IFADDR, None)
                .unwrap(),
            sub_other
        );
        assert_eq!(c_netd.route_broadcast(RTMGRP_IPV4_IFADDR, &rtm_newaddr).unwrap(), 2);
        assert_eq!(recv_nb(r_netstack.as_raw_fd()).as_deref(), Some(&rtm_newaddr[..]));
        assert_eq!(recv_nb(r_other.as_raw_fd()).as_deref(), Some(&rtm_newaddr[..]));

        // Closing c_other's read end prunes it on the next broadcast.
        drop(r_other);
        assert_eq!(c_netd.route_broadcast(RTMGRP_IPV4_IFADDR, &rtm_newaddr).unwrap(), 1);
        assert_eq!(daemon.route().lock().unwrap().subscriber_count(), 1);
        assert_eq!(recv_nb(r_netstack.as_raw_fd()).as_deref(), Some(&rtm_newaddr[..]));

        drop(r_netstack);
        drop(c_netstack);
        drop(c_other);
        drop(c_netd);
        drop(daemon);
    }

    #[test]
    fn binder_v2_oneway_async_serialization_handle_ref_and_abort_e2e() {
        use crate::binder::{BINDER_TYPE_BINDER, FLAT_BINDER_OBJ_SIZE, TF_ONE_WAY};

        let sock = tmp_sock("binder-async-fifo-e2e");
        let daemon = ContainerDaemon::spawn("binder-async-test".into(), sock.clone()).unwrap();

        let mut mgr = ContainerClient::connect(&sock).unwrap();
        let mgr_vpid = mgr
            .register_process(4100, None, 0, "servicemanager", "/system/bin/servicemanager", &[])
            .unwrap();
        let (mgr_cid, _mgr_wake) = mgr.binder_open_v2(BinderDomain::Binder, mgr_vpid).unwrap();
        mgr.binder_set_context_mgr_v2(BinderDomain::Binder, mgr_cid, mgr_vpid)
            .unwrap();

        let mut srv = ContainerClient::connect(&sock).unwrap();
        let srv_vpid = srv
            .register_process(4101, None, 0, "gms", "/system/bin/app_process64", &[])
            .unwrap();
        let (srv_cid, srv_wake) = srv.binder_open_v2(BinderDomain::Binder, srv_vpid).unwrap();
        srv.binder_looper(BinderDomain::Binder, srv_cid, srv_vpid, 1, BinderLooperOp::Enter)
            .unwrap();
        srv.binder_looper(BinderDomain::Binder, srv_cid, srv_vpid, 2, BinderLooperOp::Enter)
            .unwrap();

        // Export a BBinder node from srv to mgr.
        let mut obj = [0u8; FLAT_BINDER_OBJ_SIZE];
        obj[0..4].copy_from_slice(&BINDER_TYPE_BINDER.to_le_bytes());
        obj[8..16].copy_from_slice(&0x1234_0000u64.to_le_bytes());
        obj[16..24].copy_from_slice(&0x5678u64.to_le_bytes());
        srv.binder_transact_v2(
            BinderDomain::Binder,
            srv_cid,
            srv_vpid,
            3,
            1000,
            0,
            1,
            TF_ONE_WAY,
            &obj,
            &[0],
            &[],
            &[],
        )
        .unwrap();
        let reg = mgr
            .binder_recv_v2(BinderDomain::Binder, mgr_cid, mgr_vpid, 10)
            .unwrap()
            .expect("mgr receives registration");
        assert_ne!(reg.async_token, 0);
        let srv_handle = u64::from_le_bytes(reg.payload[8..16].try_into().unwrap()) as u32;
        mgr.binder_async_done(BinderDomain::Binder, mgr_cid, reg.async_token)
            .unwrap();

        // Send 2 TF_ONE_WAY transactions to srv_handle (scheduleCreateService + scheduleBindService).
        mgr.binder_transact_v2(
            BinderDomain::Binder,
            mgr_cid,
            mgr_vpid,
            10,
            1000,
            srv_handle,
            101,
            TF_ONE_WAY,
            b"scheduleCreateService".as_slice(),
            &[],
            &[],
            &[],
        )
        .unwrap();
        mgr.binder_transact_v2(
            BinderDomain::Binder,
            mgr_cid,
            mgr_vpid,
            10,
            1000,
            srv_handle,
            102,
            TF_ONE_WAY,
            b"scheduleBindService".as_slice(),
            &[],
            &[],
            &[],
        )
        .unwrap();

        // Looper 1 pops txn 101; looper 2 MUST see None until async_done fires!
        let m1 = srv
            .binder_recv_v2(BinderDomain::Binder, srv_cid, srv_vpid, 1)
            .unwrap()
            .expect("looper 1 pops createService");
        assert_eq!(m1.code, 101);
        assert_ne!(m1.async_token, 0);
        assert!(
            srv.binder_recv_v2(BinderDomain::Binder, srv_cid, srv_vpid, 2)
                .unwrap()
                .is_none()
        );

        // Non-owner mgr attempting to spoof async_done for srv's token fails with -EPERM!
        assert_eq!(
            mgr.binder_async_done(BinderDomain::Binder, mgr_cid, m1.async_token),
            Err(-libc::EPERM)
        );
        assert!(
            srv.binder_recv_v2(BinderDomain::Binder, srv_cid, srv_vpid, 2)
                .unwrap()
                .is_none()
        );

        // Owner srv sends OP_BINDER_ASYNC_DONE -> wakes srv_wake and releases txn 102!
        srv.binder_async_done(BinderDomain::Binder, srv_cid, m1.async_token)
            .unwrap();
        let mut pfd = [wc_unix_ipc::PollEntry::new(srv_wake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 100).unwrap(), 1);
        let m2 = srv
            .binder_recv_v2(BinderDomain::Binder, srv_cid, srv_vpid, 2)
            .unwrap()
            .expect("looper 2 pops bindService after async_done");
        assert_eq!(m2.code, 102);
        assert_ne!(m2.async_token, 0);
        srv.binder_async_done(BinderDomain::Binder, srv_cid, m2.async_token)
            .unwrap();

        // Sync transaction aborted via OP_BINDER_ABORT_TXN delivers DeadReply(code=1).
        mgr.binder_transact_v2(
            BinderDomain::Binder,
            mgr_cid,
            mgr_vpid,
            10,
            1000,
            srv_handle,
            200,
            0,
            b"sync-req".as_slice(),
            &[],
            &[],
            &[],
        )
        .unwrap();
        let sync_in = srv
            .binder_recv_v2(BinderDomain::Binder, srv_cid, srv_vpid, 1)
            .unwrap()
            .expect("srv receives sync request");
        assert_eq!(sync_in.code, 200);
        srv.binder_abort_txn(BinderDomain::Binder, srv_cid, srv_vpid, 1)
            .unwrap();
        let aborted = mgr
            .binder_recv_v2(BinderDomain::Binder, mgr_cid, mgr_vpid, 10)
            .unwrap()
            .expect("mgr receives BR_FAILED_REPLY");
        assert_eq!(aborted.kind, BinderMsgKind::DeadReply);
        assert_eq!(aborted.code, 1);

        // Releasing mgr's handle ref removes the handle cleanly.
        mgr.binder_handle_ref(BinderDomain::Binder, mgr_cid, mgr_vpid, srv_handle, -1, 0)
            .unwrap();
        assert_eq!(
            mgr.binder_transact_v2(
                BinderDomain::Binder,
                mgr_cid,
                mgr_vpid,
                10,
                1000,
                srv_handle,
                201,
                TF_ONE_WAY,
                &[],
                &[],
                &[],
                &[],
            ),
            Err(-libc::ENOENT)
        );

        drop(srv_wake);
        drop(srv);
        drop(mgr);
        drop(daemon);
    }
}

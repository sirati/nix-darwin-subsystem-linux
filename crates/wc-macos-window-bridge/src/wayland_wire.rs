//! Minimal, zero-dependency Wayland binary wire client over Unix domain
//! sockets with `SCM_RIGHTS` file-descriptor passing.
//!
//! Covers the exact protocol subset needed by the macOS window proxy:
//! `wl_display`, `wl_registry`, `wl_callback`, `wl_compositor`, `wl_region`,
//! `wl_shm`, `wl_shm_pool`, `wl_buffer`, `wl_surface`, `xdg_wm_base`,
//! `xdg_surface`, `xdg_toplevel`, `wp_viewporter`, `wp_viewport`,
//! `wp_single_pixel_buffer_manager_v1`, `zwp_linux_dmabuf_v1`, and
//! `zwp_linux_buffer_params_v1`.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

// ------------------------------------------------------------ Wire codec ---

/// Encodes Wayland request argument payloads (32-bit aligned, little-endian).
#[derive(Debug, Default)]
pub struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    pub fn new() -> Self {
        Self { buf: Vec::with_capacity(64) }
    }

    pub fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn put_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Wayland 24.8 signed fixed-point number.
    pub fn put_fixed(&mut self, v: f64) {
        let fixed = (v * 256.0).round() as i32;
        self.put_i32(fixed);
    }

    pub fn put_string(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let len_with_nul = (bytes.len() + 1) as u32;
        self.put_u32(len_with_nul);
        self.buf.extend_from_slice(bytes);
        self.buf.push(0);
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    pub fn put_array(&mut self, data: &[u8]) {
        self.put_u32(data.len() as u32);
        self.buf.extend_from_slice(data);
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Decodes Wayland event argument payloads.
pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn get_u32(&mut self) -> io::Result<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u32"));
        }
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    pub fn get_i32(&mut self) -> io::Result<i32> {
        self.get_u32().map(|v| v as i32)
    }

    /// Wayland 24.8 signed fixed-point number.
    pub fn get_fixed(&mut self) -> io::Result<f64> {
        self.get_i32().map(|v| (v as f64) / 256.0)
    }

    pub fn get_string(&mut self) -> io::Result<String> {
        let len = self.get_u32()? as usize;
        if len == 0 {
            return Ok(String::new());
        }
        let padded = (len + 3) & !3;
        if self.pos + padded > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated wire string",
            ));
        }
        let raw = &self.buf[self.pos..self.pos + len];
        self.pos += padded;
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        Ok(String::from_utf8_lossy(trimmed).into_owned())
    }

    pub fn get_array(&mut self) -> io::Result<Vec<u8>> {
        let len = self.get_u32()? as usize;
        let padded = (len + 3) & !3;
        if self.pos + padded > self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated wire array",
            ));
        }
        let out = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += padded;
        Ok(out)
    }
}

/// One framed Wayland wire message (header + payload + any ancillary fds).
#[derive(Debug)]
pub struct WireMessage {
    pub object_id: u32,
    pub opcode: u16,
    pub payload: Vec<u8>,
    pub fds: Vec<OwnedFd>,
}

/// Encode header + payload into wire bytes.
pub fn encode_frame(object_id: u32, opcode: u16, payload: &[u8]) -> io::Result<Vec<u8>> {
    let total = 8 + payload.len();
    if total > u16::MAX as usize || !total.is_multiple_of(4) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid wayland message size {total}"),
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&object_id.to_le_bytes());
    let word1 = ((total as u32) << 16) | (opcode as u32);
    out.extend_from_slice(&word1.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

// --------------------------------------------------- Low-level SCM_RIGHTS ---

#[cfg(unix)]
pub fn send_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<()> {
    let mut offset = 0usize;
    let mut fds_sent = fds.is_empty();

    while offset < data.len() {
        let slice = &data[offset..];
        let mut iov = libc::iovec {
            iov_base: slice.as_ptr() as *mut libc::c_void,
            iov_len: slice.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;

        let mut cmsg_buf = [0u8; 256];
        if !fds_sent {
            let fds_bytes = std::mem::size_of_val(fds);
            let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
            if space > cmsg_buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "too many fds for single SCM_RIGHTS message",
                ));
            }
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = space as _;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as _;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr() as *const u8,
                    libc::CMSG_DATA(cmsg),
                    fds_bytes,
                );
            }
        }

        let n = unsafe { libc::sendmsg(fd, &msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "wayland socket closed during sendmsg",
            ));
        }
        offset += n as usize;
        fds_sent = true;
    }
    Ok(())
}

#[cfg(unix)]
pub fn recv_with_fds(
    fd: RawFd,
    buf: &mut [u8],
    out_fds: &mut VecDeque<OwnedFd>,
) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u8; 256];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    loop {
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET
                    && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                {
                    let data_ptr = libc::CMSG_DATA(cmsg);
                    let header_len = data_ptr as usize - cmsg as usize;
                    let cmsg_len = (*cmsg).cmsg_len as usize;
                    if cmsg_len >= header_len {
                        let payload_bytes = cmsg_len - header_len;
                        let count = payload_bytes / std::mem::size_of::<RawFd>();
                        for i in 0..count {
                            let mut raw_fd: RawFd = -1;
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(i * std::mem::size_of::<RawFd>()),
                                (&mut raw_fd as *mut RawFd).cast::<u8>(),
                                std::mem::size_of::<RawFd>(),
                            );
                            if raw_fd >= 0 {
                                out_fds.push_back(OwnedFd::from_raw_fd(raw_fd));
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        return Ok(n as usize);
    }
}

// ------------------------------------------------------ Protocol opcodes ---

pub const WL_DISPLAY_ID: u32 = 1;

pub mod opcodes {
    // wl_display
    pub const WL_DISPLAY_SYNC: u16 = 0;
    pub const WL_DISPLAY_GET_REGISTRY: u16 = 1;
    pub const WL_DISPLAY_EVT_ERROR: u16 = 0;
    pub const WL_DISPLAY_EVT_DELETE_ID: u16 = 1;

    // wl_callback
    pub const WL_CALLBACK_EVT_DONE: u16 = 0;

    // wl_registry
    pub const WL_REGISTRY_BIND: u16 = 0;
    pub const WL_REGISTRY_EVT_GLOBAL: u16 = 0;
    pub const WL_REGISTRY_EVT_GLOBAL_REMOVE: u16 = 1;

    // wl_compositor
    pub const WL_COMPOSITOR_CREATE_SURFACE: u16 = 0;
    pub const WL_COMPOSITOR_CREATE_REGION: u16 = 1;

    // wl_region
    pub const WL_REGION_DESTROY: u16 = 0;
    pub const WL_REGION_ADD: u16 = 1;

    // wl_shm
    pub const WL_SHM_CREATE_POOL: u16 = 0;
    pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;
    pub const WL_SHM_FORMAT_XRGB8888: u32 = 1;

    // wl_shm_pool
    pub const WL_SHM_POOL_CREATE_BUFFER: u16 = 0;
    pub const WL_SHM_POOL_DESTROY: u16 = 1;

    // wl_buffer
    pub const WL_BUFFER_DESTROY: u16 = 0;
    pub const WL_BUFFER_EVT_RELEASE: u16 = 0;

    // wl_surface
    pub const WL_SURFACE_DESTROY: u16 = 0;
    pub const WL_SURFACE_ATTACH: u16 = 1;
    pub const WL_SURFACE_DAMAGE: u16 = 2;
    pub const WL_SURFACE_SET_OPAQUE_REGION: u16 = 4;
    pub const WL_SURFACE_SET_INPUT_REGION: u16 = 5;
    pub const WL_SURFACE_COMMIT: u16 = 6;
    pub const WL_SURFACE_DAMAGE_BUFFER: u16 = 9;

    // xdg_wm_base
    pub const XDG_WM_BASE_DESTROY: u16 = 0;
    pub const XDG_WM_BASE_GET_XDG_SURFACE: u16 = 2;
    pub const XDG_WM_BASE_PONG: u16 = 3;
    pub const XDG_WM_BASE_EVT_PING: u16 = 0;

    // xdg_surface
    pub const XDG_SURFACE_DESTROY: u16 = 0;
    pub const XDG_SURFACE_GET_TOPLEVEL: u16 = 1;
    pub const XDG_SURFACE_SET_WINDOW_GEOMETRY: u16 = 3;
    pub const XDG_SURFACE_ACK_CONFIGURE: u16 = 4;
    pub const XDG_SURFACE_EVT_CONFIGURE: u16 = 0;

    // xdg_toplevel
    pub const XDG_TOPLEVEL_DESTROY: u16 = 0;
    pub const XDG_TOPLEVEL_SET_TITLE: u16 = 2;
    pub const XDG_TOPLEVEL_SET_APP_ID: u16 = 3;
    pub const XDG_TOPLEVEL_MOVE: u16 = 5;
    pub const XDG_TOPLEVEL_RESIZE: u16 = 6;
    pub const XDG_TOPLEVEL_SET_MAXIMIZED: u16 = 9;
    pub const XDG_TOPLEVEL_UNSET_MAXIMIZED: u16 = 10;
    pub const XDG_TOPLEVEL_SET_MINIMIZED: u16 = 13;
    pub const XDG_TOPLEVEL_EVT_CONFIGURE: u16 = 0;
    pub const XDG_TOPLEVEL_EVT_CLOSE: u16 = 1;

    // xdg_toplevel resize edges
    pub const XDG_TOPLEVEL_RESIZE_EDGE_NONE: u32 = 0;
    pub const XDG_TOPLEVEL_RESIZE_EDGE_TOP: u32 = 1;
    pub const XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM: u32 = 2;
    pub const XDG_TOPLEVEL_RESIZE_EDGE_LEFT: u32 = 4;
    pub const XDG_TOPLEVEL_RESIZE_EDGE_TOP_LEFT: u32 = 5;
    pub const XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM_LEFT: u32 = 6;
    pub const XDG_TOPLEVEL_RESIZE_EDGE_RIGHT: u32 = 8;
    pub const XDG_TOPLEVEL_RESIZE_EDGE_TOP_RIGHT: u32 = 9;
    pub const XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM_RIGHT: u32 = 10;

    // xdg_toplevel states
    pub const XDG_TOPLEVEL_STATE_MAXIMIZED: u32 = 1;
    pub const XDG_TOPLEVEL_STATE_FULLSCREEN: u32 = 2;
    pub const XDG_TOPLEVEL_STATE_RESIZING: u32 = 3;
    pub const XDG_TOPLEVEL_STATE_ACTIVATED: u32 = 4;

    // wl_seat / wl_pointer
    pub const WL_SEAT_GET_POINTER: u16 = 0;
    pub const WL_SEAT_RELEASE: u16 = 3;
    pub const WL_SEAT_EVT_CAPABILITIES: u16 = 0;
    pub const WL_SEAT_CAPABILITY_POINTER: u32 = 1;

    pub const WL_POINTER_RELEASE: u16 = 1;
    pub const WL_POINTER_EVT_ENTER: u16 = 0;
    pub const WL_POINTER_EVT_LEAVE: u16 = 1;
    pub const WL_POINTER_EVT_MOTION: u16 = 2;
    pub const WL_POINTER_EVT_BUTTON: u16 = 3;
    pub const WL_POINTER_BUTTON_LEFT: u32 = 0x110;
    pub const WL_POINTER_BUTTON_STATE_RELEASED: u32 = 0;
    pub const WL_POINTER_BUTTON_STATE_PRESSED: u32 = 1;

    // zxdg_decoration_manager_v1 / zxdg_toplevel_decoration_v1
    pub const ZXDG_DECORATION_MANAGER_DESTROY: u16 = 0;
    pub const ZXDG_DECORATION_MANAGER_GET_TOPLEVEL_DECORATION: u16 = 1;
    pub const ZXDG_TOPLEVEL_DECORATION_DESTROY: u16 = 0;
    pub const ZXDG_TOPLEVEL_DECORATION_SET_MODE: u16 = 1;
    pub const ZXDG_TOPLEVEL_DECORATION_UNSET_MODE: u16 = 2;
    pub const ZXDG_TOPLEVEL_DECORATION_EVT_CONFIGURE: u16 = 0;
    pub const ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE: u32 = 1;
    pub const ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE: u32 = 2;

    // ext_data_control_manager_v1 / zwlr_data_control_manager_v1 (identical core opcodes)
    pub const DATA_CONTROL_MANAGER_CREATE_DATA_SOURCE: u16 = 0;
    pub const DATA_CONTROL_MANAGER_GET_DATA_DEVICE: u16 = 1;
    pub const DATA_CONTROL_MANAGER_DESTROY: u16 = 2;
    pub const DATA_CONTROL_DEVICE_SET_SELECTION: u16 = 0;
    pub const DATA_CONTROL_DEVICE_DESTROY: u16 = 1;
    pub const DATA_CONTROL_DEVICE_EVT_DATA_OFFER: u16 = 0;
    pub const DATA_CONTROL_DEVICE_EVT_SELECTION: u16 = 1;
    pub const DATA_CONTROL_DEVICE_EVT_FINISHED: u16 = 2;
    pub const DATA_CONTROL_SOURCE_OFFER: u16 = 0;
    pub const DATA_CONTROL_SOURCE_DESTROY: u16 = 1;
    pub const DATA_CONTROL_SOURCE_EVT_SEND: u16 = 0;
    pub const DATA_CONTROL_SOURCE_EVT_CANCELLED: u16 = 1;
    pub const DATA_CONTROL_OFFER_RECEIVE: u16 = 0;
    pub const DATA_CONTROL_OFFER_DESTROY: u16 = 1;
    pub const DATA_CONTROL_OFFER_EVT_OFFER: u16 = 0;

    // wp_viewporter / wp_viewport
    pub const WP_VIEWPORTER_DESTROY: u16 = 0;
    pub const WP_VIEWPORTER_GET_VIEWPORT: u16 = 1;
    pub const WP_VIEWPORT_DESTROY: u16 = 0;
    pub const WP_VIEWPORT_SET_SOURCE: u16 = 1;
    pub const WP_VIEWPORT_SET_DESTINATION: u16 = 2;

    // wp_single_pixel_buffer_manager_v1
    pub const WP_SINGLE_PIXEL_DESTROY: u16 = 0;
    pub const WP_SINGLE_PIXEL_CREATE_U32_RGBA: u16 = 1;

    // zwp_linux_dmabuf_v1 / zwp_linux_buffer_params_v1
    pub const ZWP_LINUX_DMABUF_DESTROY: u16 = 0;
    pub const ZWP_LINUX_DMABUF_CREATE_PARAMS: u16 = 1;
    pub const ZWP_LINUX_BUFFER_PARAMS_DESTROY: u16 = 0;
    pub const ZWP_LINUX_BUFFER_PARAMS_ADD: u16 = 1;
    pub const ZWP_LINUX_BUFFER_PARAMS_CREATE_IMMED: u16 = 3;
}

// ------------------------------------------------------ WaylandConnection ---

/// Minimal raw Wayland client connection.
pub struct WaylandConnection {
    stream: UnixStream,
    next_id: u32,
    rx_bytes: Vec<u8>,
    rx_fds: VecDeque<OwnedFd>,
    pending_events: VecDeque<WireMessage>,
}

impl WaylandConnection {
    pub fn connect(socket_path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(socket_path)?;
        Ok(Self::from_stream(stream))
    }

    pub fn from_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            next_id: 2,
            rx_bytes: Vec::with_capacity(4096),
            rx_fds: VecDeque::new(),
            pending_events: VecDeque::new(),
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    pub fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).unwrap_or(2);
        id
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.stream.set_nonblocking(nonblocking)
    }

    pub fn send(&mut self, object_id: u32, opcode: u16, payload: &[u8]) -> io::Result<()> {
        self.send_fds(object_id, opcode, payload, &[])
    }

    pub fn send_fds(
        &mut self,
        object_id: u32,
        opcode: u16,
        payload: &[u8],
        fds: &[RawFd],
    ) -> io::Result<()> {
        let frame = encode_frame(object_id, opcode, payload)?;
        send_with_fds(self.stream.as_raw_fd(), &frame, fds)
    }

    /// Read available bytes from the socket and parse complete Wayland messages.
    /// When `drain_until_wouldblock` is true (non-blocking mode), loops across
    /// `SCM_RIGHTS` boundaries until `WouldBlock`.
    pub fn pump_read(&mut self, drain_until_wouldblock: bool) -> io::Result<usize> {
        let mut total_read = 0usize;
        let mut chunk = [0u8; 4096];
        loop {
            match recv_with_fds(self.stream.as_raw_fd(), &mut chunk, &mut self.rx_fds) {
                Ok(0) => {
                    if total_read == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "wayland compositor closed connection",
                        ));
                    }
                    break;
                }
                Ok(n) => {
                    self.rx_bytes.extend_from_slice(&chunk[..n]);
                    total_read += n;
                    if !drain_until_wouldblock {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        self.decode_buffered_messages()?;
        Ok(total_read)
    }

    fn decode_buffered_messages(&mut self) -> io::Result<()> {
        let mut cursor = 0usize;
        while self.rx_bytes.len() - cursor >= 8 {
            let object_id =
                u32::from_le_bytes(self.rx_bytes[cursor..cursor + 4].try_into().unwrap());
            let word1 =
                u32::from_le_bytes(self.rx_bytes[cursor + 4..cursor + 8].try_into().unwrap());
            let size = (word1 >> 16) as usize;
            let opcode = (word1 & 0xffff) as u16;
            if size < 8 || !size.is_multiple_of(4) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed wayland message size {size}"),
                ));
            }
            if self.rx_bytes.len() - cursor < size {
                break;
            }
            let payload = self.rx_bytes[cursor + 8..cursor + size].to_vec();
            cursor += size;
            self.pending_events.push_back(WireMessage {
                object_id,
                opcode,
                payload,
                fds: Vec::new(),
            });
        }
        if cursor > 0 {
            self.rx_bytes.drain(..cursor);
        }
        Ok(())
    }

    /// Pop the next decoded event if one is buffered.
    pub fn next_event(&mut self) -> Option<WireMessage> {
        self.pending_events.pop_front()
    }

    /// Pop the next ancillary file descriptor received via `SCM_RIGHTS`.
    pub fn take_rx_fd(&mut self) -> Option<OwnedFd> {
        self.rx_fds.pop_front()
    }

    /// Drain all currently available events (non-blocking).
    pub fn drain_events_nonblocking(&mut self) -> io::Result<Vec<WireMessage>> {
        self.set_nonblocking(true)?;
        let res = self.pump_read(true);
        let _ = self.set_nonblocking(false);
        res?;
        Ok(self.pending_events.drain(..).collect())
    }

    /// Synchronous Wayland roundtrip (`wl_display.sync`). Any unrelated events
    /// received before `wl_callback.done` stay queued in `pending_events`.
    pub fn roundtrip(&mut self) -> io::Result<()> {
        let cb_id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(cb_id);
        self.send(WL_DISPLAY_ID, opcodes::WL_DISPLAY_SYNC, &w.into_bytes())?;

        self.set_nonblocking(false)?;
        let mut deferred = VecDeque::new();
        loop {
            while let Some(msg) = self.pending_events.pop_front() {
                if msg.object_id == cb_id && msg.opcode == opcodes::WL_CALLBACK_EVT_DONE {
                    while let Some(old) = deferred.pop_back() {
                        self.pending_events.push_front(old);
                    }
                    return Ok(());
                }
                if msg.object_id == WL_DISPLAY_ID && msg.opcode == opcodes::WL_DISPLAY_EVT_ERROR {
                    let mut r = WireReader::new(&msg.payload);
                    let err_obj = r.get_u32().unwrap_or(0);
                    let err_code = r.get_u32().unwrap_or(0);
                    let err_msg = r.get_string().unwrap_or_default();
                    return Err(io::Error::other(format!(
                        "wl_display error on object {err_obj} (code {err_code}): {err_msg}"
                    )));
                }
                deferred.push_back(msg);
            }
            self.pump_read(false)?;
        }
    }

    // ---- Convenience protocol requests ----

    pub fn get_registry(&mut self) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        self.send(WL_DISPLAY_ID, opcodes::WL_DISPLAY_GET_REGISTRY, &w.into_bytes())?;
        Ok(id)
    }

    pub fn registry_bind(
        &mut self,
        registry_id: u32,
        name: u32,
        interface: &str,
        version: u32,
    ) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(name);
        w.put_string(interface);
        w.put_u32(version);
        w.put_u32(id);
        self.send(registry_id, opcodes::WL_REGISTRY_BIND, &w.into_bytes())?;
        Ok(id)
    }

    pub fn compositor_create_surface(&mut self, compositor_id: u32) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        self.send(compositor_id, opcodes::WL_COMPOSITOR_CREATE_SURFACE, &w.into_bytes())?;
        Ok(id)
    }

    pub fn compositor_create_region(&mut self, compositor_id: u32) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        self.send(compositor_id, opcodes::WL_COMPOSITOR_CREATE_REGION, &w.into_bytes())?;
        Ok(id)
    }

    pub fn region_destroy(&mut self, region_id: u32) -> io::Result<()> {
        self.send(region_id, opcodes::WL_REGION_DESTROY, &[])
    }

    pub fn region_add(
        &mut self,
        region_id: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_i32(x);
        w.put_i32(y);
        w.put_i32(width);
        w.put_i32(height);
        self.send(region_id, opcodes::WL_REGION_ADD, &w.into_bytes())
    }

    pub fn shm_create_pool(&mut self, shm_id: u32, fd: RawFd, size: i32) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        w.put_i32(size);
        self.send_fds(shm_id, opcodes::WL_SHM_CREATE_POOL, &w.into_bytes(), &[fd])?;
        Ok(id)
    }

    pub fn shm_pool_create_buffer(
        &mut self,
        pool_id: u32,
        offset: i32,
        width: i32,
        height: i32,
        stride: i32,
        format: u32,
    ) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        w.put_i32(offset);
        w.put_i32(width);
        w.put_i32(height);
        w.put_i32(stride);
        w.put_u32(format);
        self.send(pool_id, opcodes::WL_SHM_POOL_CREATE_BUFFER, &w.into_bytes())?;
        Ok(id)
    }

    pub fn shm_pool_destroy(&mut self, pool_id: u32) -> io::Result<()> {
        self.send(pool_id, opcodes::WL_SHM_POOL_DESTROY, &[])
    }

    pub fn buffer_destroy(&mut self, buffer_id: u32) -> io::Result<()> {
        self.send(buffer_id, opcodes::WL_BUFFER_DESTROY, &[])
    }

    pub fn surface_destroy(&mut self, surface_id: u32) -> io::Result<()> {
        self.send(surface_id, opcodes::WL_SURFACE_DESTROY, &[])
    }

    pub fn surface_attach(&mut self, surface_id: u32, buffer_id: u32, x: i32, y: i32) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(buffer_id);
        w.put_i32(x);
        w.put_i32(y);
        self.send(surface_id, opcodes::WL_SURFACE_ATTACH, &w.into_bytes())
    }

    pub fn surface_damage(&mut self, surface_id: u32, x: i32, y: i32, width: i32, height: i32) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_i32(x);
        w.put_i32(y);
        w.put_i32(width);
        w.put_i32(height);
        self.send(surface_id, opcodes::WL_SURFACE_DAMAGE, &w.into_bytes())
    }

    pub fn surface_set_opaque_region(&mut self, surface_id: u32, region_id: u32) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(region_id);
        self.send(surface_id, opcodes::WL_SURFACE_SET_OPAQUE_REGION, &w.into_bytes())
    }

    pub fn surface_set_input_region(&mut self, surface_id: u32, region_id: u32) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(region_id);
        self.send(surface_id, opcodes::WL_SURFACE_SET_INPUT_REGION, &w.into_bytes())
    }

    pub fn surface_commit(&mut self, surface_id: u32) -> io::Result<()> {
        self.send(surface_id, opcodes::WL_SURFACE_COMMIT, &[])
    }

    pub fn xdg_wm_base_get_surface(&mut self, wm_base_id: u32, surface_id: u32) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        w.put_u32(surface_id);
        self.send(wm_base_id, opcodes::XDG_WM_BASE_GET_XDG_SURFACE, &w.into_bytes())?;
        Ok(id)
    }

    pub fn xdg_wm_base_pong(&mut self, wm_base_id: u32, serial: u32) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(serial);
        self.send(wm_base_id, opcodes::XDG_WM_BASE_PONG, &w.into_bytes())
    }

    pub fn xdg_surface_get_toplevel(&mut self, xdg_surface_id: u32) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        self.send(xdg_surface_id, opcodes::XDG_SURFACE_GET_TOPLEVEL, &w.into_bytes())?;
        Ok(id)
    }

    pub fn xdg_surface_set_window_geometry(
        &mut self,
        xdg_surface_id: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_i32(x);
        w.put_i32(y);
        w.put_i32(width);
        w.put_i32(height);
        self.send(
            xdg_surface_id,
            opcodes::XDG_SURFACE_SET_WINDOW_GEOMETRY,
            &w.into_bytes(),
        )
    }

    pub fn xdg_surface_ack_configure(&mut self, xdg_surface_id: u32, serial: u32) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(serial);
        self.send(xdg_surface_id, opcodes::XDG_SURFACE_ACK_CONFIGURE, &w.into_bytes())
    }

    pub fn xdg_surface_destroy(&mut self, xdg_surface_id: u32) -> io::Result<()> {
        self.send(xdg_surface_id, opcodes::XDG_SURFACE_DESTROY, &[])
    }

    pub fn xdg_toplevel_set_title(&mut self, toplevel_id: u32, title: &str) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_string(title);
        self.send(toplevel_id, opcodes::XDG_TOPLEVEL_SET_TITLE, &w.into_bytes())
    }

    pub fn xdg_toplevel_set_app_id(&mut self, toplevel_id: u32, app_id: &str) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_string(app_id);
        self.send(toplevel_id, opcodes::XDG_TOPLEVEL_SET_APP_ID, &w.into_bytes())
    }

    pub fn xdg_toplevel_set_minimized(&mut self, toplevel_id: u32) -> io::Result<()> {
        self.send(toplevel_id, opcodes::XDG_TOPLEVEL_SET_MINIMIZED, &[])
    }

    pub fn xdg_toplevel_set_maximized(&mut self, toplevel_id: u32) -> io::Result<()> {
        self.send(toplevel_id, opcodes::XDG_TOPLEVEL_SET_MAXIMIZED, &[])
    }

    pub fn xdg_toplevel_unset_maximized(&mut self, toplevel_id: u32) -> io::Result<()> {
        self.send(toplevel_id, opcodes::XDG_TOPLEVEL_UNSET_MAXIMIZED, &[])
    }

    pub fn xdg_toplevel_move(
        &mut self,
        toplevel_id: u32,
        seat_id: u32,
        serial: u32,
    ) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(seat_id);
        w.put_u32(serial);
        self.send(toplevel_id, opcodes::XDG_TOPLEVEL_MOVE, &w.into_bytes())
    }

    pub fn xdg_toplevel_resize(
        &mut self,
        toplevel_id: u32,
        seat_id: u32,
        serial: u32,
        edges: u32,
    ) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(seat_id);
        w.put_u32(serial);
        w.put_u32(edges);
        self.send(toplevel_id, opcodes::XDG_TOPLEVEL_RESIZE, &w.into_bytes())
    }

    pub fn xdg_toplevel_destroy(&mut self, toplevel_id: u32) -> io::Result<()> {
        self.send(toplevel_id, opcodes::XDG_TOPLEVEL_DESTROY, &[])
    }

    pub fn seat_get_pointer(&mut self, seat_id: u32) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        self.send(seat_id, opcodes::WL_SEAT_GET_POINTER, &w.into_bytes())?;
        Ok(id)
    }

    pub fn pointer_release(&mut self, pointer_id: u32) -> io::Result<()> {
        self.send(pointer_id, opcodes::WL_POINTER_RELEASE, &[])
    }

    pub fn xdg_decoration_get_toplevel_decoration(
        &mut self,
        manager_id: u32,
        toplevel_id: u32,
    ) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        w.put_u32(toplevel_id);
        self.send(
            manager_id,
            opcodes::ZXDG_DECORATION_MANAGER_GET_TOPLEVEL_DECORATION,
            &w.into_bytes(),
        )?;
        Ok(id)
    }

    pub fn xdg_toplevel_decoration_set_mode(
        &mut self,
        decoration_id: u32,
        mode: u32,
    ) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(mode);
        self.send(
            decoration_id,
            opcodes::ZXDG_TOPLEVEL_DECORATION_SET_MODE,
            &w.into_bytes(),
        )
    }

    pub fn xdg_toplevel_decoration_destroy(&mut self, decoration_id: u32) -> io::Result<()> {
        self.send(decoration_id, opcodes::ZXDG_TOPLEVEL_DECORATION_DESTROY, &[])
    }

    pub fn data_control_create_data_source(&mut self, manager_id: u32) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        self.send(
            manager_id,
            opcodes::DATA_CONTROL_MANAGER_CREATE_DATA_SOURCE,
            &w.into_bytes(),
        )?;
        Ok(id)
    }

    pub fn data_control_get_data_device(
        &mut self,
        manager_id: u32,
        seat_id: u32,
    ) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        w.put_u32(seat_id);
        self.send(
            manager_id,
            opcodes::DATA_CONTROL_MANAGER_GET_DATA_DEVICE,
            &w.into_bytes(),
        )?;
        Ok(id)
    }

    pub fn data_control_device_set_selection(
        &mut self,
        device_id: u32,
        source_id: u32,
    ) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(source_id);
        self.send(
            device_id,
            opcodes::DATA_CONTROL_DEVICE_SET_SELECTION,
            &w.into_bytes(),
        )
    }

    pub fn data_control_device_destroy(&mut self, device_id: u32) -> io::Result<()> {
        self.send(device_id, opcodes::DATA_CONTROL_DEVICE_DESTROY, &[])
    }

    pub fn data_control_source_offer(
        &mut self,
        source_id: u32,
        mime_type: &str,
    ) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_string(mime_type);
        self.send(
            source_id,
            opcodes::DATA_CONTROL_SOURCE_OFFER,
            &w.into_bytes(),
        )
    }

    pub fn data_control_source_destroy(&mut self, source_id: u32) -> io::Result<()> {
        self.send(source_id, opcodes::DATA_CONTROL_SOURCE_DESTROY, &[])
    }

    pub fn data_control_offer_receive(
        &mut self,
        offer_id: u32,
        mime_type: &str,
        write_fd: RawFd,
    ) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_string(mime_type);
        self.send_fds(
            offer_id,
            opcodes::DATA_CONTROL_OFFER_RECEIVE,
            &w.into_bytes(),
            &[write_fd],
        )
    }

    pub fn data_control_offer_destroy(&mut self, offer_id: u32) -> io::Result<()> {
        self.send(offer_id, opcodes::DATA_CONTROL_OFFER_DESTROY, &[])
    }

    pub fn viewporter_get_viewport(&mut self, viewporter_id: u32, surface_id: u32) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        w.put_u32(surface_id);
        self.send(viewporter_id, opcodes::WP_VIEWPORTER_GET_VIEWPORT, &w.into_bytes())?;
        Ok(id)
    }

    pub fn viewport_set_destination(&mut self, viewport_id: u32, width: i32, height: i32) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_i32(width);
        w.put_i32(height);
        self.send(viewport_id, opcodes::WP_VIEWPORT_SET_DESTINATION, &w.into_bytes())
    }

    pub fn viewport_destroy(&mut self, viewport_id: u32) -> io::Result<()> {
        self.send(viewport_id, opcodes::WP_VIEWPORT_DESTROY, &[])
    }

    pub fn single_pixel_create_u32_rgba(
        &mut self,
        manager_id: u32,
        r: u32,
        g: u32,
        b: u32,
        a: u32,
    ) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        w.put_u32(r);
        w.put_u32(g);
        w.put_u32(b);
        w.put_u32(a);
        self.send(manager_id, opcodes::WP_SINGLE_PIXEL_CREATE_U32_RGBA, &w.into_bytes())?;
        Ok(id)
    }

    pub fn dmabuf_create_params(&mut self, dmabuf_id: u32) -> io::Result<u32> {
        let id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(id);
        self.send(dmabuf_id, opcodes::ZWP_LINUX_DMABUF_CREATE_PARAMS, &w.into_bytes())?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn dmabuf_params_add(
        &mut self,
        params_id: u32,
        fd: RawFd,
        plane_idx: u32,
        offset: u32,
        stride: u32,
        modifier: u64,
    ) -> io::Result<()> {
        let mut w = WireWriter::new();
        w.put_u32(plane_idx);
        w.put_u32(offset);
        w.put_u32(stride);
        w.put_u32((modifier >> 32) as u32);
        w.put_u32((modifier & 0xffff_ffff) as u32);
        self.send_fds(params_id, opcodes::ZWP_LINUX_BUFFER_PARAMS_ADD, &w.into_bytes(), &[fd])
    }

    pub fn dmabuf_params_create_immed(
        &mut self,
        params_id: u32,
        width: i32,
        height: i32,
        format: u32,
        flags: u32,
    ) -> io::Result<u32> {
        let buffer_id = self.alloc_id();
        let mut w = WireWriter::new();
        w.put_u32(buffer_id);
        w.put_i32(width);
        w.put_i32(height);
        w.put_u32(format);
        w.put_u32(flags);
        self.send(
            params_id,
            opcodes::ZWP_LINUX_BUFFER_PARAMS_CREATE_IMMED,
            &w.into_bytes(),
        )?;
        Ok(buffer_id)
    }

    pub fn dmabuf_params_destroy(&mut self, params_id: u32) -> io::Result<()> {
        self.send(params_id, opcodes::ZWP_LINUX_BUFFER_PARAMS_DESTROY, &[])
    }
}

/// Create a zeroed anonymous shared-memory file descriptor of `size` bytes
/// suitable for `wl_shm.create_pool`.
pub fn create_zeroed_shm_fd(size: usize) -> io::Result<OwnedFd> {
    let size = size.max(4);
    #[cfg(target_os = "linux")]
    {
        let name = c"wc-macos-proxy-shm";
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::ftruncate(owned.as_raw_fd(), size as libc::off_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(owned)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = unsafe { libc::getpid() };
        let path = format!("/tmp/wc-proxy-shm-{pid}-{seq}.bin\0");
        let fd = unsafe {
            libc::open(
                path.as_ptr().cast::<libc::c_char>(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            libc::unlink(path.as_ptr().cast::<libc::c_char>());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::ftruncate(owned.as_raw_fd(), size as libc::off_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(owned)
    }
}

/// Create an anonymous shared-memory file descriptor populated with `bytes`,
/// suitable for `wl_shm.create_pool`.
pub fn create_shm_fd_with_bytes(bytes: &[u8]) -> io::Result<OwnedFd> {
    let fd = create_zeroed_shm_fd(bytes.len().max(4))?;
    let mut off = 0usize;
    while off < bytes.len() {
        let n = unsafe {
            libc::pwrite(
                fd.as_raw_fd(),
                bytes[off..].as_ptr().cast(),
                bytes.len() - off,
                off as libc::off_t,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short pwrite to shm fd",
            ));
        }
        off += n as usize;
    }
    Ok(fd)
}

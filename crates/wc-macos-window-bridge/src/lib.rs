#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Native macOS window proxy and on-demand zero-copy ScreenCaptureKit bridge
//! for unmodified KWin.
//!
//! Registers native macOS windows as single Wayland `xdg_toplevel` proxy
//! objects inside KWin without allocating a duplicate render plane during
//! normal use ([`geometry::RenderMode::NoRenderPlane`]), and attaches a live
//! zero-copy `IOSurface` / `dmabuf` / shared frame strictly on demand when
//! Linux screen recording is active
//! ([`geometry::RenderMode::ZeroCopyScreenRecord`]).

#![cfg(unix)]

pub mod app_lifecycle;
pub mod appmenu;
pub mod apps_manager;
pub mod bridge;
pub mod csd;
pub mod dbus_bridge;
pub mod geometry;
pub mod kwin_ipc;
pub mod macos_ax;
pub mod screencapture;
pub mod wayland_proxy;
pub mod wayland_wire;

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use crate::bridge::WindowBridge;
    use crate::csd::{
        CSD_HEADER_HEIGHT, CsdButton, CsdHitZone, CsdPaintState, DecorationMode,
        MockHostClipboard, SENTINEL_HOLE_ARGB, SENTINEL_SINGLE_PIXEL_RGBA, hit_test_csd,
        render_adwaita_csd_argb8888,
    };
    use crate::geometry::{
        DisplayGeometry, HoleGeometryUpdate, MacRect, ReconcileAction, ReconcilerConfig, Rect,
        RenderMode, TrackedMacWindow, WindowReconciler, apply_crop_top_to_quartz,
        canonical_app_id, compute_crop_top_from_rects, is_macos_proxy_app_id,
        normalize_proxy_app_id, strip_crop_top_from_quartz,
    };
    use crate::kwin_ipc::{IpcMessage, KwinIpcClient, KwinIpcServer, parse_json};
    use crate::macos_ax::{
        MacOsEvent, MockMacCommand, MockMacWindowBackend, NativeWindowInfo,
    };
    use crate::screencapture::{CaptureStatus, MockCaptureBackend, WindowCaptureBackend};
    use crate::wayland_proxy::WaylandProxyClient;
    use crate::wayland_wire::{
        WL_DISPLAY_ID, WireReader, WireWriter, encode_frame, opcodes, recv_with_fds, send_with_fds,
    };

    // ------------------------------------------- Mock Wayland compositor ---

    #[derive(Debug, Default)]
    struct MockCompositorState {
        bound_globals: Vec<String>,
        single_pixel_buffers: Vec<u32>,
        single_pixel_rgba: Vec<(u32, u32, u32, u32)>,
        shm_buffers: Vec<(u32, i32, i32)>,
        dmabuf_buffers: Vec<(u32, i32, i32, u32)>,
        attached_buffers: Vec<(u32, u32)>, // (surface_id, buffer_id)
        destroyed_buffers: Vec<u32>,
        viewport_destinations: Vec<(u32, i32, i32)>,
        titles: HashMap<u32, String>,
        app_ids: HashMap<u32, String>,
        min_sizes: HashMap<u32, (i32, i32)>,
        max_sizes: HashMap<u32, (i32, i32)>,
        acked_serials: Vec<u32>,
        pongs: Vec<u32>,
        wl_surface_ids: Vec<u32>,
        xdg_surface_ids: Vec<u32>,
        xdg_toplevel_ids: Vec<u32>,
        decoration_modes_requested: Vec<u32>,
        pointer_ids: Vec<u32>,
        toplevel_moves: Vec<(u32, u32, u32)>,
        toplevel_resizes: Vec<(u32, u32, u32, u32)>,
        toplevel_minimizes: Vec<u32>,
        toplevel_maximizes: Vec<u32>,
        data_control_device_ids: Vec<u32>,
        data_control_sources: Vec<u32>,
        data_control_offered_mimes: Vec<String>,
        data_control_selections: Vec<u32>,
        appmenu_created: Vec<(u32, u32)>,
        appmenu_addresses: Vec<(u32, String, String)>,
        appmenu_released: Vec<u32>,
    }

    struct MockWaylandCompositor {
        stream: UnixStream,
        rx_buf: Vec<u8>,
        rx_fds: VecDeque<OwnedFd>,
        advertise_single_pixel: bool,
        advertise_dmabuf: bool,
        advertise_xdg_decoration: bool,
        advertise_seat_and_clipboard: bool,
        object_types: HashMap<u32, String>,
        state: Arc<Mutex<MockCompositorState>>,
        next_serial: u32,
    }

    impl MockWaylandCompositor {
        fn new(
            stream: UnixStream,
            advertise_single_pixel: bool,
            advertise_dmabuf: bool,
            advertise_xdg_decoration: bool,
            advertise_seat_and_clipboard: bool,
        ) -> (Self, Arc<Mutex<MockCompositorState>>) {
            let state = Arc::new(Mutex::new(MockCompositorState::default()));
            let mut object_types = HashMap::new();
            object_types.insert(WL_DISPLAY_ID, "wl_display".to_string());
            (
                Self {
                    stream,
                    rx_buf: Vec::new(),
                    rx_fds: VecDeque::new(),
                    advertise_single_pixel,
                    advertise_dmabuf,
                    advertise_xdg_decoration,
                    advertise_seat_and_clipboard,
                    object_types,
                    state: state.clone(),
                    next_serial: 100,
                },
                state,
            )
        }

        fn send_event(&self, object_id: u32, opcode: u16, payload: &[u8]) -> io::Result<()> {
            let frame = encode_frame(object_id, opcode, payload)?;
            send_with_fds(self.stream.as_raw_fd(), &frame, &[])
        }

        fn send_event_with_fd(
            &self,
            object_id: u32,
            opcode: u16,
            payload: &[u8],
            fd: std::os::fd::RawFd,
        ) -> io::Result<()> {
            let frame = encode_frame(object_id, opcode, payload)?;
            send_with_fds(self.stream.as_raw_fd(), &frame, &[fd])
        }

        fn send_global(&self, registry_id: u32, name: u32, iface: &str, version: u32) -> io::Result<()> {
            let mut w = WireWriter::new();
            w.put_u32(name);
            w.put_string(iface);
            w.put_u32(version);
            self.send_event(registry_id, opcodes::WL_REGISTRY_EVT_GLOBAL, &w.into_bytes())
        }

        fn pump_once(&mut self) -> io::Result<usize> {
            self.stream.set_nonblocking(true)?;
            let mut chunk = [0u8; 4096];
            loop {
                match recv_with_fds(self.stream.as_raw_fd(), &mut chunk, &mut self.rx_fds) {
                    Ok(0) => break,
                    Ok(n) => {
                        self.rx_buf.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }

            let mut handled = 0usize;
            while self.rx_buf.len() >= 8 {
                let obj = u32::from_le_bytes(self.rx_buf[0..4].try_into().unwrap());
                let word1 = u32::from_le_bytes(self.rx_buf[4..8].try_into().unwrap());
                let size = (word1 >> 16) as usize;
                let opcode = (word1 & 0xffff) as u16;
                if self.rx_buf.len() < size {
                    break;
                }
                let payload = self.rx_buf[8..size].to_vec();
                self.rx_buf.drain(..size);
                self.handle_request(obj, opcode, &payload)?;
                handled += 1;
            }
            Ok(handled)
        }

        fn handle_request(&mut self, obj: u32, opcode: u16, payload: &[u8]) -> io::Result<()> {
            let kind = self
                .object_types
                .get(&obj)
                .cloned()
                .unwrap_or_else(|| "unknown".into());
            let mut r = WireReader::new(payload);
            match (kind.as_str(), opcode) {
                ("wl_display", opcodes::WL_DISPLAY_SYNC) => {
                    let cb = r.get_u32()?;
                    let mut w = WireWriter::new();
                    w.put_u32(1);
                    self.send_event(cb, opcodes::WL_CALLBACK_EVT_DONE, &w.into_bytes())?;
                }
                ("wl_display", opcodes::WL_DISPLAY_GET_REGISTRY) => {
                    let reg = r.get_u32()?;
                    self.object_types.insert(reg, "wl_registry".into());
                    self.send_global(reg, 1, "wl_compositor", 4)?;
                    self.send_global(reg, 2, "wl_shm", 1)?;
                    self.send_global(reg, 3, "xdg_wm_base", 2)?;
                    self.send_global(reg, 4, "wp_viewporter", 1)?;
                    if self.advertise_single_pixel {
                        self.send_global(reg, 5, "wp_single_pixel_buffer_manager_v1", 1)?;
                    }
                    if self.advertise_dmabuf {
                        self.send_global(reg, 6, "zwp_linux_dmabuf_v1", 4)?;
                    }
                    if self.advertise_xdg_decoration {
                        self.send_global(reg, 7, "zxdg_decoration_manager_v1", 1)?;
                        self.send_global(reg, 10, "org_kde_kwin_appmenu_manager", 1)?;
                    }
                    if self.advertise_seat_and_clipboard {
                        self.send_global(reg, 8, "wl_seat", 7)?;
                        self.send_global(reg, 9, "ext_data_control_manager_v1", 1)?;
                    }
                }
                ("wl_registry", opcodes::WL_REGISTRY_BIND) => {
                    let _name = r.get_u32()?;
                    let iface = r.get_string()?;
                    let _ver = r.get_u32()?;
                    let new_id = r.get_u32()?;
                    self.object_types.insert(new_id, iface.clone());
                    if iface == "wl_seat" {
                        let mut w = WireWriter::new();
                        w.put_u32(opcodes::WL_SEAT_CAPABILITY_POINTER);
                        self.send_event(new_id, opcodes::WL_SEAT_EVT_CAPABILITIES, &w.into_bytes())?;
                    }
                    self.state.lock().unwrap().bound_globals.push(iface);
                }
                ("wl_compositor", opcodes::WL_COMPOSITOR_CREATE_SURFACE) => {
                    let id = r.get_u32()?;
                    self.object_types.insert(id, "wl_surface".into());
                    self.state.lock().unwrap().wl_surface_ids.push(id);
                }
                ("wl_seat", opcodes::WL_SEAT_GET_POINTER) => {
                    let id = r.get_u32()?;
                    self.object_types.insert(id, "wl_pointer".into());
                    self.state.lock().unwrap().pointer_ids.push(id);
                }
                ("zxdg_decoration_manager_v1", opcodes::ZXDG_DECORATION_MANAGER_GET_TOPLEVEL_DECORATION) => {
                    let dec_id = r.get_u32()?;
                    let _toplevel = r.get_u32()?;
                    self.object_types
                        .insert(dec_id, "zxdg_toplevel_decoration_v1".into());
                }
                ("org_kde_kwin_appmenu_manager", opcodes::ORG_KDE_KWIN_APPMENU_MANAGER_CREATE) => {
                    let menu_id = r.get_u32()?;
                    let surf_id = r.get_u32()?;
                    self.object_types.insert(menu_id, "org_kde_kwin_appmenu".into());
                    self.state
                        .lock()
                        .unwrap()
                        .appmenu_created
                        .push((menu_id, surf_id));
                }
                ("org_kde_kwin_appmenu", opcodes::ORG_KDE_KWIN_APPMENU_SET_ADDRESS) => {
                    let service_name = r.get_string()?;
                    let object_path = r.get_string()?;
                    self.state
                        .lock()
                        .unwrap()
                        .appmenu_addresses
                        .push((obj, service_name, object_path));
                }
                ("org_kde_kwin_appmenu", opcodes::ORG_KDE_KWIN_APPMENU_RELEASE) => {
                    self.state.lock().unwrap().appmenu_released.push(obj);
                }
                ("zxdg_toplevel_decoration_v1", opcodes::ZXDG_TOPLEVEL_DECORATION_SET_MODE) => {
                    let mode = r.get_u32()?;
                    self.state
                        .lock()
                        .unwrap()
                        .decoration_modes_requested
                        .push(mode);
                    let mut w = WireWriter::new();
                    w.put_u32(mode);
                    self.send_event(obj, opcodes::ZXDG_TOPLEVEL_DECORATION_EVT_CONFIGURE, &w.into_bytes())?;
                }
                ("ext_data_control_manager_v1", opcodes::DATA_CONTROL_MANAGER_GET_DATA_DEVICE) => {
                    let dev_id = r.get_u32()?;
                    let _seat = r.get_u32()?;
                    self.object_types
                        .insert(dev_id, "ext_data_control_device_v1".into());
                    self.state.lock().unwrap().data_control_device_ids.push(dev_id);
                }
                ("ext_data_control_manager_v1", opcodes::DATA_CONTROL_MANAGER_CREATE_DATA_SOURCE) => {
                    let src_id = r.get_u32()?;
                    self.object_types
                        .insert(src_id, "ext_data_control_source_v1".into());
                    self.state.lock().unwrap().data_control_sources.push(src_id);
                }
                ("ext_data_control_source_v1", opcodes::DATA_CONTROL_SOURCE_OFFER) => {
                    let mime = r.get_string()?;
                    self.state
                        .lock()
                        .unwrap()
                        .data_control_offered_mimes
                        .push(mime);
                }
                ("ext_data_control_device_v1", opcodes::DATA_CONTROL_DEVICE_SET_SELECTION) => {
                    let src_id = r.get_u32()?;
                    self.state
                        .lock()
                        .unwrap()
                        .data_control_selections
                        .push(src_id);
                }
                ("ext_data_control_offer_v1", opcodes::DATA_CONTROL_OFFER_RECEIVE) => {
                    let _mime = r.get_string()?;
                    if let Some(fd) = self.rx_fds.pop_front() {
                        let data = b"copied-from-linux-wayland";
                        std::io::Write::write_all(&mut std::fs::File::from(fd), data)?;
                    }
                }
                ("wl_compositor", opcodes::WL_COMPOSITOR_CREATE_REGION) => {
                    let id = r.get_u32()?;
                    self.object_types.insert(id, "wl_region".into());
                }
                ("wl_shm", opcodes::WL_SHM_CREATE_POOL) => {
                    let pool_id = r.get_u32()?;
                    let _size = r.get_i32()?;
                    let _fd = self.rx_fds.pop_front();
                    self.object_types.insert(pool_id, "wl_shm_pool".into());
                }
                ("wl_shm_pool", opcodes::WL_SHM_POOL_CREATE_BUFFER) => {
                    let buf_id = r.get_u32()?;
                    let _offset = r.get_i32()?;
                    let w = r.get_i32()?;
                    let h = r.get_i32()?;
                    let _stride = r.get_i32()?;
                    let _fmt = r.get_u32()?;
                    self.object_types.insert(buf_id, "wl_buffer".into());
                    self.state.lock().unwrap().shm_buffers.push((buf_id, w, h));
                }
                ("wp_single_pixel_buffer_manager_v1", opcodes::WP_SINGLE_PIXEL_CREATE_U32_RGBA) => {
                    let buf_id = r.get_u32()?;
                    let cr = r.get_u32()?;
                    let cg = r.get_u32()?;
                    let cb = r.get_u32()?;
                    let ca = r.get_u32()?;
                    self.object_types.insert(buf_id, "wl_buffer".into());
                    let mut st = self.state.lock().unwrap();
                    st.single_pixel_buffers.push(buf_id);
                    st.single_pixel_rgba.push((cr, cg, cb, ca));
                }
                ("zwp_linux_dmabuf_v1", opcodes::ZWP_LINUX_DMABUF_CREATE_PARAMS) => {
                    let params_id = r.get_u32()?;
                    self.object_types
                        .insert(params_id, "zwp_linux_buffer_params_v1".into());
                }
                ("zwp_linux_buffer_params_v1", opcodes::ZWP_LINUX_BUFFER_PARAMS_ADD) => {
                    let _fd = self.rx_fds.pop_front();
                }
                ("zwp_linux_buffer_params_v1", opcodes::ZWP_LINUX_BUFFER_PARAMS_CREATE_IMMED) => {
                    let buf_id = r.get_u32()?;
                    let w = r.get_i32()?;
                    let h = r.get_i32()?;
                    let fmt = r.get_u32()?;
                    let _flags = r.get_u32()?;
                    self.object_types.insert(buf_id, "wl_buffer".into());
                    self.state
                        .lock()
                        .unwrap()
                        .dmabuf_buffers
                        .push((buf_id, w, h, fmt));
                }
                ("wl_buffer", opcodes::WL_BUFFER_DESTROY) => {
                    self.state.lock().unwrap().destroyed_buffers.push(obj);
                }
                ("wl_surface", opcodes::WL_SURFACE_ATTACH) => {
                    let buf_id = r.get_u32()?;
                    self.state.lock().unwrap().attached_buffers.push((obj, buf_id));
                }
                ("wp_viewporter", opcodes::WP_VIEWPORTER_GET_VIEWPORT) => {
                    let vp_id = r.get_u32()?;
                    self.object_types.insert(vp_id, "wp_viewport".into());
                }
                ("wp_viewport", opcodes::WP_VIEWPORT_SET_DESTINATION) => {
                    let w = r.get_i32()?;
                    let h = r.get_i32()?;
                    self.state
                        .lock()
                        .unwrap()
                        .viewport_destinations
                        .push((obj, w, h));
                }
                ("xdg_wm_base", opcodes::XDG_WM_BASE_GET_XDG_SURFACE) => {
                    let id = r.get_u32()?;
                    self.object_types.insert(id, "xdg_surface".into());
                    self.state.lock().unwrap().xdg_surface_ids.push(id);
                }
                ("xdg_wm_base", opcodes::XDG_WM_BASE_PONG) => {
                    let serial = r.get_u32()?;
                    self.state.lock().unwrap().pongs.push(serial);
                }
                ("xdg_surface", opcodes::XDG_SURFACE_GET_TOPLEVEL) => {
                    let id = r.get_u32()?;
                    self.object_types.insert(id, "xdg_toplevel".into());
                    self.state.lock().unwrap().xdg_toplevel_ids.push(id);
                    // Send initial xdg_toplevel.configure + xdg_surface.configure.
                    let mut tw = WireWriter::new();
                    tw.put_i32(0);
                    tw.put_i32(0);
                    tw.put_array(&[]);
                    self.send_event(id, opcodes::XDG_TOPLEVEL_EVT_CONFIGURE, &tw.into_bytes())?;
                    self.next_serial += 1;
                    let mut sw = WireWriter::new();
                    sw.put_u32(self.next_serial);
                    self.send_event(obj, opcodes::XDG_SURFACE_EVT_CONFIGURE, &sw.into_bytes())?;
                }
                ("xdg_surface", opcodes::XDG_SURFACE_ACK_CONFIGURE) => {
                    let serial = r.get_u32()?;
                    self.state.lock().unwrap().acked_serials.push(serial);
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_SET_TITLE) => {
                    let title = r.get_string()?;
                    self.state.lock().unwrap().titles.insert(obj, title);
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_SET_APP_ID) => {
                    let app_id = r.get_string()?;
                    self.state.lock().unwrap().app_ids.insert(obj, app_id);
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_SET_MAX_SIZE) => {
                    let w = r.get_i32()?;
                    let h = r.get_i32()?;
                    self.state.lock().unwrap().max_sizes.insert(obj, (w, h));
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_SET_MIN_SIZE) => {
                    let w = r.get_i32()?;
                    let h = r.get_i32()?;
                    self.state.lock().unwrap().min_sizes.insert(obj, (w, h));
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_MOVE) => {
                    let seat = r.get_u32()?;
                    let serial = r.get_u32()?;
                    self.state
                        .lock()
                        .unwrap()
                        .toplevel_moves
                        .push((obj, seat, serial));
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_RESIZE) => {
                    let seat = r.get_u32()?;
                    let serial = r.get_u32()?;
                    let edges = r.get_u32()?;
                    self.state
                        .lock()
                        .unwrap()
                        .toplevel_resizes
                        .push((obj, seat, serial, edges));
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_SET_MINIMIZED) => {
                    self.state.lock().unwrap().toplevel_minimizes.push(obj);
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_SET_MAXIMIZED) => {
                    self.state.lock().unwrap().toplevel_maximizes.push(obj);
                }
                _ => {}
            }
            Ok(())
        }

        fn send_toplevel_configure(
            &mut self,
            toplevel_id: u32,
            xdg_surface_id: u32,
            width: i32,
            height: i32,
            activated: bool,
        ) -> io::Result<()> {
            let mut tw = WireWriter::new();
            tw.put_i32(width);
            tw.put_i32(height);
            if activated {
                tw.put_array(&opcodes::XDG_TOPLEVEL_STATE_ACTIVATED.to_le_bytes());
            } else {
                tw.put_array(&[]);
            }
            self.send_event(
                toplevel_id,
                opcodes::XDG_TOPLEVEL_EVT_CONFIGURE,
                &tw.into_bytes(),
            )?;
            self.next_serial += 1;
            let mut sw = WireWriter::new();
            sw.put_u32(self.next_serial);
            self.send_event(
                xdg_surface_id,
                opcodes::XDG_SURFACE_EVT_CONFIGURE,
                &sw.into_bytes(),
            )
        }

        fn send_toplevel_close(&self, toplevel_id: u32) -> io::Result<()> {
            self.send_event(toplevel_id, opcodes::XDG_TOPLEVEL_EVT_CLOSE, &[])
        }

        fn send_ping(&self, wm_base_id: u32, serial: u32) -> io::Result<()> {
            let mut w = WireWriter::new();
            w.put_u32(serial);
            self.send_event(wm_base_id, opcodes::XDG_WM_BASE_EVT_PING, &w.into_bytes())
        }

        fn send_pointer_enter(
            &self,
            pointer_id: u32,
            serial: u32,
            surface_id: u32,
            x: f64,
            y: f64,
        ) -> io::Result<()> {
            let mut w = WireWriter::new();
            w.put_u32(serial);
            w.put_u32(surface_id);
            w.put_fixed(x);
            w.put_fixed(y);
            self.send_event(pointer_id, opcodes::WL_POINTER_EVT_ENTER, &w.into_bytes())
        }

        fn send_pointer_motion(&self, pointer_id: u32, time: u32, x: f64, y: f64) -> io::Result<()> {
            let mut w = WireWriter::new();
            w.put_u32(time);
            w.put_fixed(x);
            w.put_fixed(y);
            self.send_event(pointer_id, opcodes::WL_POINTER_EVT_MOTION, &w.into_bytes())
        }

        fn send_pointer_button(
            &self,
            pointer_id: u32,
            serial: u32,
            time: u32,
            button: u32,
            state: u32,
        ) -> io::Result<()> {
            let mut w = WireWriter::new();
            w.put_u32(serial);
            w.put_u32(time);
            w.put_u32(button);
            w.put_u32(state);
            self.send_event(pointer_id, opcodes::WL_POINTER_EVT_BUTTON, &w.into_bytes())
        }

        fn send_data_control_offer(&mut self, device_id: u32, offer_id: u32, mime: &str) -> io::Result<()> {
            self.object_types
                .insert(offer_id, "ext_data_control_offer_v1".into());
            let mut w1 = WireWriter::new();
            w1.put_u32(offer_id);
            self.send_event(
                device_id,
                opcodes::DATA_CONTROL_DEVICE_EVT_DATA_OFFER,
                &w1.into_bytes(),
            )?;
            let mut w2 = WireWriter::new();
            w2.put_string(mime);
            self.send_event(
                offer_id,
                opcodes::DATA_CONTROL_OFFER_EVT_OFFER,
                &w2.into_bytes(),
            )?;
            let mut w3 = WireWriter::new();
            w3.put_u32(offer_id);
            self.send_event(
                device_id,
                opcodes::DATA_CONTROL_DEVICE_EVT_SELECTION,
                &w3.into_bytes(),
            )
        }
    }

    fn spawn_mock_proxy_with(
        advertise_single_pixel: bool,
        advertise_dmabuf: bool,
        advertise_xdg_decoration: bool,
        advertise_seat_and_clipboard: bool,
    ) -> (
        WaylandProxyClient,
        Arc<Mutex<MockWaylandCompositor>>,
        Arc<Mutex<MockCompositorState>>,
    ) {
        let (client_sock, server_sock) = UnixStream::pair().expect("UnixStream::pair");
        let (comp, state) = MockWaylandCompositor::new(
            server_sock,
            advertise_single_pixel,
            advertise_dmabuf,
            advertise_xdg_decoration,
            advertise_seat_and_clipboard,
        );
        let comp = Arc::new(Mutex::new(comp));
        let comp_bg = comp.clone();
        let pump_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pump_stop_bg = pump_stop.clone();

        // Pump during initial handshake roundtrips.
        let jh = std::thread::spawn(move || {
            while !pump_stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = comp_bg.lock().unwrap().pump_once();
                std::thread::sleep(Duration::from_millis(2));
            }
        });

        let proxy = WaylandProxyClient::from_stream(client_sock).expect("connect mock compositor");
        pump_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        jh.join().unwrap();
        (proxy, comp, state)
    }

    fn spawn_mock_proxy(
        advertise_single_pixel: bool,
        advertise_dmabuf: bool,
    ) -> (
        WaylandProxyClient,
        Arc<Mutex<MockWaylandCompositor>>,
        Arc<Mutex<MockCompositorState>>,
    ) {
        spawn_mock_proxy_with(advertise_single_pixel, advertise_dmabuf, true, true)
    }

    // --------------------------------------------------- Geometry tests ---

    #[test]
    fn coordinate_translation_kwin_quartz_cocoa_with_hidpi_and_offset() {
        // KWin content area sits at macOS Quartz (120, 44), running at 2.0 KWin units per macOS pt,
        // on a 1080pt tall primary display.
        let display = DisplayGeometry::new(120.0, 44.0, 2.0, 1080.0);
        let kwin = Rect::new(200, 100, 800, 600);

        let quartz = display.kwin_to_quartz(kwin);
        assert_eq!(quartz, MacRect::new(220.0, 94.0, 400.0, 300.0));

        // Round-trip Quartz -> KWin is exact.
        let back = display.quartz_to_kwin(quartz);
        assert_eq!(back, kwin);

        // Quartz -> Cocoa flips Y around primary_screen_height:
        // cocoa_y = 1080 - (94 + 300) = 686.
        let cocoa = display.quartz_to_cocoa(quartz);
        assert_eq!(cocoa, MacRect::new(220.0, 686.0, 400.0, 300.0));
        assert_eq!(display.kwin_to_cocoa(kwin), cocoa);

        // Round-trip Cocoa -> Quartz -> KWin is exact.
        assert_eq!(display.cocoa_to_quartz(cocoa), quartz);
        assert_eq!(display.cocoa_to_kwin(cocoa), kwin);
    }

    #[test]
    fn canonical_app_id_handles_prefixes_and_explicit_wmclass() {
        assert_eq!(
            canonical_app_id("com.apple.Calculator", None),
            "macos-com.apple.Calculator"
        );
        assert_eq!(
            canonical_app_id("macos-com.apple.TextEdit", None),
            "macos-com.apple.TextEdit"
        );
        assert_eq!(
            canonical_app_id("macos.com.apple.TextEdit", None),
            "macos-com.apple.TextEdit"
        );
        assert_eq!(
            canonical_app_id("com.apple.My App!", None),
            "macos-com.apple.My_App_"
        );
        assert_eq!(
            canonical_app_id("com.apple.Safari", Some("SafariCustom")),
            "SafariCustom"
        );
        assert!(is_macos_proxy_app_id("macos-com.apple.Safari"));
        assert!(is_macos_proxy_app_id("macos.com.apple.Safari"));
        assert!(!is_macos_proxy_app_id("org.gnome.Nautilus"));
        assert_eq!(
            normalize_proxy_app_id("macos.com.apple.Safari"),
            "macos-com.apple.Safari"
        );
    }

    #[test]
    fn reconciler_prevents_feedback_loops_and_applies_hysteresis() {
        let display = DisplayGeometry::new(50.0, 30.0, 1.0, 900.0);
        let reconciler = WindowReconciler::new(ReconcilerConfig {
            echo_window: Duration::from_millis(250),
            position_epsilon_pts: 1.5,
            size_epsilon_pts: 1.5,
            kwin_epsilon_px: 2,
        });
        let t0 = Instant::now();
        let mut win = TrackedMacWindow::new(
            42,
            1000,
            "com.apple.Calculator",
            "Calculator",
            None,
            Rect::new(100, 100, 400, 300),
            &display,
        );

        // 1. Sub-epsilon jitter from KWin is suppressed.
        let jitter = reconciler.on_kwin_update(
            &mut win,
            Rect::new(101, 100, 400, 300),
            false,
            false,
            &display,
            t0,
        );
        assert_eq!(jitter, ReconcileAction::None);

        // 2. Real KWin move + resize applies to macOS.
        let move1 = reconciler.on_kwin_update(
            &mut win,
            Rect::new(200, 150, 640, 480),
            true,
            false,
            &display,
            t0 + Duration::from_millis(10),
        );
        assert_eq!(
            move1,
            ReconcileAction::ApplyToMacOs {
                quartz: MacRect::new(250.0, 180.0, 640.0, 480.0),
                geometry_changed: true,
                minimized_changed: false,
                minimized: false,
                raise_focus: true,
            }
        );

        // 3. Observing the same Quartz geometry back from macOS 50ms later is suppressed as an echo!
        let echo = reconciler.on_macos_observed(
            &mut win,
            MacRect::new(250.5, 179.5, 640.0, 480.0),
            true,
            false,
            &display,
            t0 + Duration::from_millis(60),
        );
        assert_eq!(echo, ReconcileAction::None);

        // 4. After echo window expires, a real user drag on macOS propagates cleanly.
        let drag = reconciler.on_macos_observed(
            &mut win,
            MacRect::new(400.0, 220.0, 640.0, 480.0),
            true,
            false,
            &display,
            t0 + Duration::from_millis(400),
        );
        assert_eq!(
            drag,
            ReconcileAction::ApplyToKwin {
                kwin: Rect::new(350, 190, 640, 480),
                geometry_changed: true,
                minimized_changed: false,
                minimized: false,
                active: true,
            }
        );

        // 5. KWin echoing that drag back within echo_window does NOT loop back to macOS!
        let kwin_echo = reconciler.on_kwin_update(
            &mut win,
            Rect::new(350, 190, 640, 480),
            true,
            false,
            &display,
            t0 + Duration::from_millis(450),
        );
        assert_eq!(kwin_echo, ReconcileAction::None);
    }

    // ----------------------------- Proxy lifecycle & on-demand capture ---

    #[test]
    fn webkit_rpc_maps_a_wayland_toplevel_with_both_decoration_modes() {
        for server_decorations in [false, true] {
            let (proxy, comp, state) = spawn_mock_proxy_with(true, true, server_decorations, true);
            let mut bridge = WindowBridge::new(
                DisplayGeometry::default(),
                WindowReconciler::default(),
                Some(proxy),
                MockMacWindowBackend::new(),
                MockCaptureBackend::new(),
            );
            let now = Instant::now();
            let reply = bridge.handle_ipc(
                crate::kwin_ipc::IpcMessage::parse_line(
                    r#"{"cmd":"open_webkit","url":"https://example.org/path"}"#,
                ),
                now,
            );
            assert!(reply.contains("\"ok\":true"));
            comp.lock().unwrap().pump_once().unwrap();
            bridge.step(now).unwrap();
            comp.lock().unwrap().pump_once().unwrap();
            let app_id = "macos-org.waycompose.safari-webkit";
            assert!(
                state
                    .lock()
                    .unwrap()
                    .app_ids
                    .values()
                    .any(|id| id == app_id)
            );
            let id = bridge.window_by_app_id(app_id).unwrap().cg_window_id;
            assert_eq!(
                bridge.mac_backend().window(id).unwrap().title,
                "https://example.org/path"
            );
            bridge.set_recording_active(true).unwrap();
            assert_eq!(bridge.capture_backend().start_calls, 0);
            let paints = bridge.proxy().unwrap().csd_paint_count(id);
            bridge.step(now + Duration::from_secs(30)).unwrap();
            assert_eq!(bridge.proxy().unwrap().csd_paint_count(id), paints);
            bridge.handle_kwin_close(id).unwrap();
            assert_eq!(bridge.tracked_window_count(), 0);
        }
    }

    #[test]
    fn proxy_lifecycle_no_render_plane_then_zero_copy_on_demand_and_teardown() {
        let (proxy, comp, state) = spawn_mock_proxy(true, true);
        assert!(proxy.uses_single_pixel_no_render_plane());

        let display = DisplayGeometry::new(100.0, 40.0, 1.0, 900.0);
        let mut mac_backend = MockMacWindowBackend::new();
        mac_backend.insert_window(NativeWindowInfo {
            cg_window_id: 77,
            host_pid: 4242,
            bundle_id: "com.apple.Calculator".into(),
            title: "Calculator".into(),
            quartz_rect: MacRect::new(150.0, 90.0, 400.0, 300.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });

        let mut capture = MockCaptureBackend::new();
        capture.use_dmabuf_frames = true;

        let mut bridge = WindowBridge::new(
            display,
            WindowReconciler::default(),
            Some(proxy),
            mac_backend,
            capture,
        );

        let t0 = Instant::now();
        bridge
            .register_window(
                77,
                4242,
                "com.apple.Calculator",
                "Calculator",
                None,
                Rect::new(50, 50, 400, 300),
            )
            .expect("register window");

        // Pump mock compositor so it receives create_surface/xdg_toplevel and sends initial configure.
        comp.lock().unwrap().pump_once().unwrap();
        bridge.step(t0).unwrap();
        comp.lock().unwrap().pump_once().unwrap();

        // Verify: non-DRM Calculator starts immediately in ZeroCopyScreenCapture
        // (ZERO hole-punching by default, NOT gated on Linux screen recording!).
        assert_eq!(
            bridge.window(77).unwrap().render_mode,
            RenderMode::ZeroCopyScreenRecord
        );
        assert_eq!(bridge.capture_backend().start_calls, 1);
        assert_eq!(bridge.capture_backend().active_capture_count(), 1);
        assert_eq!(bridge.capture_backend().status(77), CaptureStatus::Active);
        assert!(bridge.proxy().unwrap().has_live_capture_buffer(77));
        assert_eq!(bridge.proxy().unwrap().attached_capture_frames(77), 1);
        assert!(bridge.current_holes().iter().all(|h| !h.visible));

        {
            let st = state.lock().unwrap();
            assert_eq!(st.single_pixel_buffers.len(), 1);
            assert_eq!(st.single_pixel_rgba[0], SENTINEL_SINGLE_PIXEL_RGBA);
            assert_eq!(
                st.decoration_modes_requested,
                vec![opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE]
            );
            assert_eq!(st.dmabuf_buffers.len(), 1);
            assert_eq!(st.dmabuf_buffers[0].1, 400);
            assert_eq!(st.dmabuf_buffers[0].2, 300);
            assert!(st.app_ids.values().any(|v| v == "macos-com.apple.Calculator"));
            assert!(st.titles.values().any(|v| v == "Calculator"));
            assert!(!st.acked_serials.is_empty());
            assert!(st.viewport_destinations.iter().any(|&(_, w, h)| w == 400 && h == 300));
        }

        // Shutdown teardown (`stop_all_captures`) immediately stops capture,
        // destroys the dmabuf buffer, and reverts to NoRenderPlane.
        bridge.stop_all_captures().unwrap();
        comp.lock().unwrap().pump_once().unwrap();

        assert_eq!(bridge.window(77).unwrap().render_mode, RenderMode::NoRenderPlane);
        assert_eq!(bridge.capture_backend().active_capture_count(), 0);
        assert_eq!(bridge.capture_backend().stop_calls, 1);
        assert!(!bridge.proxy().unwrap().has_live_capture_buffer(77));
        {
            let st = state.lock().unwrap();
            let dmabuf_id = st.dmabuf_buffers[0].0;
            assert!(st.destroyed_buffers.contains(&dmabuf_id));
            // Last attach reverted back to the single-pixel sentinel buffer!
            let sp_id = st.single_pixel_buffers[0];
            assert_eq!(st.attached_buffers.last().unwrap().1, sp_id);
        }
    }

    #[test]
    fn proxy_fallback_uses_1x1_transparent_shm_when_single_pixel_unavailable() {
        let (proxy, comp, state) = spawn_mock_proxy(false, false);
        assert!(!proxy.uses_single_pixel_no_render_plane());
        comp.lock().unwrap().pump_once().unwrap();
        let st = state.lock().unwrap();
        assert!(st.single_pixel_buffers.is_empty());
        assert_eq!(st.shm_buffers.len(), 1);
        assert_eq!(st.shm_buffers[0].1, 1);
        assert_eq!(st.shm_buffers[0].2, 1);
    }

    // --------------- End-to-end KWin -> macOS move/resize/close + ping ---

    #[test]
    fn end_to_end_kwin_geometry_and_close_propagation_without_loops() {
        let (proxy, comp, state) = spawn_mock_proxy(true, true);
        let wm_base_id = proxy.globals().xdg_wm_base_id;
        let display = DisplayGeometry::new(20.0, 40.0, 2.0, 1080.0);

        let mut mac_backend = MockMacWindowBackend::new();
        mac_backend.insert_window(NativeWindowInfo {
            cg_window_id: 99,
            host_pid: 5150,
            bundle_id: "com.apple.Notes".into(),
            title: "Notes".into(),
            quartz_rect: MacRect::new(20.0, 40.0, 300.0, 200.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });

        let mut bridge = WindowBridge::new(
            display,
            WindowReconciler::default(),
            Some(proxy),
            mac_backend,
            MockCaptureBackend::new(),
        );

        let t0 = Instant::now();
        bridge
            .register_window(
                99,
                5150,
                "com.apple.Notes",
                "Notes",
                None,
                Rect::new(0, 0, 600, 400),
            )
            .unwrap();
        comp.lock().unwrap().pump_once().unwrap();
        bridge.step(t0).unwrap();
        comp.lock().unwrap().pump_once().unwrap();

        // KWin sends xdg_wm_base.ping -> bridge replies with pong.
        comp.lock().unwrap().send_ping(wm_base_id, 777).unwrap();
        bridge.step(t0 + Duration::from_millis(5)).unwrap();
        comp.lock().unwrap().pump_once().unwrap();
        assert_eq!(state.lock().unwrap().pongs, vec![777]);

        // KWin JS script sends geometry move + resize + focus via IPC handler.
        let reply = bridge.handle_ipc(
            IpcMessage::parse_line(
                r#"{"event":"geometry","app_id":"macos.com.apple.Notes","x":200,"y":120,"w":1000,"h":700,"active":true,"minimized":false}"#,
            ),
            t0 + Duration::from_millis(20),
        );
        assert!(reply.contains("\"ok\":true"));
        assert!(reply.contains("\"applied\":true"));

        // Verify MockMacWindowBackend received exact scaled Quartz coords:
        // x = 20 + 200/2 = 120, y = 40 + 120/2 = 100, w = 500, h = 350.
        let expected_quartz = MacRect::new(120.0, 100.0, 500.0, 350.0);
        assert_eq!(
            bridge.mac_backend().window(99).unwrap().quartz_rect,
            expected_quartz
        );
        assert!(bridge.mac_backend().commands.contains(&MockMacCommand::SetGeometry {
            cg_window_id: 99,
            host_pid: 5150,
            quartz_rect: expected_quartz,
        }));
        assert!(bridge.mac_backend().commands.contains(&MockMacCommand::RaiseAndFocus {
            cg_window_id: 99,
            host_pid: 5150,
        }));

        // Polling macOS immediately afterwards must NOT loop back to KWin.
        let actions = bridge
            .sync_from_macos(&[5150], &[], t0 + Duration::from_millis(50))
            .unwrap();
        assert!(actions.is_empty());

        // KWin compositor sends xdg_toplevel.configure resize + xdg_toplevel.close.
        let (xdg_surface_id, toplevel_id) = {
            let st = state.lock().unwrap();
            (st.xdg_surface_ids[0], st.xdg_toplevel_ids[0])
        };
        comp.lock()
            .unwrap()
            .send_toplevel_configure(toplevel_id, xdg_surface_id, 1200, 800, true)
            .unwrap();
        bridge.step(t0 + Duration::from_millis(100)).unwrap();
        assert_eq!(
            bridge.mac_backend().window(99).unwrap().quartz_rect,
            MacRect::new(120.0, 100.0, 600.0, 400.0)
        );

        // Close propagation from KWin toplevel -> macOS backend close_window + window removal.
        comp.lock().unwrap().send_toplevel_close(toplevel_id).unwrap();
        bridge.step(t0 + Duration::from_millis(120)).unwrap();
        assert!(bridge.window(99).is_none());
        assert!(bridge.mac_backend().window(99).is_none());
        assert!(bridge.mac_backend().commands.contains(&MockMacCommand::CloseWindow {
            cg_window_id: 99,
            host_pid: 5150,
        }));
    }

    // --------------------------------------------------- Unix IPC tests ---

    #[test]
    fn unix_ipc_server_roundtrip_register_list_and_recording_toggle() {
        let dir = std::env::temp_dir().join(format!(
            "wc-macos-bridge-ipc-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("kwin-window-bridge.sock");

        let mut server = KwinIpcServer::bind(&sock).expect("bind IPC server");
        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            MockMacWindowBackend::new(),
            MockCaptureBackend::new(),
        );

        let sock_client = sock.clone();
        let client_thread = std::thread::spawn(move || {
            let r1 = KwinIpcClient::send_line(
                &sock_client,
                r#"{"cmd":"register_window","cg_window_id":11,"host_pid":222,"bundle_id":"com.apple.TextEdit","title":"TextEdit","x":10,"y":20,"w":500,"h":400}"#,
            )
            .unwrap();
            let r2 = KwinIpcClient::send_line(&sock_client, r#"{"cmd":"list_windows"}"#).unwrap();
            let r3 = KwinIpcClient::send_line(&sock_client, r#"{"cmd":"set_recording","active":true}"#)
                .unwrap();
            let r4 = KwinIpcClient::send_line(
                &sock_client,
                r#"{"cmd":"get_window_state","app_id":"macos.com.apple.TextEdit"}"#,
            )
            .unwrap();
            let r5 = KwinIpcClient::send_line(&sock_client, r#"{"cmd":"set_recording","active":false}"#)
                .unwrap();
            (r1, r2, r3, r4, r5)
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut total = 0usize;
        while total < 5 && Instant::now() < deadline {
            let now = Instant::now();
            total += server.poll(|m| bridge.handle_ipc(m, now)).unwrap();
            std::thread::sleep(Duration::from_millis(5));
        }

        let (r1, r2, r3, r4, r5) = client_thread.join().unwrap();
        assert!(parse_json(r1.trim()).unwrap().as_object().unwrap()["ok"].as_bool() == Some(true));
        assert!(r2.contains("macos-com.apple.TextEdit"));
        assert!(r2.contains("\"recording\":false"));
        assert!(r3.contains("\"recording\":true"));
        assert!(r3.contains("\"active_captures\":1"));
        assert!(r4.contains("\"render_mode\":\"zero_copy_screen_record\""));
        assert!(r5.contains("\"recording\":false"));
        // ZeroCopyScreenCapture stays active for general macOS apps even when Linux
        // screen recording is toggled off.
        assert!(r5.contains("\"active_captures\":1"));

        drop(server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn screen_recording_permission_denied_degrades_gracefully_without_crashing() {
        let mut capture = MockCaptureBackend::new();
        capture.permission_denied = true;

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            MockMacWindowBackend::new(),
            capture,
        );

        let t0 = Instant::now();
        bridge
            .register_window(
                55,
                888,
                "com.apple.Finder",
                "Finder",
                None,
                Rect::new(0, 0, 800, 600),
            )
            .unwrap();

        bridge.set_recording_active(true).unwrap();
        assert_eq!(
            bridge.capture_backend().status(55),
            CaptureStatus::PermissionDenied
        );
        assert_eq!(bridge.capture_backend().active_capture_count(), 0);
        // Step must not error when permission is denied.
        bridge.step(t0).unwrap();

        let state_json = bridge.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"get_window_state","cg_window_id":55}"#),
            t0,
        );
        assert!(state_json.contains("\"capture_status\":\"permission_denied\""));

        bridge.set_recording_active(false).unwrap();
        assert_eq!(bridge.window(55).unwrap().render_mode, RenderMode::NoRenderPlane);
    }

    #[test]
    fn minimize_and_unminimize_propagate_from_kwin_to_macos() {
        let mut mac_backend = MockMacWindowBackend::new();
        mac_backend.insert_window(NativeWindowInfo {
            cg_window_id: 303,
            host_pid: 9001,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari".into(),
            quartz_rect: MacRect::new(0.0, 0.0, 1000.0, 700.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: true,
            ..NativeWindowInfo::default()
        });

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac_backend,
            MockCaptureBackend::new(),
        );
        let t0 = Instant::now();
        bridge
            .register_window(
                303,
                9001,
                "com.apple.Safari",
                "Safari",
                None,
                Rect::new(0, 0, 1000, 700),
            )
            .unwrap();

        bridge
            .apply_kwin_geometry(303, Rect::new(0, 0, 1000, 700), false, true, t0)
            .unwrap();
        assert!(bridge.mac_backend().window(303).unwrap().minimized);
        assert!(bridge.mac_backend().commands.contains(&MockMacCommand::SetMinimized {
            cg_window_id: 303,
            host_pid: 9001,
            minimized: true,
        }));

        bridge
            .apply_kwin_geometry(
                303,
                Rect::new(0, 0, 1000, 700),
                true,
                false,
                t0 + Duration::from_millis(50),
            )
            .unwrap();
        assert!(!bridge.mac_backend().window(303).unwrap().minimized);
        assert!(bridge.mac_backend().commands.contains(&MockMacCommand::SetMinimized {
            cg_window_id: 303,
            host_pid: 9001,
            minimized: false,
        }));
    }

    #[test]
    fn in_process_windows_do_not_require_external_periodic_polling() {
        let mut mac_backend = MockMacWindowBackend::new();
        mac_backend.insert_window(NativeWindowInfo {
            cg_window_id: 1001,
            host_pid: std::process::id() as i32,
            bundle_id: "org.waycompose.testcocoa".into(),
            title: "Waycompose Test Cocoa Window".into(),
            quartz_rect: MacRect::new(100.0, 120.0, 480.0, 320.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });
        mac_backend.mark_in_process(1001);

        mac_backend.insert_window(NativeWindowInfo {
            cg_window_id: 2002,
            host_pid: 9999,
            bundle_id: "com.apple.Calculator".into(),
            title: "Calculator".into(),
            quartz_rect: MacRect::new(200.0, 200.0, 400.0, 300.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac_backend,
            MockCaptureBackend::new(),
        );

        // No windows tracked -> no periodic polling needed.
        assert!(!bridge.has_external_tracked_windows());

        // Only an in-process test Cocoa window tracked -> still no periodic polling needed.
        bridge
            .register_window(
                1001,
                std::process::id() as i32,
                "org.waycompose.testcocoa",
                "Waycompose Test Cocoa Window",
                None,
                Rect::new(0, 0, 480, 320),
            )
            .unwrap();
        assert_eq!(bridge.tracked_window_count(), 1);
        assert!(!bridge.has_external_tracked_windows());

        // Registering an external macOS window enables external periodic polling.
        bridge
            .register_window(
                2002,
                9999,
                "com.apple.Calculator",
                "Calculator",
                None,
                Rect::new(100, 100, 400, 300),
            )
            .unwrap();
        assert!(bridge.has_external_tracked_windows());

        // Closing the external window returns the bridge to pure event-driven idle.
        bridge.unregister_window(2002).unwrap();
        assert!(!bridge.has_external_tracked_windows());
    }

    #[test]
    fn sync_from_macos_uses_targeted_query_and_skips_when_empty() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use crate::macos_ax::{AccessibilityStatus, MacWindowBackend};

        struct CountingBackend {
            list_calls: AtomicUsize,
            query_calls: AtomicUsize,
            inner: MockMacWindowBackend,
        }

        impl MacWindowBackend for CountingBackend {
            fn accessibility_status(&self) -> AccessibilityStatus {
                self.inner.accessibility_status()
            }

            fn list_windows(
                &self,
                filter_pids: &[i32],
                filter_bundles: &[String],
            ) -> io::Result<Vec<NativeWindowInfo>> {
                self.list_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.list_windows(filter_pids, filter_bundles)
            }

            fn query_tracked_windows(
                &self,
                tracked_ids: &[u32],
                filter_pids: &[i32],
                filter_bundles: &[String],
            ) -> io::Result<Vec<NativeWindowInfo>> {
                self.query_calls.fetch_add(1, Ordering::Relaxed);
                self.inner
                    .query_tracked_windows(tracked_ids, filter_pids, filter_bundles)
            }

            fn set_geometry(
                &mut self,
                cg_window_id: u32,
                host_pid: i32,
                quartz_rect: MacRect,
            ) -> io::Result<()> {
                self.inner
                    .set_geometry(cg_window_id, host_pid, quartz_rect)
            }

            fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
                self.inner.raise_and_focus(cg_window_id, host_pid)
            }

            fn set_minimized(
                &mut self,
                cg_window_id: u32,
                host_pid: i32,
                minimized: bool,
            ) -> io::Result<()> {
                self.inner.set_minimized(cg_window_id, host_pid, minimized)
            }

            fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
                self.inner.close_window(cg_window_id, host_pid)
            }
        }

        let mut inner = MockMacWindowBackend::new();
        inner.insert_window(NativeWindowInfo {
            cg_window_id: 404,
            host_pid: 4242,
            bundle_id: "com.apple.Notes".into(),
            title: "Notes".into(),
            quartz_rect: MacRect::new(50.0, 60.0, 400.0, 300.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });

        let backend = CountingBackend {
            list_calls: AtomicUsize::new(0),
            query_calls: AtomicUsize::new(0),
            inner,
        };
        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            backend,
            MockCaptureBackend::new(),
        );
        let t0 = Instant::now();

        // Empty bridge must not invoke either backend query method.
        assert!(bridge.sync_from_macos(&[], &[], t0).unwrap().is_empty());
        assert_eq!(bridge.mac_backend().list_calls.load(Ordering::Relaxed), 0);
        assert_eq!(bridge.mac_backend().query_calls.load(Ordering::Relaxed), 0);

        // With a tracked window, sync_from_macos must use targeted query_tracked_windows
        // (and never fall back to a full-desktop list_windows scan).
        bridge
            .register_window(
                404,
                4242,
                "com.apple.Notes",
                "Notes",
                None,
                Rect::new(50, 60, 400, 300),
            )
            .unwrap();
        let _ = bridge
            .sync_from_macos(&[], &[], t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(bridge.mac_backend().query_calls.load(Ordering::Relaxed), 1);
        assert_eq!(bridge.mac_backend().list_calls.load(Ordering::Relaxed), 0);
    }

    // --------------------- Phase 1: GNOME CSD, sentinel, clipboard, AX ---

    #[test]
    fn gnome_csd_headerbar_sentinel_pixels_hit_testing_and_zero_idle_repaints() {
        // Pure renderer check: 38px Adwaita headerbar + #010201 sentinel content + rounded top corners.
        let paint = CsdPaintState {
            width: 400,
            height: 300,
            title: "Safari".into(),
            focused: true,
            maximized: false,
            fullscreen: false,
            hovered: None,
        };
        let bytes = render_adwaita_csd_argb8888(&paint);
        assert_eq!(bytes.len(), 400 * 300 * 4);
        let px = |x: usize, y: usize| -> u32 {
            let idx = (y * 400 + x) * 4;
            u32::from_le_bytes(bytes[idx..idx + 4].try_into().unwrap())
        };
        // Top-left corner (0, 0) must be transparent due to rounded Adwaita corner.
        assert_eq!(px(0, 0) >> 24, 0);
        // Headerbar interior (200, 5) must be opaque Adwaita dark headerbar, not sentinel.
        assert_eq!(px(200, 5) >> 24, 0xFF);
        assert_ne!(px(200, 5), SENTINEL_HOLE_ARGB);
        // Content area below y = 38 must be exact #010201 sentinel ARGB.
        assert_eq!(px(200, CSD_HEADER_HEIGHT as usize), SENTINEL_HOLE_ARGB);
        assert_eq!(px(10, 299), SENTINEL_HOLE_ARGB);

        // Hit-testing checks: Close button, TitlebarDrag, ResizeEdge, Content.
        assert_eq!(
            hit_test_csd(400, 300, 378.0, 19.0, false, false),
            CsdHitZone::Button(CsdButton::Close)
        );
        assert_eq!(
            hit_test_csd(400, 300, 346.0, 19.0, false, false),
            CsdHitZone::Button(CsdButton::Maximize)
        );
        assert_eq!(
            hit_test_csd(400, 300, 314.0, 19.0, false, false),
            CsdHitZone::Button(CsdButton::Minimize)
        );
        assert_eq!(
            hit_test_csd(400, 300, 180.0, 20.0, false, false),
            CsdHitZone::TitlebarDrag
        );
        assert_eq!(
            hit_test_csd(400, 300, 2.0, 150.0, false, false),
            CsdHitZone::ResizeEdge(opcodes::XDG_TOPLEVEL_RESIZE_EDGE_LEFT)
        );
        assert_eq!(
            hit_test_csd(400, 300, 200.0, 150.0, false, false),
            CsdHitZone::Content
        );

        // Live mock GNOME 50 compositor (no zxdg_decoration_manager_v1).
        let (proxy, comp, state) = spawn_mock_proxy_with(true, false, false, true);
        assert!(!proxy.supports_server_side_decorations());

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            Some(proxy),
            MockMacWindowBackend::new(),
            MockCaptureBackend::new(),
        );
        // Opt window 501 into DRM hole-cutout mode to exercise CSD sentinel pixels + hit-testing.
        bridge.set_drm_hole_punch_window(501, true).unwrap();
        let t0 = Instant::now();
        bridge
            .register_window(
                501,
                8801,
                "com.apple.Safari",
                "Safari",
                None,
                Rect::new(50, 50, 400, 300),
            )
            .unwrap();
        assert_eq!(
            bridge.proxy().unwrap().decoration_mode(501),
            Some(DecorationMode::ClientSide)
        );
        assert_eq!(
            bridge.proxy().unwrap().csd_header_height(501),
            CSD_HEADER_HEIGHT
        );

        comp.lock().unwrap().pump_once().unwrap();
        bridge.step(t0).unwrap();
        comp.lock().unwrap().pump_once().unwrap();
        assert_eq!(bridge.proxy().unwrap().csd_paint_count(501), 1);

        // Idle ticks must cause ZERO repaints (0% idle CPU).
        bridge.step(t0 + Duration::from_millis(50)).unwrap();
        bridge.step(t0 + Duration::from_millis(100)).unwrap();
        assert_eq!(bridge.proxy().unwrap().csd_paint_count(501), 1);

        // Title change triggers exactly 1 repaint; setting the same title again triggers 0.
        bridge.proxy_mut().unwrap().update_title(501, "Safari - Docs").unwrap();
        assert_eq!(bridge.proxy().unwrap().csd_paint_count(501), 2);
        bridge.proxy_mut().unwrap().update_title(501, "Safari - Docs").unwrap();
        assert_eq!(bridge.proxy().unwrap().csd_paint_count(501), 2);

        // Interactive pointer drag on titlebar emits xdg_toplevel.move, resize edge emits resize,
        // hover over Close triggers 1 repaint, click on Close closes the window!
        let (ptr_id, wl_surf_id) = {
            let st = state.lock().unwrap();
            (st.pointer_ids[0], st.wl_surface_ids[0])
        };
        {
            let c = comp.lock().unwrap();
            c.send_pointer_enter(ptr_id, 1, wl_surf_id, 180.0, 20.0).unwrap();
            c.send_pointer_button(
                ptr_id,
                2,
                10,
                opcodes::WL_POINTER_BUTTON_LEFT,
                opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
            )
            .unwrap();
            c.send_pointer_button(
                ptr_id,
                3,
                12,
                opcodes::WL_POINTER_BUTTON_LEFT,
                opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
            )
            .unwrap();
            c.send_pointer_motion(ptr_id, 15, 2.0, 150.0).unwrap();
            c.send_pointer_button(
                ptr_id,
                4,
                16,
                opcodes::WL_POINTER_BUTTON_LEFT,
                opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
            )
            .unwrap();
            c.send_pointer_button(
                ptr_id,
                5,
                18,
                opcodes::WL_POINTER_BUTTON_LEFT,
                opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
            )
            .unwrap();
            // Move onto Close button (378, 19) and click it.
            c.send_pointer_motion(ptr_id, 20, 378.0, 19.0).unwrap();
            c.send_pointer_button(
                ptr_id,
                6,
                22,
                opcodes::WL_POINTER_BUTTON_LEFT,
                opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
            )
            .unwrap();
            c.send_pointer_button(
                ptr_id,
                7,
                24,
                opcodes::WL_POINTER_BUTTON_LEFT,
                opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
            )
            .unwrap();
        }
        bridge.step(t0 + Duration::from_millis(200)).unwrap();
        comp.lock().unwrap().pump_once().unwrap();

        let st = state.lock().unwrap();
        assert_eq!(st.toplevel_moves.len(), 1);
        assert_eq!(st.toplevel_resizes.len(), 1);
        assert_eq!(st.toplevel_resizes[0].3, opcodes::XDG_TOPLEVEL_RESIZE_EDGE_LEFT);
        assert!(bridge.window(501).is_none(), "clicking CSD Close must close the window");
    }

    #[test]
    fn zero_polling_ax_observer_events_crop_top_and_hole_geometry_updates() {
        // Verify crop_top math from AX child rects.
        assert_eq!(
            compute_crop_top_from_rects(100.0, 600.0, Some(152.0), Some(138.0), Some((108.0, 12.0)), true),
            52.0
        );
        assert_eq!(
            compute_crop_top_from_rects(100.0, 600.0, None, Some(140.0), Some((108.0, 12.0)), true),
            40.0
        );
        assert_eq!(
            compute_crop_top_from_rects(100.0, 600.0, None, None, Some((108.0, 12.0)), true),
            28.0
        );
        let shifted = apply_crop_top_to_quartz(MacRect::new(100.0, 100.0, 800.0, 500.0), 28.0);
        assert_eq!(shifted, MacRect::new(100.0, 72.0, 800.0, 528.0));
        assert_eq!(
            strip_crop_top_from_quartz(shifted, 28.0),
            MacRect::new(100.0, 100.0, 800.0, 500.0)
        );

        let mut mac_backend = MockMacWindowBackend::new();
        mac_backend.insert_window(NativeWindowInfo {
            cg_window_id: 808,
            host_pid: 7777,
            bundle_id: "com.apple.Terminal".into(),
            title: "Terminal".into(),
            quartz_rect: MacRect::new(100.0, 72.0, 640.0, 428.0),
            crop_top: 28.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });
        let event_sender = mac_backend.event_sender().unwrap();

        let captured_holes: Arc<Mutex<Vec<HoleGeometryUpdate>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_holes_cb = Arc::clone(&captured_holes);

        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac_backend,
            MockCaptureBackend::new(),
        );
        bridge.set_hole_callback(move |update| {
            captured_holes_cb.lock().unwrap().push(update);
        });
        // Opt window 808 into explicit DRM hole-cutout mode to test hole geometry + crop_top.
        bridge.set_drm_hole_punch_window(808, true).unwrap();

        let t0 = Instant::now();
        bridge
            .register_window(
                808,
                7777,
                "com.apple.Terminal",
                "Terminal",
                None,
                Rect::new(100, 100, 640, 400),
            )
            .unwrap();
        assert!(bridge.mac_backend().watched_pids.contains(&7777));

        // Send WM WindowState with client_rect, occluders, and workspaceVisible.
        bridge
            .apply_wm_window_state(
                808,
                Rect::new(120, 100, 700, 450),
                Some(Rect::new(120, 128, 700, 422)),
                Some(vec![Rect::new(0, 0, 1280, 32)]),
                Some(true),
                Some(false),
                true,
                false,
                t0 + Duration::from_millis(10),
            )
            .unwrap();

        // Native macOS window aligns to client_rect (120, 128, 700, 422) shifted up by
        // crop_top=28 -> Quartz (120, 100, 700, 450).
        assert_eq!(
            bridge.mac_backend().window(808).unwrap().quartz_rect,
            MacRect::new(120.0, 100.0, 700.0, 450.0)
        );

        let holes = bridge.current_holes();
        assert_eq!(holes.len(), 1);
        assert_eq!(holes[0].app_id, "macos-com.apple.Terminal");
        assert_eq!(holes[0].content_rect, Rect::new(120, 128, 700, 422));
        assert_eq!(holes[0].occluders, vec![Rect::new(0, 0, 1280, 32)]);
        assert!(holes[0].visible);

        // Overview activation immediately hides the hole.
        bridge
            .apply_wm_window_state(
                808,
                Rect::new(120, 100, 700, 450),
                Some(Rect::new(120, 128, 700, 422)),
                Some(vec![]),
                Some(true),
                Some(true),
                true,
                false,
                t0 + Duration::from_millis(20),
            )
            .unwrap();
        assert!(!bridge.current_holes()[0].visible);

        // Event-driven AXObserver wake pipe wakes libc::poll immediately (zero polling!).
        let ev_fd = bridge.mac_event_fd().unwrap();
        event_sender.push(MacOsEvent::WindowMoved {
            cg_window_id: 808,
            host_pid: 7777,
            quartz_rect: MacRect::new(300.0, 172.0, 700.0, 478.0),
        });
        event_sender.push(MacOsEvent::WindowTitleChanged {
            cg_window_id: 808,
            host_pid: 7777,
            title: "zsh — Terminal".into(),
        });
        let mut pfd = libc::pollfd {
            fd: ev_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives one initialized, writable pollfd and a count of one.
        let pr = unsafe { libc::poll(&mut pfd, 1, 100) };
        assert_eq!(pr, 1);
        assert_ne!(pfd.revents & libc::POLLIN, 0);

        let actions = bridge
            .drain_macos_events(&[], &[], t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(bridge.window(808).unwrap().kwin_rect, Rect::new(300, 200, 700, 450));
        assert_eq!(bridge.window(808).unwrap().title, "zsh — Terminal");

        // AppTerminated cleans up tracked windows and unwatches PID.
        event_sender.push(MacOsEvent::AppTerminated {
            host_pid: 7777,
            bundle_id: "com.apple.Terminal".into(),
        });
        bridge
            .drain_macos_events(&[], &[], t0 + Duration::from_secs(2))
            .unwrap();
        assert!(bridge.window(808).is_none());
        assert!(!bridge.mac_backend().watched_pids.contains(&7777));
        assert!(
            captured_holes.lock().unwrap().last().is_some_and(|h| !h.visible),
            "closing/terminating window must emit visible=false HoleGeometryUpdate"
        );
    }

    #[test]
    fn ext_data_control_clipboard_syncs_bidirectionally_without_polling() {
        let (mut proxy, comp, state) = spawn_mock_proxy_with(true, false, true, true);
        assert!(proxy.has_clipboard_bridge());
        assert!(proxy.globals().uses_ext_data_control);

        let host_cb = MockHostClipboard::new();
        proxy.set_clipboard_backend(Box::new(host_cb.clone()));

        // No change on macOS -> sync returns false with zero Wayland requests.
        assert!(!proxy.sync_host_clipboard_to_wayland().unwrap());
        comp.lock().unwrap().pump_once().unwrap();
        assert!(state.lock().unwrap().data_control_selections.is_empty());

        // Host copies text -> sync publishes ext_data_control selection.
        host_cb.set_external_text("hello-from-macos");
        assert!(proxy.sync_host_clipboard_to_wayland().unwrap());
        comp.lock().unwrap().pump_once().unwrap();
        {
            let st = state.lock().unwrap();
            assert_eq!(st.data_control_selections.len(), 1);
            assert!(
                st.data_control_offered_mimes
                    .contains(&"text/plain;charset=utf-8".to_string())
            );
        }

        // Calling sync again without a new changeCount is a no-op (0 Hz polling).
        assert!(!proxy.sync_host_clipboard_to_wayland().unwrap());

        // Verify source.send writes cached UTF-8 into the pipe fd passed via SCM_RIGHTS.
        let src_id = state.lock().unwrap().data_control_selections[0];
        let (mut reader, writer) = std::io::pipe().unwrap();
        {
            let mut w = WireWriter::new();
            w.put_string("text/plain;charset=utf-8");
            comp.lock()
                .unwrap()
                .send_event_with_fd(
                    src_id,
                    opcodes::DATA_CONTROL_SOURCE_EVT_SEND,
                    &w.into_bytes(),
                    writer.as_raw_fd(),
                )
                .unwrap();
        }
        drop(writer);
        proxy.poll_events().unwrap();
        let mut read_buf = [0u8; 64];
        let n = std::io::Read::read(&mut reader, &mut read_buf).unwrap();
        assert_eq!(&read_buf[..n], b"hello-from-macos");

        // Linux -> macOS: compositor announces a new offer + selection.
        let dev_id = state.lock().unwrap().data_control_device_ids[0];
        comp.lock()
            .unwrap()
            .send_data_control_offer(dev_id, 9001, "text/plain;charset=utf-8")
            .unwrap();
        // Run compositor pump in background thread briefly so offer.receive writes to the pipe.
        let comp_bg = Arc::clone(&comp);
        let jh = std::thread::spawn(move || {
            for _ in 0..20 {
                let _ = comp_bg.lock().unwrap().pump_once();
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        proxy.poll_events().unwrap();
        jh.join().unwrap();

        assert_eq!(
            host_cb.current_text().as_deref(),
            Some("copied-from-linux-wayland")
        );
        // Must not echo back to Wayland since last_host_change_count was updated.
        assert!(!proxy.sync_host_clipboard_to_wayland().unwrap());
    }

    #[test]
    fn ext_data_control_clipboard_handles_delayed_owner_without_premature_epipe() {
        let (mut proxy, comp, state) = spawn_mock_proxy_with(true, false, true, true);
        let host_cb = MockHostClipboard::new();
        proxy.set_clipboard_backend(Box::new(host_cb.clone()));

        let dev_id = state.lock().unwrap().data_control_device_ids[0];
        comp.lock()
            .unwrap()
            .send_data_control_offer(dev_id, 9002, "text/plain;charset=utf-8")
            .unwrap();
        // Simulate a busy clipboard owner (e.g. plasmashell Klipper at startup)
        // taking 80ms (> old 20ms timeout) before responding to offer.receive.
        let comp_bg = Arc::clone(&comp);
        let jh = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            for _ in 0..20 {
                let _ = comp_bg.lock().unwrap().pump_once();
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        proxy.poll_events().unwrap();
        jh.join().unwrap();

        assert_eq!(
            host_cb.current_text().as_deref(),
            Some("copied-from-linux-wayland")
        );
    }

    #[test]
    fn drm_safari_input_coordinate_conversion_modifiers_drag_and_scroll() {
        use crate::wayland_proxy::input_map::{
            CG_EVENT_LEFT_MOUSE_DOWN, CG_EVENT_LEFT_MOUSE_DRAGGED, CG_EVENT_LEFT_MOUSE_UP,
            CG_EVENT_MOUSE_MOVED, CG_EVENT_RIGHT_MOUSE_DOWN, CG_EVENT_RIGHT_MOUSE_UP,
            CG_FLAG_ALPHA_SHIFT, CG_FLAG_ALTERNATE, CG_FLAG_COMMAND, CG_FLAG_CONTROL,
            CG_FLAG_SHIFT, InputTarget, ModifierTracker, MouseStateTracker,
            evdev_to_macos_keycode, scroll_axis_to_quartz_pixels, surface_to_quartz_point,
        };

        // KWin SSD target (csd_inset_y == 0): host at (200, 60), Safari content at (120, 110) -> Quartz (320, 170).
        let kwin_target = InputTarget {
            host_pid: 4321,
            quartz_rect: MacRect::new(320.0, 170.0, 900.0, 600.0),
            csd_inset_y: 0,
            scale: 1.0,
        };
        assert_eq!(
            surface_to_quartz_point(kwin_target, 50.0, 40.0),
            (370.0, 210.0)
        );

        // GNOME CSD target (csd_inset_y == 38): pointer at y=78 (40px below headerbar) maps to y=170+40=210.
        let gnome_target = InputTarget {
            host_pid: 4321,
            quartz_rect: MacRect::new(320.0, 170.0, 900.0, 600.0),
            csd_inset_y: CSD_HEADER_HEIGHT,
            scale: 1.0,
        };
        assert_eq!(
            surface_to_quartz_point(gnome_target, 50.0, 78.0),
            (370.0, 210.0)
        );

        // HiDPI 2.0 scale divides surface coordinates cleanly into 1x Quartz points.
        let scaled_target = InputTarget {
            host_pid: 4321,
            quartz_rect: MacRect::new(100.0, 50.0, 640.0, 480.0),
            csd_inset_y: 0,
            scale: 2.0,
        };
        assert_eq!(
            surface_to_quartz_point(scaled_target, 200.0, 100.0),
            (200.0, 100.0)
        );

        // Scroll deltas invert sign and preserve sub-pixel trackpad increments.
        assert_eq!(scroll_axis_to_quartz_pixels(0, 15.0), (-15, 0));
        assert_eq!(scroll_axis_to_quartz_pixels(0, -15.0), (15, 0));
        assert_eq!(scroll_axis_to_quartz_pixels(1, 0.3), (0, -1));
        assert_eq!(scroll_axis_to_quartz_pixels(0, 0.0), (0, 0));

        // Evdev keycodes & modifier tracking (Shift, Ctrl, Option, Command, CapsLock).
        assert_eq!(evdev_to_macos_keycode(30), Some(0)); // KEY_A -> kVK_ANSI_A (0)
        assert_eq!(evdev_to_macos_keycode(28), Some(36)); // KEY_ENTER -> kVK_Return (36)
        assert_eq!(evdev_to_macos_keycode(125), Some(55)); // KEY_LEFTMETA -> kVK_Command (55)
        let mut mods = ModifierTracker::default();
        mods.on_evdev_key(42, true); // Left Shift
        mods.on_evdev_key(125, true); // Left Command
        assert_eq!(mods.cg_flags(), CG_FLAG_SHIFT | CG_FLAG_COMMAND);
        mods.on_evdev_key(29, true); // Left Ctrl
        mods.on_evdev_key(56, true); // Left Alt/Option
        mods.on_wayland_modifiers(0, 2); // CapsLock locked
        assert_eq!(
            mods.cg_flags(),
            CG_FLAG_SHIFT | CG_FLAG_COMMAND | CG_FLAG_CONTROL | CG_FLAG_ALTERNATE | CG_FLAG_ALPHA_SHIFT
        );
        mods.clear_depressed();
        assert_eq!(mods.cg_flags(), CG_FLAG_ALPHA_SHIFT);

        // Mouse drag, multi-button press/release, and double-click tracking.
        let mut mouse = MouseStateTracker::default();
        let t0 = Instant::now();
        let m0 = mouse.resolve(99, 370.0, 210.0, None, t0).unwrap();
        assert_eq!(m0.kind, CG_EVENT_MOUSE_MOVED);

        let down1 = mouse
            .resolve(99, 370.0, 210.0, Some((0x110, true)), t0)
            .unwrap();
        assert_eq!((down1.kind, down1.click_count), (CG_EVENT_LEFT_MOUSE_DOWN, 1));
        assert_eq!(mouse.dragging_window(), Some(99));

        // Dragging while left button held produces LeftMouseDragged even after right click/release.
        let rdown = mouse
            .resolve(99, 380.0, 215.0, Some((0x111, true)), t0 + Duration::from_millis(20))
            .unwrap();
        assert_eq!(rdown.kind, CG_EVENT_RIGHT_MOUSE_DOWN);
        let rup = mouse
            .resolve(99, 380.0, 215.0, Some((0x111, false)), t0 + Duration::from_millis(30))
            .unwrap();
        assert_eq!(rup.kind, CG_EVENT_RIGHT_MOUSE_UP);
        let drag = mouse
            .resolve(99, 390.0, 220.0, None, t0 + Duration::from_millis(40))
            .unwrap();
        assert_eq!(drag.kind, CG_EVENT_LEFT_MOUSE_DRAGGED);

        let up1 = mouse
            .resolve(99, 371.0, 211.0, Some((0x110, false)), t0 + Duration::from_millis(50))
            .unwrap();
        assert_eq!((up1.kind, up1.click_count), (CG_EVENT_LEFT_MOUSE_UP, 1));
        assert_eq!(mouse.dragging_window(), None);

        // Two rapid consecutive left-clicks within 500ms and 4pt increment click_count to 2.
        let click1 = mouse
            .resolve(99, 410.0, 220.0, Some((0x110, true)), t0 + Duration::from_millis(200))
            .unwrap();
        assert_eq!((click1.kind, click1.click_count), (CG_EVENT_LEFT_MOUSE_DOWN, 1));
        let _ = mouse
            .resolve(99, 410.0, 220.0, Some((0x110, false)), t0 + Duration::from_millis(220))
            .unwrap();
        let click2 = mouse
            .resolve(99, 411.0, 221.0, Some((0x110, true)), t0 + Duration::from_millis(320))
            .unwrap();
        assert_eq!((click2.kind, click2.click_count), (CG_EVENT_LEFT_MOUSE_DOWN, 2));
    }

    #[test]
    fn drm_safari_hole_punch_routes_content_input_while_preserving_gnome_csd_chrome() {
        // GNOME CSD compositor (no xdg_decoration).
        let (mut proxy, comp, state) = spawn_mock_proxy_with(true, true, false, true);
        proxy
            .create_window(99, "macos-com.apple.Safari", "Safari DRM", 800, 600)
            .unwrap();
        comp.lock().unwrap().pump_once().unwrap();
        let xdg_surf = state.lock().unwrap().xdg_surface_ids[0];
        let xdg_top = state.lock().unwrap().xdg_toplevel_ids[0];
        let wl_surf = state.lock().unwrap().wl_surface_ids[0];
        comp.lock()
            .unwrap()
            .send_toplevel_configure(xdg_top, xdg_surf, 800, 600, true)
            .unwrap();
        proxy.poll_events().unwrap();
        comp.lock().unwrap().pump_once().unwrap();

        // Even in NoRenderPlane (DRM Safari HolePunchDirect mode), setting an input
        // target routes content clicks + keyboard to Safari while keeping CSD headerbar
        // clicks in GNOME CSD.
        assert_eq!(proxy.render_mode(99), Some(RenderMode::NoRenderPlane));
        proxy.set_input_target(
            99,
            4321,
            MacRect::new(200.0, 100.0, 800.0, 562.0),
            CSD_HEADER_HEIGHT,
            1.0,
        );
        assert_eq!(proxy.native_keyboard_target(Some(wl_surf)), Some(99));
        // Headerbar drag region (y=15) MUST stay in GNOME CSD, not route to Safari.
        assert_eq!(proxy.native_pointer_target(Some(wl_surf), 300.0, 15.0), None);
        // Content region below 38px headerbar (y=120) MUST route to Safari.
        assert_eq!(proxy.native_pointer_target(Some(wl_surf), 300.0, 120.0), Some(99));
    }

    #[test]
    fn kwin_appmenu_manager_binds_sets_address_and_releases_on_destroy() {
        let (mut proxy, comp, state) = spawn_mock_proxy_with(true, true, true, true);
        assert!(proxy.supports_kwin_appmenu());
        assert!(
            state
                .lock()
                .unwrap()
                .bound_globals
                .contains(&"org_kde_kwin_appmenu_manager".to_string())
        );

        proxy.set_dbus_unique_name(":1.77").unwrap();
        proxy
            .create_window(123, "macos-com.apple.Safari", "Safari", 900, 650)
            .unwrap();
        proxy.set_window_appmenu(123, 4567).unwrap();
        comp.lock().unwrap().pump_once().unwrap();

        let (menu_id, wl_surf) = {
            let st = state.lock().unwrap();
            assert_eq!(st.appmenu_created.len(), 1);
            assert_eq!(st.appmenu_addresses.len(), 1);
            let (mid, ref svc, ref path) = st.appmenu_addresses[0];
            assert_eq!(mid, st.appmenu_created[0].0);
            assert_eq!(svc, ":1.77");
            assert_eq!(path, "/MenuBar/4567");
            st.appmenu_created[0]
        };
        assert_eq!(wl_surf, state.lock().unwrap().wl_surface_ids[0]);

        proxy.destroy_window(123).unwrap();
        comp.lock().unwrap().pump_once().unwrap();
        assert_eq!(state.lock().unwrap().appmenu_released, vec![menu_id]);
    }

    #[test]
    fn bridge_dbusmenu_and_last_window_close_policy_end_to_end() {
        use crate::app_lifecycle::{ACTION_ALWAYS_QUIT, AppClosePolicy, NOTIFICATIONS_IFACE, NOTIFICATIONS_PATH};
        use crate::appmenu::DBUSMENU_IFACE;
        use crate::dbus_bridge::{DbusMessage, DbusWriter};
        use crate::macos_ax::{MenuNode, RunningAppInfo};

        let (proxy, comp, state) = spawn_mock_proxy_with(true, true, true, true);
        let mut mac = MockMacWindowBackend::new();
        mac.menus.insert(
            6100,
            vec![MenuNode {
                id: 1,
                path: vec![2],
                label: "File".to_string(),
                enabled: true,
                checked: false,
                is_separator: false,
                shortcut: None,
                children: vec![MenuNode {
                    id: 2,
                    path: vec![2, 0],
                    label: "New Tab".to_string(),
                    enabled: true,
                    checked: false,
                    is_separator: false,
                    shortcut: Some("Cmd+T".to_string()),
                    children: Vec::new(),
                }],
            }],
        );
        mac.running_apps.push(RunningAppInfo {
            pid: 6100,
            bundle_id: "com.apple.Safari".to_string(),
            name: "Safari".to_string(),
            bundle_path: None,
            active: true,
            hidden: false,
            window_count: 0,
            phys_footprint_bytes: 200 * 1024 * 1024,
            resident_bytes: 220 * 1024 * 1024,
            compressed_swap_bytes: 10 * 1024 * 1024,
            cpu_time_ns: 1_000_000_000,
        });

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            Some(proxy),
            mac,
            MockCaptureBackend::new(),
        );
        // Isolate policy file to temp dir so test never touches real user config.
        let policy_path = std::env::temp_dir().join(format!(
            "wc-bridge-e2e-policy-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&policy_path);
        *bridge.lifecycle_mut() =
            crate::app_lifecycle::AppLifecycleManager::new(
                crate::app_lifecycle::AppClosePolicyStore::load(policy_path.clone()),
            );

        bridge.set_dbus_unique_name(":1.99");
        bridge
            .register_window(
                501,
                6100,
                "com.apple.Safari",
                "Safari",
                None,
                Rect::new(0, 0, 800, 600),
            )
            .unwrap();
        comp.lock().unwrap().pump_once().unwrap();
        assert_eq!(
            state.lock().unwrap().appmenu_addresses[0].2,
            "/MenuBar/6100"
        );

        let now = Instant::now();
        // Trigger com.canonical.dbusmenu Event("clicked") on item 2 -> AXPress [2, 0].
        let mut ev_body = DbusWriter::new_le();
        ev_body.put_i32(2);
        ev_body.put_string("clicked");
        ev_body.put_variant_i32(0);
        ev_body.put_u32(0);
        let ev_msg = DbusMessage::method_call(
            1,
            ":1.99",
            "/MenuBar/6100",
            DBUSMENU_IFACE,
            "Event",
            Some("isvu"),
            ev_body.into_bytes(),
        );
        // Warm cache via AboutToShow then click.
        let mut about_body = DbusWriter::new_le();
        about_body.put_i32(0);
        let about_msg = DbusMessage::method_call(
            2,
            ":1.99",
            "/MenuBar/6100",
            DBUSMENU_IFACE,
            "AboutToShow",
            Some("i"),
            about_body.into_bytes(),
        );
        assert!(bridge.handle_dbus_ext_call(&about_msg, now).is_some());
        assert!(bridge.handle_dbus_ext_call(&ev_msg, now).is_some());
        assert!(bridge.mac_backend().commands.iter().any(|c| matches!(
            c,
            MockMacCommand::PressMenuItem { host_pid: 6100, path } if path == &[2, 0]
        )));

        // Closing the last window queues an Ask notification (does NOT blindly quit).
        bridge.handle_kwin_close(501).unwrap();
        assert!(!bridge.mac_backend().commands.iter().any(|c| matches!(
            c,
            MockMacCommand::QuitApp { .. }
        )));
        let asks = bridge.drain_pending_notify_asks();
        assert_eq!(asks.len(), 1);
        assert_eq!(asks[0].0, 6100);

        // Simulate Notify reply + ActionInvoked("always_quit") -> quits app & saves policy!
        let _ = bridge.lifecycle_mut().create_ask_notification_call(
            10,
            6100,
            "com.apple.Safari",
            "Safari",
        );
        let mut ret_body = DbusWriter::new_le();
        ret_body.put_u32(777);
        let ret_msg = DbusMessage::method_return(11, 10, Some(":1.99"), Some("u"), ret_body.into_bytes());
        bridge.handle_dbus_method_return(10, &ret_msg);

        let mut sig_body = DbusWriter::new_le();
        sig_body.put_u32(777);
        sig_body.put_string(ACTION_ALWAYS_QUIT);
        let sig_msg = DbusMessage::signal(
            12,
            NOTIFICATIONS_PATH,
            NOTIFICATIONS_IFACE,
            "ActionInvoked",
            Some("us"),
            sig_body.into_bytes(),
        );
        bridge.handle_dbus_signal(&sig_msg);
        assert!(bridge.mac_backend().commands.iter().any(|c| matches!(
            c,
            MockMacCommand::QuitApp { pid: 6100, force: false }
        )));
        assert_eq!(
            bridge.lifecycle().policies().get("com.apple.Safari"),
            AppClosePolicy::QuitOnLastWindow
        );
        let _ = std::fs::remove_file(&policy_path);
    }

    #[test]
    fn wayland_reconnect_recovers_after_transient_compositor_disconnect() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "wc-macos-bridge-reconnect-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("wayland-0");
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind test wayland listener");

        let (tx_drop, rx_drop) = std::sync::mpsc::channel::<()>();
        let (tx_reconnected, rx_reconnected) = std::sync::mpsc::channel::<()>();
        let state2_slot: Arc<Mutex<Option<Arc<Mutex<MockCompositorState>>>>> =
            Arc::new(Mutex::new(None));
        let state2_slot_bg = state2_slot.clone();
        let stop_all = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_all_bg = stop_all.clone();

        let server = std::thread::spawn(move || {
            // Connection 1: handshake + map window, then abruptly drop the socket.
            let (stream1, _) = listener.accept().expect("accept conn 1");
            let (mut comp1, _st1) = MockWaylandCompositor::new(stream1, true, true, true, true);
            loop {
                let _ = comp1.pump_once();
                if rx_drop.try_recv().is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            drop(comp1);

            // Connection 2: accept reconnect and pump until test finishes.
            let (stream2, _) = listener.accept().expect("accept conn 2");
            let (mut comp2, st2) = MockWaylandCompositor::new(stream2, true, true, true, true);
            *state2_slot_bg.lock().unwrap() = Some(st2);
            let _ = tx_reconnected.send(());
            while !stop_all_bg.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = comp2.pump_once();
                std::thread::sleep(Duration::from_millis(2));
            }
        });

        let proxy = WaylandProxyClient::connect(&sock_path).expect("connect conn 1");
        assert_eq!(proxy.socket_path(), Some(sock_path.as_path()));

        let mut mac_backend = MockMacWindowBackend::new();
        mac_backend.insert_window(NativeWindowInfo {
            cg_window_id: 77,
            host_pid: 4242,
            bundle_id: "com.apple.Calculator".into(),
            title: "Calculator".into(),
            quartz_rect: MacRect::new(100.0, 100.0, 400.0, 300.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            resizable: false,
            min_size: None,
            max_size: None,
        });
        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            Some(proxy),
            mac_backend,
            MockCaptureBackend::new(),
        );

        let t0 = Instant::now();
        bridge
            .register_window_with_constraints(
                77,
                4242,
                "com.apple.Calculator",
                "Calculator",
                None,
                Rect::new(100, 100, 400, 300),
                crate::macos_ax::WindowSizeConstraints {
                    resizable: false,
                    min_size: None,
                    max_size: None,
                },
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(15));
        bridge.step(t0).unwrap();
        assert!(bridge.proxy().is_some());

        // Simulate fatal compositor disconnect on connection 1.
        tx_drop.send(()).unwrap();
        let mut scheduled = false;
        for step_idx in 1..40u64 {
            std::thread::sleep(Duration::from_millis(5));
            // Must NOT return Err in a tight loop when socket_path is known.
            bridge.step(t0 + Duration::from_millis(step_idx * 5)).unwrap();
            if bridge.proxy().is_none() {
                scheduled = true;
                break;
            }
        }
        assert!(scheduled, "disconnect must drop dead proxy and schedule reconnect");
        assert!(
            bridge
                .time_until_manager_refresh(t0 + Duration::from_millis(50))
                .is_some(),
            "event loop must have a bounded reconnect timer"
        );

        // Advance past initial 200ms backoff and step -> reconnects and restores window 77!
        bridge.step(t0 + Duration::from_millis(500)).unwrap();
        rx_reconnected
            .recv_timeout(Duration::from_secs(2))
            .expect("second connection must be accepted");
        assert!(bridge.proxy().is_some(), "proxy must be restored after reconnect");

        // Give server thread a moment to process restored surface requests.
        std::thread::sleep(Duration::from_millis(20));
        bridge.step(t0 + Duration::from_millis(520)).unwrap();
        std::thread::sleep(Duration::from_millis(20));

        let st2 = state2_slot
            .lock()
            .unwrap()
            .as_ref()
            .expect("state2 populated")
            .clone();
        {
            let st = st2.lock().unwrap();
            assert!(
                st.app_ids.values().any(|v| v == "macos-com.apple.Calculator"),
                "reconnected compositor must receive recreated proxy surface: {:?}",
                st.app_ids
            );
            assert!(
                st.min_sizes.values().any(|&s| s == (400, 300)),
                "reconnected proxy must preserve non-resizable min_size: {:?}",
                st.min_sizes
            );
            assert!(
                st.max_sizes.values().any(|&s| s == (400, 300)),
                "reconnected proxy must preserve non-resizable max_size: {:?}",
                st.max_sizes
            );
        }

        stop_all.store(true, std::sync::atomic::Ordering::Relaxed);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_resizable_and_min_max_size_constraints_enforced_for_ssd_and_gnome_csd() {
        use crate::macos_ax::{WindowSizeConstraints, sanitize_ax_size_bound};

        // AppKit huge sentinel max-size values (e.g. 1e7) sanitize to 0.0 / None (unbounded).
        assert_eq!(sanitize_ax_size_bound(Some((10_000_000.0, 10_000_000.0))), None);
        assert_eq!(sanitize_ax_size_bound(Some((-5.0, f64::NAN))), None);
        assert_eq!(
            sanitize_ax_size_bound(Some((640.0, 10_000_000.0))),
            Some((640.0, 0.0))
        );

        for server_decorations in [true, false] {
            let (proxy, comp, state) =
                spawn_mock_proxy_with(true, true, server_decorations, true);
            let display = DisplayGeometry::new(0.0, 0.0, 1.0, 900.0);
            let mut mac_backend = MockMacWindowBackend::new();

            // 1. Non-resizable macOS window (like Bluetooth File Exchange) at 420x260.
            let fixed_info = NativeWindowInfo {
                cg_window_id: 901,
                host_pid: 5501,
                bundle_id: "com.apple.BluetoothFileExchange".into(),
                title: "Bluetooth File Exchange".into(),
                quartz_rect: MacRect::new(120.0, 80.0, 420.0, 260.0),
                crop_top: 0.0,
                on_screen: true,
                minimized: false,
                active: true,
                resizable: false,
                min_size: None,
                max_size: None,
            };
            mac_backend.insert_window(fixed_info.clone());

            // 2. Resizable macOS window with explicit min_size and partially bounded max_size.
            let resizable_info = NativeWindowInfo {
                cg_window_id: 902,
                host_pid: 5502,
                bundle_id: "com.apple.TextEdit".into(),
                title: "TextEdit".into(),
                quartz_rect: MacRect::new(200.0, 100.0, 640.0, 480.0),
                crop_top: 0.0,
                on_screen: true,
                minimized: false,
                active: false,
                resizable: true,
                min_size: Some((300.0, 200.0)),
                max_size: Some((1200.0, 0.0)), // width capped at 1200, height unbounded
            };
            mac_backend.insert_window(resizable_info.clone());

            let mut bridge = WindowBridge::new(
                display,
                WindowReconciler::default(),
                Some(proxy),
                mac_backend,
                MockCaptureBackend::new(),
            );
            let t0 = Instant::now();

            // Emit WindowCreated for both windows.
            bridge
                .handle_macos_event(
                    MacOsEvent::WindowCreated {
                        info: fixed_info.clone(),
                    },
                    &[5501, 5502],
                    &[],
                    t0,
                )
                .unwrap();
            bridge
                .handle_macos_event(
                    MacOsEvent::WindowCreated {
                        info: resizable_info.clone(),
                    },
                    &[5501, 5502],
                    &[],
                    t0,
                )
                .unwrap();

            let csd_extra = if server_decorations {
                0
            } else {
                CSD_HEADER_HEIGHT
            };
            let expected_fixed_h = 260 + csd_extra;

            comp.lock().unwrap().pump_once().unwrap();
            {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.min_sizes.get(&st.xdg_toplevel_ids[0]),
                    Some(&(420, expected_fixed_h)),
                    "initial NoRenderPlane non-resizable min_size includes proxy CSD (ssd={server_decorations})"
                );
                assert_eq!(
                    st.max_sizes.get(&st.xdg_toplevel_ids[0]),
                    Some(&(420, expected_fixed_h)),
                    "initial NoRenderPlane non-resizable max_size includes proxy CSD (ssd={server_decorations})"
                );
                assert_eq!(
                    st.min_sizes.get(&st.xdg_toplevel_ids[1]),
                    Some(&(300, 200 + csd_extra)),
                    "initial NoRenderPlane resizable min_size includes proxy CSD (ssd={server_decorations})"
                );
            }

            // Initial outer kwin_rect matches macOS Quartz size (+ CSD header before capture).
            assert_eq!(bridge.window(901).unwrap().kwin_rect.width, 420);
            assert_eq!(bridge.window(901).unwrap().kwin_rect.height, expected_fixed_h);
            assert_eq!(bridge.window(902).unwrap().kwin_rect.width, 640);
            assert_eq!(bridge.window(902).unwrap().kwin_rect.height, 480 + csd_extra);

            bridge.step(t0).unwrap();
            comp.lock().unwrap().pump_once().unwrap();

            // Once ZeroCopyScreenRecord attaches native macOS pixels (without the 38px
            // NoRenderPlane proxy CSD headerbar), kwin_rect aligns to exact content size.
            assert_eq!(bridge.window(901).unwrap().kwin_rect.width, 420);
            assert_eq!(bridge.window(901).unwrap().kwin_rect.height, 260);
            assert_eq!(bridge.window(902).unwrap().kwin_rect.width, 640);
            assert_eq!(bridge.window(902).unwrap().kwin_rect.height, 480);
            assert_eq!(
                bridge.window_size_constraints(901),
                WindowSizeConstraints {
                    resizable: false,
                    min_size: None,
                    max_size: None,
                }
            );

            // Once ZeroCopyScreenRecord frames attach (native macOS pixels without the
            // 38px NoRenderPlane proxy CSD headerbar), wire min/max tighten to exact
            // content height so Mutter never stretches or pads a bottom black strip.
            let (fixed_xdg, fixed_tl, fixed_wl, resiz_xdg, resiz_tl, ptr_id) = {
                let st = state.lock().unwrap();
                assert_eq!(
                    st.min_sizes.get(&st.xdg_toplevel_ids[0]),
                    Some(&(420, 260)),
                    "non-resizable capture window must tighten min_size to content height (ssd={server_decorations})"
                );
                assert_eq!(
                    st.max_sizes.get(&st.xdg_toplevel_ids[0]),
                    Some(&(420, 260)),
                    "non-resizable capture window must tighten max_size to content height (ssd={server_decorations})"
                );
                assert_eq!(
                    st.min_sizes.get(&st.xdg_toplevel_ids[1]),
                    Some(&(300, 200)),
                    "resizable capture window must forward content min_size (ssd={server_decorations})"
                );
                assert_eq!(
                    st.max_sizes.get(&st.xdg_toplevel_ids[1]),
                    Some(&(1200, 0)),
                    "resizable window must forward max_size with 0 for unbounded axis"
                );
                (
                    st.xdg_surface_ids[0],
                    st.xdg_toplevel_ids[0],
                    st.wl_surface_ids[0],
                    st.xdg_surface_ids[1],
                    st.xdg_toplevel_ids[1],
                    st.pointer_ids[0],
                )
            };

            // Compositor tries to resize the non-resizable window to 900x700 -> MUST be ignored!
            bridge.mac_backend_mut().commands.clear();
            comp.lock()
                .unwrap()
                .send_toplevel_configure(fixed_tl, fixed_xdg, 900, 700, true)
                .unwrap();
            bridge.step(t0 + Duration::from_millis(50)).unwrap();
            comp.lock().unwrap().pump_once().unwrap();

            assert_eq!(bridge.window(901).unwrap().kwin_rect.width, 420);
            assert_eq!(bridge.window(901).unwrap().kwin_rect.height, 260);
            assert!(
                !bridge.mac_backend().commands.iter().any(|c| matches!(
                    c,
                    MockMacCommand::SetGeometry { cg_window_id: 901, quartz_rect, .. }
                        if (quartz_rect.width - 420.0).abs() > 1.0
                            || (quartz_rect.height - 260.0).abs() > 1.0
                )),
                "compositor-proposed resize must NEVER be pushed to a !resizable macOS window"
            );

            // Under GNOME CSD, clicking a resize border or maximize button on a !resizable window
            // must NOT emit xdg_toplevel.resize or xdg_toplevel.set_maximized.
            if !server_decorations {
                {
                    let c = comp.lock().unwrap();
                    c.send_pointer_enter(ptr_id, 10, fixed_wl, 2.0, 140.0).unwrap();
                    c.send_pointer_button(
                        ptr_id,
                        11,
                        100,
                        opcodes::WL_POINTER_BUTTON_LEFT,
                        opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
                    )
                    .unwrap();
                    c.send_pointer_button(
                        ptr_id,
                        12,
                        102,
                        opcodes::WL_POINTER_BUTTON_LEFT,
                        opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
                    )
                    .unwrap();
                    // Maximize button position for width=420: right edge - 54 = 366, y = 19.
                    c.send_pointer_motion(ptr_id, 104, 366.0, 19.0).unwrap();
                    c.send_pointer_button(
                        ptr_id,
                        13,
                        106,
                        opcodes::WL_POINTER_BUTTON_LEFT,
                        opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
                    )
                    .unwrap();
                    c.send_pointer_button(
                        ptr_id,
                        14,
                        108,
                        opcodes::WL_POINTER_BUTTON_LEFT,
                        opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
                    )
                    .unwrap();
                }
                bridge.step(t0 + Duration::from_millis(80)).unwrap();
                comp.lock().unwrap().pump_once().unwrap();
                let st = state.lock().unwrap();
                assert!(
                    st.toplevel_resizes.is_empty(),
                    "non-resizable CSD window must not start interactive resize"
                );
                assert!(
                    st.toplevel_maximizes.is_empty(),
                    "non-resizable CSD window must not maximize"
                );
            }

            // Mutter echoing the committed ZeroCopyScreenRecord content geometry
            // (640x480) on focus/activation MUST NOT shrink the window by 38px or
            // restart capture!
            let frames_before_echo = bridge.proxy().unwrap().attached_capture_frames(902);
            comp.lock()
                .unwrap()
                .send_toplevel_configure(resiz_tl, resiz_xdg, 640, 480, true)
                .unwrap();
            bridge.step(t0 + Duration::from_millis(100)).unwrap();
            assert_eq!(bridge.window(902).unwrap().kwin_rect.width, 640);
            assert_eq!(bridge.window(902).unwrap().kwin_rect.height, 480);
            assert!(
                bridge.proxy().unwrap().attached_capture_frames(902) >= frames_before_echo,
                "repeated Mutter configure echo must never drop capture or shrink by 38px"
            );

            // Resizable window STILL accepts compositor resizes normally!
            comp.lock()
                .unwrap()
                .send_toplevel_configure(resiz_tl, resiz_xdg, 800, 600, true)
                .unwrap();
            bridge.step(t0 + Duration::from_millis(120)).unwrap();
            assert_eq!(bridge.window(902).unwrap().kwin_rect.width, 800);
            assert_eq!(bridge.window(902).unwrap().kwin_rect.height, 600);
            assert!(
                (bridge.mac_backend().window(902).unwrap().quartz_rect.width - 800.0).abs() < 1.0
            );
            assert!(
                (bridge.mac_backend().window(902).unwrap().quartz_rect.height - 600.0).abs() < 1.0
            );
        }
    }

    #[test]
    fn newly_launched_staged_window_reemits_wm_activation_on_initial_configure_and_first_click_warps() {
        use crate::macos_ax::VirtualStageBounds;

        let (proxy, comp, state) = spawn_mock_proxy(true, true);
        let stage = VirtualStageBounds {
            display_id: 9040,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(stage);
        mac.set_frontmost_pid(Some(9700));
        mac.insert_window(NativeWindowInfo {
            cg_window_id: 940,
            host_pid: 9700,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari".into(),
            quartz_rect: MacRect::new(100.0, 100.0, 900.0, 650.0),
            on_screen: true,
            ..NativeWindowInfo::default()
        });
        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);

        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 900.0),
            WindowReconciler::default(),
            Some(proxy),
            mac,
            cap,
        );
        bridge.set_desktop_target("kwin");
        let t0 = Instant::now();

        let _ = bridge.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"watch_bundle","bundle_id":"com.apple.Safari"}"#),
            t0,
        );
        // Immediate activation emitted before map; drain it.
        assert_eq!(bridge.drain_wm_activations(), vec!["macos-com.apple.Safari"]);

        // Compositor completes initial xdg_surface.configure with activated=false:
        // bridge MUST re-emit WM activation once the proxy window is mapped!
        comp.lock().unwrap().pump_once().unwrap();
        bridge.step(t0 + Duration::from_millis(20)).unwrap();
        comp.lock().unwrap().pump_once().unwrap();
        assert_eq!(
            bridge.drain_wm_activations(),
            vec!["macos-com.apple.Safari"],
            "initial configure with activated=false must re-emit WM activation once mapped"
        );

        // Subsequent configure does NOT spam activation again.
        let (surf_id, xdg_id, tl_id, ptr_id) = {
            let st = state.lock().unwrap();
            (
                st.wl_surface_ids[0],
                st.xdg_surface_ids[0],
                st.xdg_toplevel_ids[0],
                st.pointer_ids[0],
            )
        };
        comp.lock()
            .unwrap()
            .send_toplevel_configure(tl_id, xdg_id, 900, 650, false)
            .unwrap();
        bridge.step(t0 + Duration::from_millis(40)).unwrap();
        assert!(bridge.drain_wm_activations().is_empty());

        // First click on the unfocused staged window through WindowBridge::step() MUST
        // both activate Safari AND warp the virtual-stage cursor on that very first click!
        bridge.mac_backend_mut().set_frontmost_pid(Some(5555));
        assert_eq!(bridge.proxy().unwrap().warp_count(), 0);
        {
            let c = comp.lock().unwrap();
            c.send_pointer_enter(ptr_id, 1, surf_id, 20.0, 16.0)
                .unwrap();
            c.send_pointer_button(
                ptr_id,
                2,
                100,
                opcodes::WL_POINTER_BUTTON_LEFT,
                opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
            )
            .unwrap();
        }
        bridge.step(t0 + Duration::from_millis(60)).unwrap();
        assert_eq!(
            bridge.proxy().unwrap().warp_count(),
            1,
            "first click through WindowBridge::step() must warp cursor synchronously before mouseDown"
        );
        assert_eq!(bridge.proxy().unwrap().focused_staged_window(), Some(940));
    }
}

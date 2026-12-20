#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Serve the guest system bus from the host. Separate connections let clients
//! address each service by its unique owner, including ObjectManager calls and
//! `NameOwnerChanged` disconnect tracking for `net.reactivated.Fprint` and
//! `org.freedesktop.GeoClue2`.
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use wc_hl_container::{
    hw_bluetooth as bt, hw_fingerprint as fp, hw_location as loc, hw_print as print,
    hw_sidecar as sidecar, hw_wifi as nm,
};
use wc_unix_ipc::{PollEntry, poll_fds};

fn frame(mut socket: &UnixStream) -> io::Result<Vec<u8>> {
    let mut header = [0; 16];
    socket.read_exact(&mut header)?;
    let word = match header[0] {
        b'l' => u32::from_le_bytes,
        b'B' => u32::from_be_bytes,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let body = word(
        header[4..8]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
    ) as usize;
    let fields = word(
        header[12..16]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
    ) as usize;
    let len = 16 + fields.next_multiple_of(8) + body;
    if len > 128 * 1024 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut raw = header.to_vec();
    raw.resize(len, 0);
    socket.read_exact(&mut raw[16..])?;
    Ok(raw)
}

fn auth_line(socket: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    for _ in 0..4096 {
        let mut b = [0];
        socket.read_exact(&mut b)?;
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn register_with_match(
    path: &Path,
    name: &str,
    match_rule: Option<&str>,
) -> io::Result<UnixStream> {
    let mut socket = UnixStream::connect(path)?;
    // Empty authorization identity selects the UID from SO_PEERCRED.
    // Hyper Linux maps a native peer to virtual root on the system bus.
    socket.write_all(b"\0AUTH EXTERNAL\r\n")?;
    let mut response = auth_line(&mut socket)?;
    if response.starts_with(b"DATA") {
        socket.write_all(b"DATA\r\n")?;
        response = auth_line(&mut socket)?;
    }
    if !response.starts_with(b"OK ") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    socket.write_all(b"BEGIN\r\n")?;
    let mut req_name_args = nm::DbusWriter::new_le();
    req_name_args.put_str(name);
    req_name_args.put_u32(4); // DO_NOT_QUEUE

    let mut calls: Vec<(u32, &str, Option<&str>, Vec<u8>)> = vec![
        (1, "Hello", None, vec![]),
        (2, "RequestName", Some("su"), req_name_args.finish()),
    ];
    if let Some(rule) = match_rule {
        let mut match_args = nm::DbusWriter::new_le();
        match_args.put_str(rule);
        calls.push((3, "AddMatch", Some("s"), match_args.finish()));
    }

    for (serial, member, signature, body) in calls {
        const BUS: &str = "org.freedesktop.DBus";
        let mut call = nm::DbusMessage::method_call(
            serial,
            "/org/freedesktop/DBus",
            BUS,
            member,
            signature,
            body,
        );
        call.sender = None;
        call.destination = Some(BUS.into());
        socket.write_all(&call.encode())?;
        loop {
            let reply = nm::DbusMessage::decode(&frame(&socket)?)?;
            if reply.reply_serial != Some(serial) {
                continue;
            }
            if reply.msg_type != nm::MSG_TYPE_METHOD_RETURN {
                return Err(io::Error::other(format!(
                    "{member} for {name}: {:?}",
                    reply.error_name
                )));
            }
            if member == "RequestName"
                && nm::DbusReader::new(&reply.body, reply.endian).get_u32()? != 1
            {
                return Err(io::Error::other(format!("{name} already owned")));
            }
            break;
        }
    }
    Ok(socket)
}

fn register(path: &Path, name: &str) -> io::Result<UnixStream> {
    register_with_match(path, name, None)
}

fn spawn_event_bridge<T: Send + 'static>(
    rx: mpsc::Receiver<T>,
    queue: Arc<Mutex<VecDeque<T>>>,
    mut wake_tx: UnixStream,
    name: &str,
) {
    let _ = thread::Builder::new().name(name.to_string()).spawn(move || {
        while let Ok(evt) = rx.recv() {
            queue.lock().unwrap_or_else(|e| e.into_inner()).push_back(evt);
            match wake_tx.write(&[1u8]) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
    });
}

fn drain_wake_pipe(mut wake_rx: &UnixStream) {
    let mut buf = [0u8; 64];
    loop {
        match wake_rx.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServiceSlot {
    Wifi,
    Bluetooth,
    Fingerprint,
    Location,
}

#[allow(clippy::too_many_arguments)]
fn serve<
    W: nm::WifiBackend,
    B: bt::BluetoothBackend,
    F: fp::FingerprintBackend,
    L: loc::LocationBackend,
>(
    wifi_sock: Option<UnixStream>,
    bt_sock: Option<UnixStream>,
    fp_sock: Option<UnixStream>,
    loc_sock: Option<UnixStream>,
    wifi: Arc<W>,
    bluetooth: Arc<B>,
    fingerprint: Arc<F>,
    location: Arc<L>,
) -> io::Result<()> {
    let (wake_rx, wake_tx_base) = UnixStream::pair()?;
    wake_rx.set_nonblocking(true)?;
    wake_tx_base.set_nonblocking(true)?;

    let wifi_events: Arc<Mutex<VecDeque<nm::WifiEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
    let bt_events: Arc<Mutex<VecDeque<bt::BtEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
    let fp_events: Arc<Mutex<VecDeque<fp::FingerprintEvent>>> =
        Arc::new(Mutex::new(VecDeque::new()));
    let loc_events: Arc<Mutex<VecDeque<loc::LocationEvent>>> =
        Arc::new(Mutex::new(VecDeque::new()));

    let mut active_sockets: Vec<(ServiceSlot, UnixStream)> = Vec::with_capacity(4);
    let mut network: Option<nm::NetworkManagerService<W>> = None;
    let mut bluez: Option<bt::BluezService<B>> = None;
    let mut fprintd: Option<fp::FprintdService<F>> = None;
    let mut geoclue: Option<loc::GeoClue2Service<L>> = None;

    let mut _wifi_guard = None;
    let mut _bt_guard = None;

    if let Some(sock) = wifi_sock {
        let init_nm = || nm::NetworkManagerService::new(wifi.clone());
        #[cfg(target_os = "macos")]
        let svc = objc2::rc::autoreleasepool(|_| init_nm());
        #[cfg(not(target_os = "macos"))]
        let svc = init_nm();
        network = Some(svc);

        let (wifi_tx, wifi_rx) = mpsc::channel();
        _wifi_guard = wifi.start_observing(wifi_tx).ok();
        spawn_event_bridge(
            wifi_rx,
            Arc::clone(&wifi_events),
            wake_tx_base.try_clone()?,
            "wc-wifi-ev-bridge",
        );
        active_sockets.push((ServiceSlot::Wifi, sock));
    }

    if let Some(sock) = bt_sock {
        let init_bt = || bt::BluezService::new(bluetooth.clone());
        #[cfg(target_os = "macos")]
        let svc = objc2::rc::autoreleasepool(|_| init_bt());
        #[cfg(not(target_os = "macos"))]
        let svc = init_bt();
        bluez = Some(svc);

        let (bt_tx, bt_rx) = mpsc::channel();
        _bt_guard = bluetooth.start_observing(bt_tx).ok();
        spawn_event_bridge(
            bt_rx,
            Arc::clone(&bt_events),
            wake_tx_base.try_clone()?,
            "wc-bt-ev-bridge",
        );
        active_sockets.push((ServiceSlot::Bluetooth, sock));
    }

    if let Some(sock) = fp_sock {
        let (fp_tx, fp_rx) = mpsc::channel();
        let init_fp = || fp::FprintdService::with_event_sender(fingerprint.clone(), fp_tx);
        #[cfg(target_os = "macos")]
        let svc = objc2::rc::autoreleasepool(|_| init_fp());
        #[cfg(not(target_os = "macos"))]
        let svc = init_fp();
        fprintd = Some(svc);

        spawn_event_bridge(
            fp_rx,
            Arc::clone(&fp_events),
            wake_tx_base.try_clone()?,
            "wc-fprint-ev-bridge",
        );
        active_sockets.push((ServiceSlot::Fingerprint, sock));
    }

    if let Some(sock) = loc_sock {
        let (loc_tx, loc_rx) = mpsc::channel();
        let init_loc = || loc::GeoClue2Service::with_event_sender(location.clone(), loc_tx);
        #[cfg(target_os = "macos")]
        let svc = objc2::rc::autoreleasepool(|_| init_loc());
        #[cfg(not(target_os = "macos"))]
        let svc = init_loc();
        geoclue = Some(svc);

        spawn_event_bridge(
            loc_rx,
            Arc::clone(&loc_events),
            wake_tx_base.try_clone()?,
            "wc-loc-ev-bridge",
        );
        active_sockets.push((ServiceSlot::Location, sock));
    }

    drop(wake_tx_base);

    if active_sockets.is_empty() {
        return Ok(());
    }

    let wake_idx = active_sockets.len();
    loop {
        let mut entries: Vec<PollEntry<'_>> = Vec::with_capacity(active_sockets.len() + 1);
        for (_, sock) in &active_sockets {
            entries.push(PollEntry::new(sock.as_fd(), libc::POLLIN));
        }
        entries.push(PollEntry::new(wake_rx.as_fd(), libc::POLLIN));

        poll_fds(&mut entries, -1)?;

        if entries[wake_idx].revents & libc::POLLIN != 0 {
            drain_wake_pipe(&wake_rx);

            if let Some(ref mut net_svc) = network
                && let Some((_, mut sock)) = active_sockets
                    .iter()
                    .find(|(slot, _)| *slot == ServiceSlot::Wifi)
                    .map(|(slot, s)| (*slot, s))
            {
                loop {
                    let next_wifi = wifi_events
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front();
                    let Some(evt) = next_wifi else {
                        break;
                    };
                    let emit_wifi = || net_svc.handle_backend_event(evt);
                    #[cfg(target_os = "macos")]
                    let signals = objc2::rc::autoreleasepool(|_| emit_wifi());
                    #[cfg(not(target_os = "macos"))]
                    let signals = emit_wifi();
                    for sig in signals {
                        sock.write_all(&sig.encode())?;
                    }
                }
            }

            if let Some(ref mut bt_svc) = bluez
                && let Some((_, mut sock)) = active_sockets
                    .iter()
                    .find(|(slot, _)| *slot == ServiceSlot::Bluetooth)
                    .map(|(slot, s)| (*slot, s))
            {
                loop {
                    let next_bt = bt_events
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front();
                    let Some(evt) = next_bt else {
                        break;
                    };
                    let emit_bt = || bt_svc.handle_backend_event(evt);
                    #[cfg(target_os = "macos")]
                    let signals = objc2::rc::autoreleasepool(|_| emit_bt());
                    #[cfg(not(target_os = "macos"))]
                    let signals = emit_bt();
                    for sig in signals {
                        sock.write_all(&sig.encode())?;
                    }
                }
            }

            if let Some(ref mut fp_svc) = fprintd
                && let Some((_, mut sock)) = active_sockets
                    .iter()
                    .find(|(slot, _)| *slot == ServiceSlot::Fingerprint)
                    .map(|(slot, s)| (*slot, s))
            {
                loop {
                    let next_fp = fp_events
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front();
                    let Some(evt) = next_fp else {
                        break;
                    };
                    let mut emit_fp = || fp_svc.handle_backend_event(evt);
                    #[cfg(target_os = "macos")]
                    let signals = objc2::rc::autoreleasepool(|_| emit_fp());
                    #[cfg(not(target_os = "macos"))]
                    let signals = emit_fp();
                    for sig in signals {
                        sock.write_all(&sig.encode())?;
                    }
                }
            }

            if let Some(ref mut loc_svc) = geoclue
                && let Some((_, mut sock)) = active_sockets
                    .iter()
                    .find(|(slot, _)| *slot == ServiceSlot::Location)
                    .map(|(slot, s)| (*slot, s))
            {
                loop {
                    let next_loc = loc_events
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front();
                    let Some(evt) = next_loc else {
                        break;
                    };
                    let emit_loc = || loc_svc.handle_backend_event(evt);
                    #[cfg(target_os = "macos")]
                    let signals = objc2::rc::autoreleasepool(|_| emit_loc());
                    #[cfg(not(target_os = "macos"))]
                    let signals = emit_loc();
                    for sig in signals {
                        sock.write_all(&sig.encode())?;
                    }
                }
            }
        }

        for (i, entry) in entries.iter().take(wake_idx).enumerate() {
            if entry.revents == 0 {
                continue;
            }
            if entry.revents & libc::POLLIN == 0 {
                return Ok(());
            }
            let (slot, mut socket) = (active_sockets[i].0, &active_sockets[i].1);
            let raw = match frame(socket) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    return Ok(());
                }
                result => result?,
            };
            let is_signal = raw[1] == nm::MSG_TYPE_SIGNAL;
            if raw[1] != nm::MSG_TYPE_METHOD_CALL
                && !(matches!(slot, ServiceSlot::Fingerprint | ServiceSlot::Location) && is_signal)
            {
                continue;
            }
            let mut dispatch = || match slot {
                ServiceSlot::Wifi => match network.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Bluetooth => match bluez.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Fingerprint => match fprintd.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Location => match geoclue.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
            };
            #[cfg(target_os = "macos")]
            let dispatch_res = objc2::rc::autoreleasepool(|_| dispatch());
            #[cfg(not(target_os = "macos"))]
            let dispatch_res = dispatch();
            let replies = match dispatch_res {
                Ok(replies) => replies,
                Err(err) => {
                    if is_signal {
                        Vec::new()
                    } else {
                        // Never drop a method call or terminate the system-bus hardware daemon on a
                        // malformed frame; synthesize an immediate D-Bus Error reply if expected.
                        nm::error_reply_for_raw_call(
                            &raw,
                            "org.freedesktop.DBus.Error.InvalidArgs",
                            &err.to_string(),
                        )
                        .into_iter()
                        .collect()
                    }
                }
            };
            for reply in replies {
                if raw[2] & 1 == 0 || reply[1] == nm::MSG_TYPE_SIGNAL {
                    socket.write_all(&reply)?;
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CliMode {
    Serve {
        system_bus: PathBuf,
        helper_socket: Option<PathBuf>,
        cups_socket: Option<PathBuf>,
    },
    PrintDialog {
        path: PathBuf,
    },
}

const USAGE: &str = "usage: wc-macos-hw-dbus --system-bus PATH [--hw-helper-socket PATH] [--cups-socket PATH]\n       wc-macos-hw-dbus --print-dialog PATH";

fn parse_args_from(args: &[std::ffi::OsString]) -> io::Result<CliMode> {
    let mut system_bus: Option<PathBuf> = None;
    let mut helper_socket: Option<PathBuf> = None;
    let mut cups_socket: Option<PathBuf> = None;
    let mut print_dialog: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--system-bus" && i + 1 < args.len() {
            system_bus = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--hw-helper-socket" && i + 1 < args.len() {
            helper_socket = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--cups-socket" && i + 1 < args.len() {
            cups_socket = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--print-dialog" && i + 1 < args.len() {
            print_dialog = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            return Err(io::Error::other(USAGE));
        }
    }
    if let Some(path) = print_dialog {
        if system_bus.is_some() || helper_socket.is_some() || cups_socket.is_some() {
            return Err(io::Error::other(USAGE));
        }
        return Ok(CliMode::PrintDialog { path });
    }
    let Some(system_bus) = system_bus else {
        return Err(io::Error::other(USAGE));
    };
    Ok(CliMode::Serve {
        system_bus,
        helper_socket,
        cups_socket,
    })
}

fn parse_args() -> io::Result<CliMode> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    parse_args_from(&args)
}

fn main() -> io::Result<()> {
    let (bus_path, helper_override, cups_socket) = match parse_args()? {
        CliMode::PrintDialog { path } => {
            #[cfg(target_os = "macos")]
            {
                return print::run_macos_print_dialog(&path);
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "wc-macos-hw-dbus: --print-dialog is only supported on macOS",
                ));
            }
        }
        CliMode::Serve {
            system_bus,
            helper_socket,
            cups_socket,
        } => (system_bus, helper_socket, cups_socket),
    };
    // Background jobs can inherit SIG_IGN for SIGINT. Both default actions
    // terminate immediately and close the bus connections even mid-request.
    // SAFETY: restore standard dispositions before starting framework work.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
    }

    let _print_server = if let Some(cups_path) = cups_socket {
        let spool_dir = cups_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/tmp"))
            .join("print-jobs");
        let backend = Arc::new(print::SpoolAndMacOsPrintBackend::new(spool_dir));
        match print::PrintBridgeServer::start(cups_path.clone(), backend) {
            Ok(srv) => Some(srv),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to bind CUPS print bridge at {}: {err}",
                    cups_path.display()
                );
                None
            }
        }
    } else {
        None
    };
    let path = bus_path.as_path();
    let helper_sock =
        helper_override.unwrap_or_else(|| sidecar::default_socket_path_for_bus(path));
    let sidecar_client = Arc::new(sidecar::HwSidecarClient::with_auto_launch(
        helper_sock,
        cfg!(target_os = "macos"),
    ));

    #[cfg(target_os = "macos")]
    let (wifi_base, bt_base, fingerprint, loc_base) = (
        Arc::new(
            nm::macos::MacOsWifiBackend::new().map_err(|e| io::Error::other(format!("{e:?}")))?,
        ),
        Arc::new(
            bt::macos::MacOsBluetoothBackend::new()
                .map_err(|e| io::Error::other(format!("{e:?}")))?,
        ),
        Arc::new(fp::macos::MacOsFingerprintBackend::new()),
        Arc::new(loc::macos::MacOsLocationBackend::new()),
    );
    #[cfg(not(target_os = "macos"))]
    let (wifi_base, bt_base, fingerprint, loc_base) = (
        Arc::new(nm::MockWifiBackend::with_sample_environment()),
        Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
        Arc::new(fp::MockFingerprintBackend::new_touch_id()),
        Arc::new(loc::MockLocationBackend::with_sample_fix()),
    );

    let wifi = Arc::new(sidecar::SidecarWifiBackend::new(
        wifi_base,
        Arc::clone(&sidecar_client),
    ));
    let bluetooth = Arc::new(sidecar::SidecarBluetoothBackend::new(
        bt_base,
        Arc::clone(&sidecar_client),
    ));
    let location = Arc::new(sidecar::SidecarLocationBackend::new(
        loc_base,
        sidecar_client,
    ));

    let wifi_sock = match register(path, nm::NM_SERVICE) {
        Ok(s) => Some(s),
        Err(err) => {
            eprintln!(
                "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                nm::NM_SERVICE
            );
            None
        }
    };
    let bt_sock = match register(path, bt::BLUEZ_SERVICE) {
        Ok(s) => Some(s),
        Err(err) => {
            eprintln!(
                "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                bt::BLUEZ_SERVICE
            );
            None
        }
    };
    let fp_sock = match register_with_match(
        path,
        fp::FPRINT_SERVICE,
        Some(fp::DBUS_NAME_OWNER_CHANGED_MATCH),
    ) {
        Ok(s) => Some(s),
        Err(err) => {
            eprintln!(
                "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                fp::FPRINT_SERVICE
            );
            None
        }
    };
    let loc_sock = match register_with_match(
        path,
        loc::GEOCLUE_SERVICE,
        Some(loc::DBUS_NAME_OWNER_CHANGED_MATCH),
    ) {
        Ok(s) => Some(s),
        Err(err) => {
            eprintln!(
                "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                loc::GEOCLUE_SERVICE
            );
            None
        }
    };

    if wifi_sock.is_none() && bt_sock.is_none() && fp_sock.is_none() && loc_sock.is_none() {
        return Err(io::Error::other(
            "wc-macos-hw-dbus: failed to acquire any system D-Bus name",
        ));
    }

    println!("ready");
    serve(
        wifi_sock,
        bt_sock,
        fp_sock,
        loc_sock,
        wifi,
        bluetooth,
        fingerprint,
        location,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};

    fn fp_call(
        serial: u32,
        sender: &str,
        path: &str,
        iface: &str,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> fp::DbusMessage {
        fp::DbusMessage {
            endian: fp::DbusEndian::Little,
            msg_type: fp::MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(iface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(fp::FPRINT_SERVICE.to_string()),
            sender: Some(sender.to_string()),
            signature: signature.map(str::to_string),
            body,
        }
    }

    fn loc_call(
        serial: u32,
        sender: &str,
        path: &str,
        iface: &str,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> loc::DbusMessage {
        loc::DbusMessage {
            endian: loc::DbusEndian::Little,
            msg_type: loc::MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(iface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(loc::GEOCLUE_SERVICE.to_string()),
            sender: Some(sender.to_string()),
            signature: signature.map(str::to_string),
            body,
        }
    }

    #[test]
    fn all_four_services_sleep_between_requests_and_exit_on_disconnect() -> io::Result<()> {
        let (mut client, network) = UnixStream::pair()?;
        let (mut blue, bluetooth) = UnixStream::pair()?;
        let (mut fprint_client, fprint_server) = UnixStream::pair()?;
        let (mut loc_client, loc_server) = UnixStream::pair()?;
        for socket in [&client, &blue, &fprint_client, &loc_client] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        #[cfg(target_os = "linux")]
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            #[cfg(target_os = "linux")]
            tx.send(std::fs::canonicalize("/proc/thread-self/status")?)
                .unwrap();
            serve(
                Some(network),
                Some(bluetooth),
                Some(fprint_server),
                Some(loc_server),
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
            )
        });
        for (path, iface, member, expected) in [
            (
                nm::NM_PATH,
                nm::NM_IFACE,
                "GetDevices",
                nm::NM_WIFI_DEVICE_PATH,
            ),
            (
                nm::NM_WIFI_DEVICE_PATH,
                nm::NM_WIRELESS_IFACE,
                "GetAllAccessPoints",
                "/org/freedesktop/NetworkManager/AccessPoint/1",
            ),
        ] {
            let call = nm::DbusMessage::method_call(7, path, iface, member, None, vec![]);
            client.write_all(&call.encode())?;
            let reply = nm::DbusMessage::decode(&frame(&client)?)?;
            assert_eq!(reply.reply_serial, Some(7));
            assert_eq!(reply.signature.as_deref(), Some("ao"));
            let paths =
                nm::DbusReader::new(&reply.body, reply.endian).read_array(4, |r| r.get_str())?;
            assert!(paths.iter().any(|p| p == expected));
        }
        let call = bt::DbusMessage::method_call(
            8,
            "/",
            bt::DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            vec![],
        );
        blue.write_all(&call.encode())?;
        let reply = bt::DbusMessage::decode(&frame(&blue)?)?;
        assert_eq!(reply.reply_serial, Some(8));
        assert_eq!(reply.signature.as_deref(), Some("a{oa{sa{sv}}}"));
        for value in [
            bt::BLUEZ_MANAGER_PATH,
            bt::BLUEZ_AGENT_MANAGER_IFACE,
            bt::BLUEZ_PROFILE_MANAGER_IFACE,
            bt::BLUEZ_ADAPTER_PATH,
            bt::BLUEZ_ADAPTER_IFACE,
            bt::BLUEZ_DEVICE_IFACE,
            "AirPods Pro",
            "Magic Mouse",
        ] {
            assert!(
                reply
                    .body
                    .windows(value.len())
                    .any(|bytes| bytes == value.as_bytes())
            );
        }

        // Exercise net.reactivated.Fprint alongside NM and BlueZ.
        let fp_get_devs = fp_call(
            9,
            ":1.99",
            fp::FPRINT_MANAGER_PATH,
            fp::FPRINT_MANAGER_IFACE,
            "GetDevices",
            None,
            vec![],
        );
        fprint_client.write_all(&fp_get_devs.encode())?;
        let fp_reply = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(fp_reply.reply_serial, Some(9));
        assert_eq!(fp_reply.signature.as_deref(), Some("ao"));
        let fp_paths =
            fp::DbusReader::new(&fp_reply.body, fp_reply.endian).read_array(4, |r| r.get_str())?;
        assert_eq!(fp_paths, vec![fp::FPRINT_DEVICE_PATH.to_string()]);

        // Exercise org.freedesktop.GeoClue2 alongside NM, BlueZ, and Fprintd.
        let gc_get_client = loc_call(
            10,
            ":1.99",
            loc::GEOCLUE_MANAGER_PATH,
            loc::GEOCLUE_MANAGER_IFACE,
            "GetClient",
            None,
            vec![],
        );
        loc_client.write_all(&gc_get_client.encode())?;
        let gc_reply = loc::DbusMessage::decode(&frame(&loc_client)?)?;
        assert_eq!(gc_reply.reply_serial, Some(10));
        let gc_client_path = loc::DbusReader::new(&gc_reply.body, gc_reply.endian).get_str()?;
        assert_eq!(gc_client_path, "/org/freedesktop/GeoClue2/Client/1");

        #[cfg(target_os = "linux")]
        {
            // An idle poll timeout would cause another voluntary context switch.
            let status = rx.recv().unwrap();
            let switches = || {
                std::fs::read_to_string(&status)
                    .unwrap()
                    .lines()
                    .find(|line| line.starts_with("voluntary_ctxt_switches:"))
                    .unwrap()
                    .to_owned()
            };
            thread::sleep(Duration::from_millis(20));
            let before = switches();
            thread::sleep(Duration::from_millis(250));
            assert_eq!(switches(), before);
        }
        drop(blue);
        worker.join().unwrap()
    }

    #[test]
    fn async_backend_events_wake_serve_and_emit_dbus_signals() -> io::Result<()> {
        let (client, network) = UnixStream::pair()?;
        let (blue, bluetooth) = UnixStream::pair()?;
        let (mut fprint_client, fprint_server) = UnixStream::pair()?;
        let (mut loc_client, loc_server) = UnixStream::pair()?;
        for socket in [&client, &blue, &fprint_client, &loc_client] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        let wifi_backend = Arc::new(nm::MockWifiBackend::with_sample_environment());
        let bt_backend = Arc::new(bt::MockBluetoothBackend::with_sample_devices());
        let fp_backend = Arc::new(fp::MockFingerprintBackend::new_touch_id());
        let loc_backend = Arc::new(loc::MockLocationBackend::new());
        let wifi_bg = Arc::clone(&wifi_backend);
        let bt_bg = Arc::clone(&bt_backend);
        let fp_bg = Arc::clone(&fp_backend);
        let loc_bg = Arc::clone(&loc_backend);
        let worker = thread::spawn(move || {
            serve(
                Some(network),
                Some(bluetooth),
                Some(fprint_server),
                Some(loc_server),
                wifi_bg,
                bt_bg,
                fp_bg,
                loc_bg,
            )
        });

        // Allow serve() to register observers before injecting events.
        thread::sleep(Duration::from_millis(30));

        // Async BT battery change should immediately emit PropertiesChanged on the BlueZ socket.
        bt_backend.inject_battery_update("AA:BB:CC:DD:EE:01", Some(77));
        let sig = bt::DbusMessage::decode(&frame(&blue)?)?;
        assert_eq!(sig.msg_type, bt::MSG_TYPE_SIGNAL);
        assert_eq!(sig.member.as_deref(), Some("PropertiesChanged"));

        // Async Wi-Fi connectivity change should immediately emit PropertiesChanged on the NM socket.
        wifi_backend.inject_connectivity(nm::NetworkConnectivity::Full, true, false);
        let nm_sig = nm::DbusMessage::decode(&frame(&client)?)?;
        assert_eq!(nm_sig.msg_type, nm::MSG_TYPE_SIGNAL);

        // Claim + VerifyStart on fprintd, then complete asynchronously and verify VerifyStatus signal.
        let mut user_w = fp::DbusWriter::new_le();
        user_w.put_str("sirati");
        fprint_client.write_all(
            &fp_call(
                10,
                ":1.77",
                fp::FPRINT_DEVICE_PATH,
                fp::FPRINT_DEVICE_IFACE,
                "Claim",
                Some("s"),
                user_w.finish(),
            )
            .encode(),
        )?;
        let claim_reply = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(claim_reply.msg_type, fp::MSG_TYPE_METHOD_RETURN);

        let mut finger_w = fp::DbusWriter::new_le();
        finger_w.put_str("any");
        fprint_client.write_all(
            &fp_call(
                11,
                ":1.77",
                fp::FPRINT_DEVICE_PATH,
                fp::FPRINT_DEVICE_IFACE,
                "VerifyStart",
                Some("s"),
                finger_w.finish(),
            )
            .encode(),
        )?;
        let start_reply = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(start_reply.msg_type, fp::MSG_TYPE_METHOD_RETURN);
        let selected_sig = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(selected_sig.member.as_deref(), Some("VerifyFingerSelected"));
        let needed_sig = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(needed_sig.member.as_deref(), Some("PropertiesChanged"));

        assert!(fp_backend.complete_next(fp::VerifyOutcome::Match));
        let status_sig = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(status_sig.msg_type, fp::MSG_TYPE_SIGNAL);
        assert_eq!(status_sig.member.as_deref(), Some("VerifyStatus"));
        let mut r = fp::DbusReader::new(&status_sig.body, status_sig.endian);
        assert_eq!(r.get_str()?, "verify-match");
        assert!(r.get_bool()?);
        let done_props = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(done_props.member.as_deref(), Some("PropertiesChanged"));

        // Start a second verification and deliver NameOwnerChanged signal to verify disconnect cleanup.
        let mut finger_w2 = fp::DbusWriter::new_le();
        finger_w2.put_str("any");
        fprint_client.write_all(
            &fp_call(
                12,
                ":1.77",
                fp::FPRINT_DEVICE_PATH,
                fp::FPRINT_DEVICE_IFACE,
                "VerifyStart",
                Some("s"),
                finger_w2.finish(),
            )
            .encode(),
        )?;
        let _ = frame(&fprint_client)?; // MethodReturn
        let _ = frame(&fprint_client)?; // VerifyFingerSelected
        let _ = frame(&fprint_client)?; // PropertiesChanged(true)

        let mut noc_w = fp::DbusWriter::new_le();
        noc_w.put_str(":1.77");
        noc_w.put_str(":1.77");
        noc_w.put_str("");
        let noc_sig = fp::DbusMessage {
            endian: fp::DbusEndian::Little,
            msg_type: fp::MSG_TYPE_SIGNAL,
            flags: 0,
            serial: 99,
            path: Some("/org/freedesktop/DBus".to_string()),
            interface: Some(fp::DBUS_IFACE.to_string()),
            member: Some("NameOwnerChanged".to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: Some(fp::DBUS_IFACE.to_string()),
            signature: Some("sss".to_string()),
            body: noc_w.finish(),
        };
        fprint_client.write_all(&noc_sig.encode())?;
        let cancel_props = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(cancel_props.member.as_deref(), Some("PropertiesChanged"));
        assert_eq!(fp_backend.cancel_count(), 1);

        // Exercise GeoClue2 Start -> async FixUpdated wake -> NameOwnerChanged auto-stop.
        loc_client.write_all(
            &loc_call(
                20,
                ":1.88",
                loc::GEOCLUE_MANAGER_PATH,
                loc::GEOCLUE_MANAGER_IFACE,
                "GetClient",
                None,
                vec![],
            )
            .encode(),
        )?;
        let c_rep = loc::DbusMessage::decode(&frame(&loc_client)?)?;
        let c_path = loc::DbusReader::new(&c_rep.body, c_rep.endian).get_str()?;
        loc_client.write_all(
            &loc_call(
                21,
                ":1.88",
                &c_path,
                loc::GEOCLUE_CLIENT_IFACE,
                "Start",
                None,
                vec![],
            )
            .encode(),
        )?;
        let _ = frame(&loc_client)?; // MethodReturn
        let _ = frame(&loc_client)?; // Client PropertiesChanged(Active=true)
        let _ = frame(&loc_client)?; // Manager PropertiesChanged(InUse=true)
        assert!(loc_backend.is_updating());

        loc_backend.inject_fix(loc::LocationFix {
            latitude: 51.5074,
            longitude: -0.1278,
            accuracy_m: 10.0,
            altitude_m: 11.0,
            speed_mps: 0.0,
            heading_deg: -1.0,
            description: "London".to_string(),
            timestamp_sec: 1_700_003_000,
            timestamp_usec: 0,
        });
        let _ = frame(&loc_client)?; // Client PropertiesChanged(Location)
        let loc_upd = loc::DbusMessage::decode(&frame(&loc_client)?)?;
        assert_eq!(loc_upd.msg_type, loc::MSG_TYPE_SIGNAL);
        assert_eq!(loc_upd.member.as_deref(), Some("LocationUpdated"));

        let mut loc_noc_w = loc::DbusWriter::new_le();
        loc_noc_w.put_str(":1.88");
        loc_noc_w.put_str(":1.88");
        loc_noc_w.put_str("");
        let loc_noc_sig = loc::DbusMessage {
            endian: loc::DbusEndian::Little,
            msg_type: loc::MSG_TYPE_SIGNAL,
            flags: 0,
            serial: 101,
            path: Some("/org/freedesktop/DBus".to_string()),
            interface: Some(loc::DBUS_IFACE.to_string()),
            member: Some("NameOwnerChanged".to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: Some(loc::DBUS_IFACE.to_string()),
            signature: Some("sss".to_string()),
            body: loc_noc_w.finish(),
        };
        loc_client.write_all(&loc_noc_sig.encode())?;
        let in_use_off = loc::DbusMessage::decode(&frame(&loc_client)?)?;
        assert_eq!(in_use_off.member.as_deref(), Some("PropertiesChanged"));
        assert!(!loc_backend.is_updating());

        drop(blue);
        worker.join().unwrap()
    }

    #[test]
    fn degraded_mode_continues_serving_remaining_services() -> io::Result<()> {
        let (mut client, network) = UnixStream::pair()?;
        let (blue, bluetooth) = UnixStream::pair()?;
        for socket in [&client, &blue] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        // fprintd and geoclue sockets omitted (simulating failed name acquisition).
        let worker = thread::spawn(move || {
            serve(
                Some(network),
                Some(bluetooth),
                None,
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
            )
        });
        let ping = nm::DbusMessage::method_call(
            1,
            nm::NM_PATH,
            nm::DBUS_PEER_IFACE,
            "Ping",
            None,
            vec![],
        );
        client.write_all(&ping.encode())?;
        let reply = nm::DbusMessage::decode(&frame(&client)?)?;
        assert_eq!(reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        drop(blue);
        worker.join().unwrap()
    }

    #[test]
    fn malformed_method_call_replies_with_error_without_killing_serve() -> io::Result<()> {
        let (mut client, network) = UnixStream::pair()?;
        let (blue, bluetooth) = UnixStream::pair()?;
        let (fprint_client, fprint_server) = UnixStream::pair()?;
        for socket in [&client, &blue, &fprint_client] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        let worker = thread::spawn(move || {
            serve(
                Some(network),
                Some(bluetooth),
                Some(fprint_server),
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
            )
        });

        // Build a framed MethodCall with an unsupported header field signature so decode() fails
        // while frame() succeeds, verifying serve() returns an Error reply and stays alive.
        let mut bad_fields = nm::DbusWriter::new_le();
        bad_fields.put_u8(99); // unknown header field code
        bad_fields.put_sig("(yy)"); // unsupported tuple signature for DbusReader::get_typed
        bad_fields.put_u8(1);
        bad_fields.put_u8(2);
        let fields_bytes = bad_fields.finish();
        let padded_fields_len = fields_bytes.len().next_multiple_of(8);
        let mut bad_raw = Vec::new();
        bad_raw.extend_from_slice(&[b'l', nm::MSG_TYPE_METHOD_CALL, 0, 1]);
        bad_raw.extend_from_slice(&0u32.to_le_bytes()); // body len = 0
        bad_raw.extend_from_slice(&42u32.to_le_bytes()); // serial = 42
        bad_raw.extend_from_slice(&(fields_bytes.len() as u32).to_le_bytes());
        bad_raw.extend_from_slice(&fields_bytes);
        bad_raw.resize(16 + padded_fields_len, 0);

        client.write_all(&bad_raw)?;
        let err_reply = nm::DbusMessage::decode(&frame(&client)?)?;
        assert_eq!(err_reply.msg_type, nm::MSG_TYPE_ERROR);
        assert_eq!(err_reply.reply_serial, Some(42));
        assert_eq!(
            err_reply.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.InvalidArgs")
        );

        // Verify serve() is still alive and serves subsequent normal calls cleanly.
        let ping = nm::DbusMessage::method_call(
            43,
            nm::NM_PATH,
            nm::DBUS_PEER_IFACE,
            "Ping",
            None,
            vec![],
        );
        client.write_all(&ping.encode())?;
        let ok_reply = nm::DbusMessage::decode(&frame(&client)?)?;
        assert_eq!(ok_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(ok_reply.reply_serial, Some(43));

        drop(blue);
        worker.join().unwrap()
    }

    #[test]
    fn parse_args_supports_cups_socket_and_print_dialog() {
        use std::ffi::OsString;
        let to_os = |s: &[&str]| s.iter().map(OsString::from).collect::<Vec<_>>();

        assert_eq!(
            parse_args_from(&to_os(&[
                "--system-bus",
                "/run/dbus/system_bus_socket",
                "--cups-socket",
                "/run/cups/cups.sock",
            ]))
            .unwrap(),
            CliMode::Serve {
                system_bus: PathBuf::from("/run/dbus/system_bus_socket"),
                helper_socket: None,
                cups_socket: Some(PathBuf::from("/run/cups/cups.sock")),
            }
        );

        assert_eq!(
            parse_args_from(&to_os(&["--print-dialog", "/tmp/job-1.pdf"])).unwrap(),
            CliMode::PrintDialog {
                path: PathBuf::from("/tmp/job-1.pdf"),
            }
        );

        assert!(
            parse_args_from(&to_os(&[
                "--print-dialog",
                "/tmp/job-1.pdf",
                "--system-bus",
                "/run/dbus/system_bus_socket",
            ]))
            .is_err()
        );
    }
}

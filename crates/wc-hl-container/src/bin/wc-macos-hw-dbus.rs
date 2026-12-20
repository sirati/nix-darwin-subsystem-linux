#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Serve the guest system bus from the host. Separate connections let clients
//! address either service by its unique owner, including ObjectManager calls.
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use wc_hl_container::{hw_bluetooth as bt, hw_wifi as nm};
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

fn register(path: &Path, name: &str) -> io::Result<UnixStream> {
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
    let mut args = nm::DbusWriter::new_le();
    args.put_str(name);
    args.put_u32(4); // DO_NOT_QUEUE
    for (serial, member, signature, body) in [
        (1, "Hello", None, vec![]),
        (2, "RequestName", Some("su"), args.finish()),
    ] {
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

fn serve<W: nm::WifiBackend, B: bt::BluetoothBackend>(
    sockets: [UnixStream; 2],
    wifi: Arc<W>,
    bluetooth: Arc<B>,
) -> io::Result<()> {
    let init_services = || {
        (
            nm::NetworkManagerService::new(wifi.clone()),
            bt::BluezService::new(bluetooth.clone()),
        )
    };
    #[cfg(target_os = "macos")]
    let (mut network, mut bluez) = objc2::rc::autoreleasepool(|_| init_services());
    #[cfg(not(target_os = "macos"))]
    let (mut network, mut bluez) = init_services();

    let (wake_rx, wake_tx_wifi) = UnixStream::pair()?;
    wake_rx.set_nonblocking(true)?;
    wake_tx_wifi.set_nonblocking(true)?;
    let wake_tx_bt = wake_tx_wifi.try_clone()?;

    let wifi_events: Arc<Mutex<VecDeque<nm::WifiEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
    let bt_events: Arc<Mutex<VecDeque<bt::BtEvent>>> = Arc::new(Mutex::new(VecDeque::new()));

    let (wifi_tx, wifi_rx) = mpsc::channel();
    let _wifi_guard = wifi.start_observing(wifi_tx).ok();
    spawn_event_bridge(
        wifi_rx,
        Arc::clone(&wifi_events),
        wake_tx_wifi,
        "wc-wifi-ev-bridge",
    );

    let (bt_tx, bt_rx) = mpsc::channel();
    let _bt_guard = bluetooth.start_observing(bt_tx).ok();
    spawn_event_bridge(
        bt_rx,
        Arc::clone(&bt_events),
        wake_tx_bt,
        "wc-bt-ev-bridge",
    );

    let mut entries = [
        PollEntry::new(sockets[0].as_fd(), libc::POLLIN),
        PollEntry::new(sockets[1].as_fd(), libc::POLLIN),
        PollEntry::new(wake_rx.as_fd(), libc::POLLIN),
    ];
    loop {
        poll_fds(&mut entries, -1)?;

        if entries[2].revents & libc::POLLIN != 0 {
            drain_wake_pipe(&wake_rx);
            loop {
                let next_wifi = wifi_events
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pop_front();
                let Some(evt) = next_wifi else {
                    break;
                };
                let emit_wifi = || network.handle_backend_event(evt);
                #[cfg(target_os = "macos")]
                let signals = objc2::rc::autoreleasepool(|_| emit_wifi());
                #[cfg(not(target_os = "macos"))]
                let signals = emit_wifi();
                let mut sock = &sockets[0];
                for sig in signals {
                    sock.write_all(&sig.encode())?;
                }
            }
            loop {
                let next_bt = bt_events
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pop_front();
                let Some(evt) = next_bt else {
                    break;
                };
                let emit_bt = || bluez.handle_backend_event(evt);
                #[cfg(target_os = "macos")]
                let signals = objc2::rc::autoreleasepool(|_| emit_bt());
                #[cfg(not(target_os = "macos"))]
                let signals = emit_bt();
                let mut sock = &sockets[1];
                for sig in signals {
                    sock.write_all(&sig.encode())?;
                }
            }
        }

        for (i, entry) in entries.iter().take(2).enumerate() {
            if entry.revents == 0 {
                continue;
            }
            if entry.revents & libc::POLLIN == 0 {
                return Ok(());
            }
            let mut socket = &sockets[i];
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
            if raw[1] != nm::MSG_TYPE_METHOD_CALL {
                continue;
            }
            let mut dispatch = || {
                if i == 0 {
                    network.handle_raw(&raw)
                } else {
                    bluez.handle_raw(&raw)
                }
            };
            #[cfg(target_os = "macos")]
            let dispatch_res = objc2::rc::autoreleasepool(|_| dispatch());
            #[cfg(not(target_os = "macos"))]
            let dispatch_res = dispatch();
            let replies = match dispatch_res {
                Ok(replies) => replies,
                Err(err) => {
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
            };
            for reply in replies {
                if raw[2] & 1 == 0 || reply[1] == nm::MSG_TYPE_SIGNAL {
                    socket.write_all(&reply)?;
                }
            }
        }
    }
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 || args[0] != "--system-bus" {
        return Err(io::Error::other(
            "usage: wc-macos-hw-dbus --system-bus PATH",
        ));
    }
    // Background jobs can inherit SIG_IGN for SIGINT. Both default actions
    // terminate immediately and close the bus connections even mid-request.
    // SAFETY: restore standard dispositions before starting framework work.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
    }
    let path = Path::new(&args[1]);
    #[cfg(target_os = "macos")]
    let (wifi, bluetooth) = (
        nm::macos::MacOsWifiBackend::new().map_err(|e| io::Error::other(format!("{e:?}")))?,
        bt::macos::MacOsBluetoothBackend::new().map_err(|e| io::Error::other(format!("{e:?}")))?,
    );
    #[cfg(not(target_os = "macos"))]
    let (wifi, bluetooth) = (
        nm::MockWifiBackend::with_sample_environment(),
        bt::MockBluetoothBackend::with_sample_devices(),
    );
    let sockets = [
        register(path, nm::NM_SERVICE)?,
        register(path, bt::BLUEZ_SERVICE)?,
    ];
    println!("ready");
    serve(sockets, Arc::new(wifi), Arc::new(bluetooth))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};

    #[test]
    fn both_services_sleep_between_requests_and_exit_on_disconnect() -> io::Result<()> {
        let (mut client, network) = UnixStream::pair()?;
        let (mut blue, bluetooth) = UnixStream::pair()?;
        for socket in [&client, &blue] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        #[cfg(target_os = "linux")]
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            #[cfg(target_os = "linux")]
            tx.send(std::fs::canonicalize("/proc/thread-self/status")?)
                .unwrap();
            serve(
                [network, bluetooth],
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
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
        for socket in [&client, &blue] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        let wifi_backend = Arc::new(nm::MockWifiBackend::with_sample_environment());
        let bt_backend = Arc::new(bt::MockBluetoothBackend::with_sample_devices());
        let wifi_bg = Arc::clone(&wifi_backend);
        let bt_bg = Arc::clone(&bt_backend);
        let worker = thread::spawn(move || serve([network, bluetooth], wifi_bg, bt_bg));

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

        drop(blue);
        worker.join().unwrap()
    }

    #[test]
    fn malformed_method_call_replies_with_error_without_killing_serve() -> io::Result<()> {
        let (mut client, network) = UnixStream::pair()?;
        let (blue, bluetooth) = UnixStream::pair()?;
        for socket in [&client, &blue] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        let worker = thread::spawn(move || {
            serve(
                [network, bluetooth],
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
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
}

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Serve the guest system bus from the host. Separate connections let clients
//! address either service by its unique owner, including ObjectManager calls.
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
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

fn serve<W: nm::WifiBackend, B: bt::BluetoothBackend>(
    sockets: [UnixStream; 2],
    wifi: Arc<W>,
    bluetooth: Arc<B>,
) -> io::Result<()> {
    let mut network = None;
    let mut bluez = None;
    let mut entries = sockets
        .each_ref()
        .map(|s| PollEntry::new(s.as_fd(), libc::POLLIN));
    loop {
        poll_fds(&mut entries, -1)?;
        for (i, entry) in entries.iter().enumerate() {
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
                    network
                        .get_or_insert_with(|| nm::NetworkManagerService::new(wifi.clone()))
                        .handle_raw(&raw)
                } else {
                    bluez
                        .get_or_insert_with(|| bt::BluezService::new(bluetooth.clone()))
                        .handle_raw(&raw)
                }
            };
            #[cfg(target_os = "macos")]
            let replies = objc2::rc::autoreleasepool(|_| dispatch())?;
            #[cfg(not(target_os = "macos"))]
            let replies = dispatch()?;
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
}

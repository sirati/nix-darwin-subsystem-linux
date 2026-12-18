//! The manager owns the pathname. The sandboxed broker only sees its inherited
//! stream. One request per connection avoids interleaving across fork/exec.
use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use wc_unix_ipc::{recv_with_fds, send_with_fds, verify_same_uid};

pub struct Network {
    path: PathBuf,
    child: Child,
}
impl Drop for Network {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn body(header: &[u8; 24], mut stream: &UnixStream) -> io::Result<Vec<u8>> {
    let len = u32::from_le_bytes(
        header[12..16]
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?,
    ) as usize;
    if &header[..4] != b"WCN1" || len > 65535 - 24 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn relay(mut client: UnixStream, mut ctl: &UnixStream) -> io::Result<()> {
    verify_same_uid(client.as_fd())?;
    let limit = Some(Duration::from_millis(650));
    client.set_read_timeout(limit)?;
    client.set_write_timeout(limit)?;
    let mut header = [0; 24];
    client.read_exact(&mut header)?;
    if header[6..8] != [0, 0] {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let data = body(&header, &client)?;
    // A partial exchange loses framing on the shared stream. Never give a
    // late reply (possibly with a descriptor) to the next client.
    let exchange = (|| -> io::Result<_> {
        ctl.write_all(&header)?;
        ctl.write_all(&data)?;
        let mut reply = [0; 24];
        let (n, files) = recv_with_fds(ctl.as_fd(), &mut reply, 1)?;
        ctl.read_exact(&mut reply[n..])?;
        let data = body(&reply, ctl)?;
        if header[..6] != reply[..6] || header[8..12] != reply[8..12] || header[16..] != reply[16..]
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((reply, data, files))
    })();
    let (reply, data, files) = exchange.inspect_err(|_| {
        let _ = ctl.shutdown(std::net::Shutdown::Both);
    })?;
    let fds: Vec<_> = files.iter().map(AsFd::as_fd).collect();
    let n = send_with_fds(client.as_fd(), &reply, &fds)?;
    client.write_all(&reply[n..])?;
    client.write_all(&data)
}

// Probe the inherited stream before advertising manager readiness. Successful
// worker spawn and sandbox setup both precede the broker's first response.
fn probe(mut socket: &UnixStream) -> io::Result<()> {
    // The coordinator starts one sandboxed worker per host interface serially.
    // Their aggregate cold start can exceed the normal single-RPC timeout.
    let limit = Some(Duration::from_secs(5));
    socket.set_read_timeout(limit)?;
    socket.set_write_timeout(limit)?;
    let mut header = [0; 24];
    header[..4].copy_from_slice(b"WCN1");
    header[4] = 4; // OP_NET_VFS_READ
    let path = b"/proc/net/dev";
    header[12..16].copy_from_slice(&(path.len() as u32).to_le_bytes());
    socket.write_all(&header)?;
    socket.write_all(path)?;
    socket.read_exact(&mut header)?;
    if header[4..8] != [4, 0, 0, 0] || body(&header, socket)?.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let limit = Some(Duration::from_millis(650));
    socket.set_read_timeout(limit)?;
    socket.set_write_timeout(limit)
}

pub fn start(manager: &Path) -> io::Result<Option<Network>> {
    let system = std::env::var("HL_SYSTEM_VIEW").as_deref() == Ok("1");
    if system && std::env::var("HL_VIRTUAL_ROOT").as_deref() == Ok("1") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = match std::env::var_os("WC_NET_BROKER_SOCK").filter(|p| !p.is_empty()) {
        Some(p) => PathBuf::from(p),
        None if system => {
            let mut p = manager.as_os_str().to_owned();
            p.push(".net");
            p.into()
        }
        None => return Ok(None),
    };
    if path == manager || !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if let Ok(stream) = UnixStream::connect(&path) {
        verify_same_uid(stream.as_fd())?;
        probe(&stream)?;
        return Ok(None);
    }
    let (ctl, child) = UnixStream::pair()?;
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let binary = std::env::current_exe()?.with_file_name("wc-net-broker");
    let child = match Command::new(binary)
        .stdin(Stdio::from(OwnedFd::from(child)))
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            let _ = fs::remove_file(path);
            return Err(e);
        }
    };
    let network = Network { path, child };
    probe(&ctl)?;
    std::thread::Builder::new()
        .name("wc-net".into())
        .spawn(move || {
            for client in listener.incoming().flatten() {
                let _ = relay(client, &ctl);
            }
        })?;
    Ok(Some(network))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cold_start_has_a_separate_budget() -> io::Result<()> {
        let (ctl, mut broker) = UnixStream::pair()?;
        let worker = std::thread::spawn(move || -> io::Result<()> {
            let mut request = [0; 24 + b"/proc/net/dev".len()];
            broker.read_exact(&mut request)?;
            broker.write_all(&request[..4])?;
            std::thread::sleep(Duration::from_millis(800));
            broker.write_all(&request[4..])
        });
        probe(&ctl)?;
        worker.join().unwrap()?;
        assert!(ctl.read_timeout()?.unwrap() < Duration::from_secs(1));
        Ok(())
    }

    #[test]
    fn stalled_broker_cannot_reply_to_a_later_client() -> io::Result<()> {
        let (ctl, mut broker) = UnixStream::pair()?;
        let (mut client, server) = UnixStream::pair()?;
        let mut header = [0; 24];
        header[..4].copy_from_slice(b"WCN1");
        header[4] = 4;
        header[12] = 1;
        broker.write_all(&header)?;
        broker.write_all(b"x")?;
        probe(&ctl)?;
        let mut startup = [0; 24 + b"/proc/net/dev".len()];
        broker.read_exact(&mut startup)?;

        header[12] = 0;
        client.write_all(&header)?;
        broker.write_all(&header[..4])?;
        assert!(ctl.read_timeout()?.is_some());
        let start = std::time::Instant::now();
        let err = relay(server, &ctl).unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        assert!(broker.write_all(&header[4..]).is_err());
        Ok(())
    }

    #[test]
    fn truncated_client_does_not_desynchronize_broker_or_lose_rights() -> io::Result<()> {
        let (ctl, mut broker) = UnixStream::pair()?;
        let (mut client, server) = UnixStream::pair()?;
        client.write_all(b"WCN1")?;
        drop(client);
        assert!(relay(server, &ctl).is_err());
        let (mut client, server) = UnixStream::pair()?;
        let mut header = [0; 24];
        header[..4].copy_from_slice(b"WCN1");
        header[4] = 8;
        let (file, mut peer) = UnixStream::pair()?;
        client.write_all(&header)?;
        send_with_fds(broker.as_fd(), &header, &[file.as_fd()])?;
        relay(server, &ctl)?;
        let mut request = [0; 24];
        broker.read_exact(&mut request)?;
        assert_eq!(request, header);
        let (_, mut fds) = recv_with_fds(client.as_fd(), &mut request, 1)?;
        let mut received = UnixStream::from(fds.pop().ok_or(io::ErrorKind::InvalidData)?);
        received.write_all(b"x")?;
        let mut data = [0];
        peer.read_exact(&mut data)?;
        assert_eq!(data, *b"x");
        Ok(())
    }
}

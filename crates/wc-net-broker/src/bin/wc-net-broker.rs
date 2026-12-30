#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
fn main() -> std::io::Result<()> {
    use std::{io, os::unix::net::UnixStream};
    use wc_net_broker::ipc::{recv, send};
    use wc_net_core::protocol::*;
    let mut args = std::env::args().skip(1);
    let first = args.next();
    if first.as_deref() == Some("--bridge-policy") {
        let path = std::env::var_os("WC_NET_BROKER_SOCK").ok_or(io::ErrorKind::InvalidInput)?;
        let name = args.next().ok_or(io::ErrorKind::InvalidInput)?;
        let flag = match args.next().as_deref() {
            Some("true") => 1,
            Some("false") => 0,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let mut data = vec![flag];
        data.extend(name.bytes());
        let socket = UnixStream::connect(path)?;
        let limit = Some(std::time::Duration::from_millis(750));
        socket.set_read_timeout(limit)?;
        socket.set_write_timeout(limit)?;
        send(
            &socket,
            &Frame {
                op: OP_NET_BRIDGE_POLICY,
                data,
                ..Default::default()
            },
            None,
        )?;
        let (reply, fd) = recv(&socket)?;
        if reply.op != OP_NET_BRIDGE_POLICY || reply.status != 0 || fd.is_some() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        return Ok(());
    }
    if first.as_deref() == Some("--coordinator") {
        return wc_net_broker::coordinator::run_sandboxed();
    }
    wc_net_broker::spawner::run()
}

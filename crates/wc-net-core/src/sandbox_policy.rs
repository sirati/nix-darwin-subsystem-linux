pub const BASE: &str = "(version 1)\n(deny default)\n(deny mach-lookup)\n(deny process-fork)\n(deny process-exec)\n(deny file*)\n(deny network*)\n";
pub fn virtual_iface() -> String {
    BASE.into()
}
/// Interface pinning additionally requires IP_BOUND_IF on each new socket.
pub fn host_iface(loopback: bool) -> String {
    let ip = if loopback { "localhost:*" } else { "*:*" };
    format!(
        "{BASE}(allow network-outbound (remote ip \"{ip}\"))\n(allow network-bind network-inbound (local ip \"{ip}\"))\n(allow system-socket (socket-domain AF_INET) (socket-domain AF_INET6))\n"
    )
}
pub fn coordinator(worker: &str) -> Option<String> {
    if !worker.starts_with('/') || worker.contains(['"', '\\', '\n', '\0']) {
        return None;
    }
    Some(format!(
        "{BASE}(allow sysctl-read)\n(allow process-fork)\n(allow file-read* file-write* (literal \"/dev/null\"))\n(allow file-read* file-map-executable (subpath \"/usr/lib\") (subpath \"/System/Library\") (literal \"{worker}\"))\n(allow process-exec file-read* (literal \"{worker}\"))\n(allow system-socket (socket-domain AF_UNIX) (socket-domain AF_ROUTE))\n"
    ))
}

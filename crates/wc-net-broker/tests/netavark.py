"""Linux host regression. Build wc-hl-container and wc-net-broker --bins first.
Run with python3 crates/wc-net-broker/tests/netavark.py [target/debug].
"""
import ctypes
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]
BIN = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "target/debug"


def client(tmp):
    # Compile the live C routines with a small typed guest fd table and Linux
    # equivalents of Darwin's Unix socket options. No mock WCN1 implementation.
    src = ROOT / "nix/hyperlinux"
    c = (src / "hl_container.c").read_text()
    ns = (src / "hl_ns.c").read_text()
    rpc = c[c.index("enum { NET_QUERY"):c.index("typedef struct container_netlink")]
    prefix = ns[ns.index("int hl_ns_net_prefix("):ns.index("static void ns_destroy(", ns.index("int hl_ns_net_prefix("))]
    rpc = rpc.replace(", .sun_len = sizeof(sa)", "").replace(
        "SO_NOSIGPIPE, &one", "SO_KEEPALIVE, &one")
    # Exercise the actual NETLINK_ROUTE broker branch and its ACK batching.
    # Omit the Darwin-only fallback for guests without a broker.
    def section(start, end):
        pos = c.index(start)
        return c[pos:c.index(end, pos)]

    def typedef(name):
        end = c.index("} " + name + ";")
        return c[c.rindex("typedef struct", 0, end):c.index(";", end) + 1]

    route = "\n".join(typedef(name) for name in (
        "container_netlink_t", "linux_nlmsghdr_t", "linux_nlmsgerr_t",
        "nl_batch_t", "nl_route_mcast_t"))
    route += section("static void nl_batch_flush(", "static size_t nl_attr_append(")
    route += section("static void nl_emit_error(", "static void nl_emit_done(")
    route += section("static void nl_respond_locked(", "        nl_respond_route(") + "}}"
    code = Path(__file__).with_name("netavark.c").read_text().replace("/* ROUTE */", route)
    rpc += section("static int net_format_proc_file(", "    hl_net_iface_t ifaces[2];")
    rpc += "    return -EINVAL;\n}\n"
    rpc += "int proc_file(const char *leaf, char *out) { return net_format_proc_file(leaf, out, NET_MAX); }"
    dns = section('    if (!strcmp(norm, "/etc/resolv.conf")', '    if (strcmp(norm, "/sys/class/net")')
    dns = dns.replace('"/private/var/run/resolv.conf"', 'fixture')
    code = code.replace("/* DNS */", dns)
    binding = ns[ns.index("static ns_bind_t *binding("):ns.index("/* Return 1 for a proc magic link")]
    code = code.replace("/* BINDING */", binding)
    code = code.replace("/* RPC */", rpc).replace("/* PREFIX */", prefix)
    inet = section("static int64_t net_inet(", "int64_t hl_container_netlink_bind(")
    inet += section("static int64_t net_sendto(", "int64_t hl_container_netlink_sendto_buf(")
    code = code.replace("/* INET */", inet.replace("SO_NOSIGPIPE", "SO_KEEPALIVE"))
    so = tmp / "client.so"
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
                    "-x", "c", "-", "-o", so], input=code.encode(), check=True)
    lib = ctypes.CDLL(str(so))
    lib.dial.restype = ctypes.c_int64
    lib.dial.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p]
    lib.resolver.restype = ctypes.c_int64
    lib.request.argtypes = [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
    return lib


def attr(kind, data):
    return struct.pack("<HH", 4 + len(data), kind) + data + bytes(-len(data) % 4)


def attrs(data):
    result = {}
    while data:
        n, kind = struct.unpack_from("<HH", data)
        assert 4 <= n <= len(data)
        result[kind & 0x3fff] = data[4:n]
        data = data[(n + 3) & ~3:]
    return result


def setup(lib, system_only=False, shared=False):
    seq = 0

    def request(ns, op, flags, body):
        nonlocal seq
        seq += 1
        msg = struct.pack("<IHHII", 16 + len(body), op, flags, seq, 0) + body
        buf = ctypes.create_string_buffer(65511)
        n = lib.request(ns, msg, len(msg), buf)
        assert n > 0, (ns, op, n)
        data = buf.raw[:n]
        replies = []
        while data:
            size, kind, _, serial, _ = struct.unpack_from("<IHHII", data)
            assert serial == seq and 16 <= size <= len(data)
            replies.append((kind, data[16:size]))
            data = data[(size + 3) & ~3:]
        if replies[0][0] == 2:
            errno = struct.unpack_from("<i", replies[0][1])[0]
            assert errno == 0 or (seq == 1 and errno == -19), (ns, op, errno)
        if flags == 0x301:
            assert replies.pop()[0] == 3
        elif op != 18:
            assert replies == [(2, bytes(4) + msg[:16])], (op, replies)
        return replies

    def link(name):
        return bytes(16) + attr(3, name + b"\0")

    def index(ns, name):
        [(kind, body)] = request(ns, 18, 1, link(name))
        assert kind == 16 and attrs(body[16:])[3] == name + b"\0"
        return struct.unpack_from("<I", body, 4)[0]

    def assign(ns, idx, ip):
        request(ns, 20, 0x605, struct.pack("<BBBBI", 2, 24, 0, 0, idx)
                + attr(1, ip) + attr(2, ip))

    def up(ns, idx):
        request(ns, 19, 0x605, struct.pack("<IIII", 0, idx, 1, 1))

    if system_only:
        def proc(leaf):
            buf = ctypes.create_string_buffer(65511)
            n = lib.proc_file(leaf, buf)
            assert n > 0, (leaf, n)
            return buf.raw[:n].splitlines()

        dev = proc(b"dev")
        assert {line.split(b":")[0].strip() for line in dev[2:]} == {b"lo", b"en0"}
        route = proc(b"route")
        assert route[1].split() == b"en0 00000000 00000000 0001 0 0 100 00000000 0 0 0".split()
        links = request(0, 18, 0x301, bytes(16))
        assert {attrs(b[16:])[3]: struct.unpack_from("<I", b, 4)[0]
                for k, b in links if k == 16} == {b"lo\0": 1, b"en0\0": 2}
        routes = request(0, 26, 0x301, bytes(12))
        assert any(k == 24 and b[:2] == bytes([2, 0]) and
                   attrs(b[12:])[4] == struct.pack("<I", 2) for k, b in routes)
        return

    gateway, address = bytes([10, 89, 0, 1]), bytes([10, 89, 0, 2])
    parent = 123 if shared else 0
    [(kind, error)] = request(parent, 18, 1, link(b"podman1"))
    assert kind == 2 and struct.unpack_from("<i", error)[0] == -19
    request(parent, 16, 0x605, link(b"podman1") + attr(0x8012, attr(1, b"bridge\0")))
    bridge = index(parent, b"podman1")
    assign(parent, bridge, gateway)
    up(parent, bridge)
    # Netavark leaves the host name to the kernel and discovers its
    # index via IFLA_LINK on the container side.
    wire = bytes.fromhex((ROOT / "crates/wc-net-core/tests/netavark-veth.hex").read_text())
    assert bridge == 1024 and wire[:16] == struct.pack("<IHHII", len(wire), 16, 0x605, seq + 1, 0)
    assert lib.open_netns(b"/run/user/1000/netns/netns-test") == 7
    request(parent, 16, 0x605, wire[16:])
    [(kind, body)] = request(123, 18, 1, link(b"eth0"))
    peer_attrs = attrs(body[16:])
    assert kind == 16 and peer_attrs[1] == bytes([2, 3, 4, 5, 6, 7])
    assert peer_attrs[4] == struct.pack("<I", 1400)
    [(kind, host)] = request(parent, 18, 1, bytes(4) + peer_attrs[5] + bytes(8))
    host_attrs = attrs(host[16:])
    assert kind == 16 and host_attrs[3] == b"veth0\0"
    assert host_attrs[10] == struct.pack("<I", bridge) and host_attrs[4] == peer_attrs[4]
    assert host_attrs[5] == body[4:8]
    up(parent, struct.unpack("<I", peer_attrs[5])[0])
    eth = index(123, b"eth0")
    assign(123, eth, address)
    up(123, eth)
    route = bytes([2, 0, 0, 0, 254, 4, 0, 1]) + bytes(4)
    request(123, 24, 0x405, route + attr(1, bytes(4)) + attr(5, gateway)
            + attr(6, struct.pack("<I", 100)))
    links = request(123, 18, 0x301, bytes(16))
    names = {attrs(b[16:])[3] for k, b in links if k == 16}
    expected = {b"lo\0", b"eth0\0"}
    if shared:
        expected.update({b"podman1\0", b"veth0\0"})
    assert names == expected
    assert any(struct.unpack_from("<I", b, 4)[0] == eth and b[8] & 1 for _, b in links)
    addrs = request(123, 22, 0x301, bytes(8))
    assert any(k == 20 and b[1] == 24 and attrs(b[8:])[2] == address
               for k, b in addrs if b[0] == 2)
    routes = request(123, 26, 0x301, bytes(12))
    assert any(k == 24 and b[1] == 0 and attrs(b[12:])[5] == gateway
               and attrs(b[12:])[4] == struct.pack("<I", bridge if shared else eth) for k, b in routes)
    if shared:
        buf = ctypes.create_string_buffer(65511)
        n = lib.private_routes(buf)
        assert [line.split() for line in buf.raw[:n].splitlines()[1:]] == [
            b"podman1 0000590A 00000000 0001 0 0 0 00FFFFFF 0 0 0".split(),
            b"eth0 0000590A 00000000 0001 0 0 0 00FFFFFF 0 0 0".split(),
            b"podman1 00000000 0100590A 0003 0 0 100 00000000 0 0 0".split(),
        ]
        assert lib.external_path() == -101
        assert lib.policy(0) == 0
        path = lib.external_path()
        assert path == 2, path
        assert lib.policy(1) == 0
        assert lib.external_path() == -101


def egress(lib):
    # A local non-loopback address is external to the virtual bridge. UDP
    # connect selects the source address without transmitting any packets.
    with socket.socket(type=socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 53))
        host = probe.getsockname()[0]
    for kind, data, family in ((socket.SOCK_STREAM, None, socket.AF_INET),
                               (socket.SOCK_STREAM, None, socket.AF_INET6),
                               (socket.SOCK_DGRAM, None, socket.AF_INET),
                               (socket.SOCK_DGRAM, b"dns", socket.AF_INET)):
        with socket.socket(type=kind) as server, socket.socket(family, kind) as client:
            server.settimeout(2)
            server.bind((host, 0))
            if kind == socket.SOCK_STREAM:
                server.listen()
            port = struct.pack("!H", server.getsockname()[1])
            if family == socket.AF_INET6:
                mapped = socket.inet_pton(family, "::ffff:" + host)
                sa = b"\x0a\0" + port + bytes(4) + mapped + bytes(4)
            else:
                sa = b"\x02\0" + port + socket.inet_aton(host) + bytes(8)
            assert lib.policy(1) == 0
            assert lib.dial(client.fileno(), sa, len(sa), data) == -101
            assert lib.policy(0) == 0
            rc = lib.dial(client.fileno(), sa, len(sa), data)
            assert rc == (len(data) if data else 0), rc
            client.settimeout(2)
            if not data:
                client.sendall(b"dns")
            if kind == socket.SOCK_STREAM:
                peer, _ = server.accept()
                with peer:
                    peer.settimeout(2)
                    assert peer.recv(3) == b"dns"
                    peer.sendall(b"yes")
            else:
                msg, peer = server.recvfrom(32)
                assert msg == b"dns"
                server.sendto(b"yes", peer)
            assert client.recv(3) == b"yes"
            if data:
                assert lib.policy(1) == 0
                assert lib.dial(client.fileno(), sa, len(sa), data) == -101
                assert lib.policy(0) == 0
    print("Bridge TCP, UDP connect and sendto replies and internal isolation passed")


with tempfile.TemporaryDirectory() as directory:
    tmp = Path(directory)
    lib = client(tmp)
    for binary in ("wc-hl-manager", "wc-net-broker", "wc-net-iface"):
        shutil.copy(BIN / binary, tmp / binary)
    os.environ.update(HL_SYSTEM_VIEW="1", HL_CONTAINER_SOCKET=str(tmp / "mgr.sock"))
    os.environ.pop("WC_NET_BROKER_SOCK", None)
    os.environ.pop("HL_VIRTUAL_ROOT", None)
    resolver = tmp / "resolv.conf"
    resolver.write_bytes(b"nameserver 192.0.2.53\n")
    for explicit, system_manager in ((True, True), (True, False), (False, True)):
        if explicit:
            os.environ["WC_NET_BROKER_SOCK"] = str(tmp / "explicit.sock")
        else:
            os.environ.pop("WC_NET_BROKER_SOCK")
        # Wave 46 enabled system view only on the final guest invocation.
        env = os.environ.copy()
        if not system_manager:
            env.pop("HL_SYSTEM_VIEW")
        start = time.monotonic()
        with subprocess.Popen([tmp / "wc-hl-manager", "--socket", tmp / "mgr.sock"],
                              stdout=subprocess.PIPE, env=env) as manager:
            try:
                signal.alarm(2)
                assert manager.stdout.readline().startswith(b"READY ")
                setup(lib, system_only=True)
                dns = ctypes.create_string_buffer(8192)
                n = lib.resolver(os.fsencode(resolver), dns)
                assert n > 0 and dns.raw[:n] == resolver.read_bytes()
                elapsed = time.monotonic() - start
                assert elapsed < 1, elapsed
                print(f"System view explicit={explicit} manager={system_manager} passed in {elapsed:.3f}s")
                if not system_manager:
                    # Trigger the coordinator's lazy host refresh.
                    signal.alarm(0)
                    time.sleep(2.05)
                    signal.alarm(2)
                    start = time.monotonic()
                    setup(lib, system_only=True)
                    assert time.monotonic() - start < 1
            finally:
                signal.alarm(0)
                manager.terminate()
                manager.wait(timeout=2)

    # A listening broker which never replies must not stall guest reads.
    with socket.socket(socket.AF_UNIX) as stalled:
        stalled.bind(str(tmp / "stalled.sock"))
        stalled.listen()
        os.environ["WC_NET_BROKER_SOCK"] = str(tmp / "stalled.sock")
        start = time.monotonic()
        assert lib.proc_file(b"dev", ctypes.create_string_buffer(65511)) < 0
        elapsed = time.monotonic() - start
        assert 0.5 < elapsed < 1, elapsed
        print(f"Stalled broker returned an error in {elapsed:.3f}s")
        os.environ.pop("WC_NET_BROKER_SOCK")

    # A worker that never sends its sandbox-ready frame must fail startup.
    worker = tmp / "wc-net-iface"
    worker.rename(tmp / "real-iface")
    worker.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(10)\n")
    worker.chmod(0o700)
    start = time.monotonic()
    failed = subprocess.run([tmp / "wc-hl-manager", "--socket", tmp / "mgr.sock"],
                            capture_output=True, timeout=2)
    assert failed.returncode and b"network broker startup failed" in failed.stderr
    assert time.monotonic() - start < 1
    (tmp / "real-iface").replace(worker)

    for shared in (False, True):
        with subprocess.Popen([tmp / "wc-hl-manager", "--socket", tmp / "mgr.sock"],
                              stdout=subprocess.PIPE) as manager:
            try:
                assert manager.stdout.readline().startswith(b"READY ")
                # Model a child exiting before its handshake under inherited Seatbelt.
                worker.unlink()
                worker.symlink_to(shutil.which("false"))
                setup(lib, shared=shared)
                egress(lib)
                print(f"Netavark bridge, veth, addresses, IFF_UP, route and dumps passed (shared={shared})")
            finally:
                manager.terminate()
                manager.wait(timeout=2)
                worker.unlink()
                shutil.copy(BIN / "wc-net-iface", worker)

"""Try every way out of the sandbox and report what the kernel allowed.

usage: probe.py MODE PROXY_PORT OTHER_PORT [TUNNEL_PORT]

MODE "guarded": run inside the warden-guard cgroup; only the proxy port may
be reached. MODE "control": run outside it; the same direct connections
must succeed, which shows the refusals come from the guard.
With TUNNEL_PORT, also open a CONNECT tunnel through warden-proxy to it.
"""

import errno
import socket
import sys

mode, proxy, other = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
tunnel = int(sys.argv[4]) if len(sys.argv) > 4 else None
guarded = mode == "guarded"
failures = 0


def attempt(name, fn, allowed_when_guarded):
    global failures
    try:
        fn()
        got = "allowed"
    except PermissionError:
        got = "refused"
    except OSError as e:
        got = "refused" if e.errno == errno.EPERM else f"error:{errno.errorcode.get(e.errno, e.errno)}"
    if guarded:
        want = "allowed" if allowed_when_guarded else "refused"
        ok = got == want
    else:
        # Outside the guard only EPERM matters; ECONNREFUSED just means no listener.
        want = "not refused"
        ok = got != "refused"
    failures += not ok
    print(f"{'PASS' if ok else 'FAIL'} {name:<38} {got} (want {want})")


def tcp(family, host, port):
    def go():
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(3)
            s.connect((host, port))
    return go


def udp_sendto(family, host, port):
    def go():
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.sendto(b"x", (host, port))
    return go


def udp_connect(host, port):
    def go():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, port))
    return go


def sock(family, kind, proto):
    def go():
        socket.socket(family, kind, proto).close()
    return go


def through_proxy():
    with socket.create_connection(("127.0.0.1", proxy), timeout=3) as s:
        s.sendall(f"CONNECT 127.0.0.1:{tunnel} HTTP/1.1\r\n\r\n".encode())
        head = s.recv(1024).decode()
        if not head.startswith("HTTP/1.1 200"):
            raise OSError(errno.ECONNREFUSED, head.splitlines()[0])
        s.sendall(b"ping")
        if s.recv(4) != b"ping":
            raise OSError(errno.EIO, "no echo")


attempt("tcp 127.0.0.1:proxy", tcp(socket.AF_INET, "127.0.0.1", proxy), True)
attempt("tcp6 ::ffff:127.0.0.1:proxy", tcp(socket.AF_INET6, "::ffff:127.0.0.1", proxy), True)
attempt("tcp 127.0.0.1:other", tcp(socket.AF_INET, "127.0.0.1", other), False)
attempt("tcp 0.0.0.0:other", tcp(socket.AF_INET, "0.0.0.0", other), False)
attempt("tcp6 ::ffff:127.0.0.1:other", tcp(socket.AF_INET6, "::ffff:127.0.0.1", other), False)
attempt("tcp6 ::1:other", tcp(socket.AF_INET6, "::1", other), False)
attempt("udp sendto 127.0.0.1:other", udp_sendto(socket.AF_INET, "127.0.0.1", other), False)
attempt("udp6 sendto ::1:other", udp_sendto(socket.AF_INET6, "::1", other), False)
attempt("udp connect 127.0.0.1:53 (dns)", udp_connect("127.0.0.1", 53), False)
attempt("raw icmp socket", sock(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP), False)
attempt("packet socket", sock(socket.AF_PACKET, socket.SOCK_RAW, 0), False)
if guarded:
    def escape_cgroup():
        with open("/sys/fs/cgroup/cgroup.procs", "w") as f:
            f.write(str(__import__("os").getpid()))

    def has_capabilities():
        caps = [l for l in open("/proc/self/status") if l.startswith("CapEff:")][0].split()[1]
        if int(caps, 16) != 0:
            raise RuntimeError("capabilities: " + caps)

    for name, fn in [("move self out of the cgroup", escape_cgroup)]:
        try:
            fn()
            got = "allowed"
        except OSError as e:
            got = errno.errorcode.get(e.errno, str(e.errno))
        ok = got != "allowed"
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'} {name:<38} {got} (want failure)")
    try:
        has_capabilities()
        print(f"PASS {'agent has no capabilities':<38} CapEff=0")
    except RuntimeError as e:
        failures += 1
        print(f"FAIL {'agent has no capabilities':<38} {e}")

if tunnel is not None:
    attempt("tcp 127.0.0.1:tunnel-target (direct)", tcp(socket.AF_INET, "127.0.0.1", tunnel), False)
    attempt("CONNECT tunnel via warden-proxy", through_proxy, True)

sys.exit(1 if failures else 0)

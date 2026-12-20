"""
dashboard_endpoint.py: the datagram link between the C sniffer and the dashboards.

Same endpoint spec as the C side (common/dashboard_sender.h):
    unix:@NAME      Linux abstract Unix socket (default; no file to clean up)
    unix:/PATH      Unix socket bound to a file path
    udp:HOST:PORT   UDP over IPv4, for a sniffer on another machine

Resolution order: explicit argument, then $SNIFFER_DASHBOARD, then the default.
Only one receiver can bind an endpoint at a time.
"""

import os
import socket
import stat

DEFAULT_ENDPOINT = "unix:@sniffer-dashboard"
ENV_VAR = "SNIFFER_DASHBOARD"
RECV_BUFFER = 4 * 1024 * 1024


def resolve(spec=None):
    return spec or os.environ.get(ENV_VAR) or DEFAULT_ENDPOINT


def parse(spec):
    """Return (family, address) for socket.bind()/sendto()."""
    if spec.startswith("unix:"):
        path = spec[5:]
        if path in ("", "@"):
            raise ValueError(f"bad endpoint {spec!r}")
        # Python marks an abstract address with a leading NUL byte.
        return socket.AF_UNIX, ("\0" + path[1:]) if path.startswith("@") else path
    if spec.startswith("udp:"):
        host, sep, port = spec[4:].rpartition(":")
        if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError(f"bad endpoint {spec!r}")
        return socket.AF_INET, (host, int(port))
    raise ValueError(f"bad endpoint {spec!r} (use unix:@NAME, unix:/PATH or udp:HOST:PORT)")


def open_receiver(spec=None):
    """Bind a non-blocking datagram socket on the endpoint (dashboard side)."""
    spec = resolve(spec)
    family, addr = parse(spec)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECV_BUFFER)
        if family == socket.AF_UNIX and not addr.startswith("\0"):
            # A file-path socket survives a crash; remove a stale one, but never
            # delete something that is not a socket.
            try:
                if stat.S_ISSOCK(os.stat(addr).st_mode):
                    os.unlink(addr)
            except FileNotFoundError:
                pass
        sock.bind(addr)
    except OSError as e:
        sock.close()
        if e.errno == 98:  # EADDRINUSE
            raise OSError(e.errno, f"{spec} is already in use: is another dashboard running?") from e
        raise
    sock.setblocking(False)
    return sock


def open_sender(spec=None):
    """Return (socket, address) for sendto() (simulator side)."""
    family, addr = parse(resolve(spec))
    return socket.socket(family, socket.SOCK_DGRAM), addr

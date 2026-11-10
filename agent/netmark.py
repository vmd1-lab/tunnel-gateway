"""Keep the agent's own traffic off the Tailscale exit node.

With an exit node set, tailscaled routes every host connection into the tailnet (policy rule 5270, table 52), including the
agent's own wss connections to the coordination servers, which are what carry `tailscale-wss`: a loop that cuts the node off.
tailscaled exempts its own sockets with fwmark 0x80000 (rule 5210 sends those through the main table). The agent marks
the sockets it opens, and wstunnel's, with the same mark, so they keep leaving through the real uplink.

Needs CAP_NET_ADMIN. Without it (userspace mode) nothing is marked and there is no exit node to avoid.
"""
import asyncio
import socket

BYPASS_MARK = 0x80000  # tailscale's own bypass mark (linux, 1.x)
SO_MARK = getattr(socket, "SO_MARK", 36)
_can = None


def can_mark():
    """True when this process may set SO_MARK (root with NET_ADMIN); decided once."""
    global _can
    if _can is None:
        try:
            s = socket.socket()
            try:
                s.setsockopt(socket.SOL_SOCKET, SO_MARK, BYPASS_MARK)
            finally:
                s.close()
            _can = True
        except OSError:
            _can = False
    return _can


def wstunnel_args():
    """Extra `wstunnel client` arguments so the tunnel's own connection bypasses the exit node."""
    return ["--socket-so-mark", str(BYPASS_MARK)] if can_mark() else []


async def open_connection(host, port, **kw):
    """asyncio.open_connection whose socket carries the bypass mark (a plain call when marking is not possible)."""
    if not can_mark():
        return await asyncio.open_connection(host, port, **kw)
    loop = asyncio.get_running_loop()
    last = None
    for af, st, proto, _, addr in await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        s = socket.socket(af, st, proto)
        try:
            s.setsockopt(socket.SOL_SOCKET, SO_MARK, BYPASS_MARK)
            s.setblocking(False)
            await loop.sock_connect(s, addr)
        except OSError as e:
            s.close()
            last = e
            continue
        try:
            return await asyncio.open_connection(sock=s, **kw)
        except BaseException:
            s.close()
            raise
    raise last or OSError(f"cannot connect to {host}:{port}")

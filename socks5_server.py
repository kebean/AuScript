#!/usr/bin/env python3
"""Lightweight, zero-dependency asyncio SOCKS5 proxy server (RFC 1928 / RFC 1929).

Supports:
- TCP CONNECT & UDP ASSOCIATE (IPv4, IPv6, and domain names)
- Optional username/password authentication (RFC 1929)
- Compact fixed-height terminal dashboard (latest 10 log lines, no endless scroll)
- Live traffic counters (In=MB / Out=MB) across TCP and UDP
- OLED screensaver mode: after idle timeout (default 60s), blanks screen and blinks
  a dim '*' at random positions; tap/click or press any key (or Enter) to return
  to the live dashboard with all accumulated logs & traffic intact.
- Safe for embedded Python runtimes (iOS a-Shell / a-Shell mini):
  never blocks the asyncio event loop on stdin.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from dataclasses import dataclass, field
import random
import shutil
import socket
import struct
import sys
import threading
import time
from typing import Deque, Optional, Tuple

try:
    import termios
except ImportError:  # Windows
    termios = None  # type: ignore[assignment]

SOCKS_VERSION = 5
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 9876
DEFAULT_LOG_LINES = 10
DEFAULT_SCREENSAVER_SEC = 60

# Auth methods (RFC 1928)
AUTH_NONE = 0x00
AUTH_USERPASS = 0x02
AUTH_NO_ACCEPTABLE = 0xFF

# Commands
CMD_CONNECT = 0x01
CMD_UDP_ASSOCIATE = 0x03

# Address types
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

# Reply codes
REP_SUCCEEDED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_CONNECTION_REFUSED = 0x05
REP_COMMAND_NOT_SUPPORTED = 0x07
REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08


class Socks5Config:
    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        username: Optional[str] = None,
        password: Optional[str] = None,
        timeout: float = 10.0,
        ipv4_only: bool = False,
        buffer_size: int = 65536,
        log_lines: int = DEFAULT_LOG_LINES,
        plain_log: bool = False,
        screensaver_sec: int = DEFAULT_SCREENSAVER_SEC,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.timeout = timeout
        self.ipv4_only = ipv4_only
        self.buffer_size = buffer_size
        self.log_lines = max(1, log_lines)
        self.plain_log = plain_log
        self.screensaver_sec = max(0, screensaver_sec)

    @property
    def auth_required(self) -> bool:
        return self.username is not None and self.password is not None


@dataclass
class ServerStats:
    max_events: int = DEFAULT_LOG_LINES
    start_time: float = field(default_factory=time.monotonic)
    bytes_in: int = 0   # Client -> Remote (upload)
    bytes_out: int = 0  # Remote -> Client (download)
    active_tcp: int = 0
    active_udp: int = 0
    total_tcp: int = 0
    total_udp: int = 0
    errors: int = 0
    events: Deque[str] = field(init=False)

    def __post_init__(self) -> None:
        self.events = deque(maxlen=self.max_events)

    def add_event(self, message: str, plain_log: bool = False) -> None:
        ts = time.strftime("%H:%M:%S")
        line = f"{ts} {message}"
        self.events.append(line)
        if plain_log:
            print(line, flush=True)

    @property
    def in_mb(self) -> float:
        return self.bytes_in / (1024 * 1024)

    @property
    def out_mb(self) -> float:
        return self.bytes_out / (1024 * 1024)

    @property
    def uptime_str(self) -> str:
        elapsed = int(time.monotonic() - self.start_time)
        h, rem = divmod(elapsed, 3600)
        m, s = divmod(rem, 60)
        return f"{h:02d}:{m:02d}:{s:02d}"


def _encode_addr(host: str, port: int) -> bytes:
    """Encode IPv4, IPv6, or domain name into SOCKS5 ATYP + ADDR + PORT bytes."""
    try:
        packed_ip = socket.inet_pton(socket.AF_INET, host)
        return struct.pack("!B", ATYP_IPV4) + packed_ip + struct.pack("!H", port)
    except OSError:
        pass
    try:
        packed_ip = socket.inet_pton(socket.AF_INET6, host)
        return struct.pack("!B", ATYP_IPV6) + packed_ip + struct.pack("!H", port)
    except OSError:
        pass
    encoded = host.encode("utf-8")
    return struct.pack("!BB", ATYP_DOMAIN, len(encoded)) + encoded + struct.pack("!H", port)


def _reply_packet(rep: int, bind_host: str = "0.0.0.0", bind_port: int = 0) -> bytes:
    """Build a SOCKS5 reply packet."""
    try:
        addr_bytes = _encode_addr(bind_host, bind_port)
    except Exception:
        addr_bytes = struct.pack("!B", ATYP_IPV4) + b"\x00" * 6
    return struct.pack("!BBB", SOCKS_VERSION, rep, 0x00) + addr_bytes


def _parse_udp_packet(data: bytes) -> Optional[Tuple[int, str, int, bytes]]:
    """Parse a SOCKS5 UDP request datagram -> (atyp, host, port, payload)."""
    if len(data) < 7:
        return None
    rsv1, rsv2, frag, atyp = struct.unpack("!BBBB", data[:4])
    if rsv1 != 0 or rsv2 != 0 or frag != 0:
        return None

    idx = 4
    if atyp == ATYP_IPV4:
        if len(data) < idx + 6:
            return None
        host = socket.inet_ntop(socket.AF_INET, data[idx : idx + 4])
        idx += 4
    elif atyp == ATYP_DOMAIN:
        length = data[idx]
        idx += 1
        if len(data) < idx + length + 2:
            return None
        host = data[idx : idx + length].decode("utf-8", errors="strict")
        idx += length
    elif atyp == ATYP_IPV6:
        if len(data) < idx + 18:
            return None
        host = socket.inet_ntop(socket.AF_INET6, data[idx : idx + 16])
        idx += 16
    else:
        return None

    (port,) = struct.unpack("!H", data[idx : idx + 2])
    payload = data[idx + 2 :]
    return atyp, host, port, payload


def _build_udp_packet(host: str, port: int, payload: bytes) -> bytes:
    """Wrap a remote UDP payload with the SOCKS5 UDP header."""
    return b"\x00\x00\x00" + _encode_addr(host, port) + payload


def _enable_keepalive(writer: asyncio.StreamWriter) -> None:
    """Enable OS-level TCP keepalive on the underlying socket if supported."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass


async def _safe_close(writer: Optional[asyncio.StreamWriter]) -> None:
    if writer is None:
        return
    try:
        if not writer.is_closing():
            writer.close()
        await writer.wait_closed()
    except Exception:
        pass


async def _pipe(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    buffer_size: int,
    stats: ServerStats,
    is_inbound: bool,
) -> None:
    """Relay bytes one way, updating traffic stats and propagating EOF cleanly."""
    try:
        while data := await reader.read(buffer_size):
            if is_inbound:
                stats.bytes_in += len(data)
            else:
                stats.bytes_out += len(data)
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof() and not writer.is_closing():
            writer.write_eof()
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, OSError, asyncio.CancelledError):
        pass


async def _negotiate_auth(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    config: Socks5Config,
    stats: ServerStats,
    peer: str,
) -> bool:
    ver, nmethods = await reader.readexactly(2)
    if ver != SOCKS_VERSION:
        return False

    methods = await reader.readexactly(nmethods)

    if config.auth_required:
        if AUTH_USERPASS not in methods:
            writer.write(bytes((SOCKS_VERSION, AUTH_NO_ACCEPTABLE)))
            await writer.drain()
            stats.errors += 1
            stats.add_event(f"[AUTH] {peer} no user/pass method", config.plain_log)
            return False

        writer.write(bytes((SOCKS_VERSION, AUTH_USERPASS)))
        await writer.drain()

        auth_ver, ulen = await reader.readexactly(2)
        if auth_ver != 0x01:
            return False
        uname = (await reader.readexactly(ulen)).decode("utf-8", errors="replace")
        (plen,) = await reader.readexactly(1)
        passwd = (await reader.readexactly(plen)).decode("utf-8", errors="replace")

        if uname == config.username and passwd == config.password:
            writer.write(b"\x01\x00")
            await writer.drain()
            return True

        writer.write(b"\x01\x01")
        await writer.drain()
        stats.errors += 1
        stats.add_event(f"[AUTH] {peer} failed (user={uname})", config.plain_log)
        return False

    if AUTH_NONE not in methods:
        writer.write(bytes((SOCKS_VERSION, AUTH_NO_ACCEPTABLE)))
        await writer.drain()
        return False

    writer.write(bytes((SOCKS_VERSION, AUTH_NONE)))
    await writer.drain()
    return True


async def _read_target(reader: asyncio.StreamReader) -> tuple[int, str, int]:
    ver, cmd, _, atyp = await reader.readexactly(4)
    if ver != SOCKS_VERSION:
        raise ValueError(f"Invalid SOCKS version in request: {ver}")

    if atyp == ATYP_IPV4:
        host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
    elif atyp == ATYP_DOMAIN:
        (length,) = await reader.readexactly(1)
        host = (await reader.readexactly(length)).decode("utf-8", errors="strict")
    elif atyp == ATYP_IPV6:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    else:
        raise NotImplementedError(f"Unsupported ATYP: {atyp}")

    (port,) = struct.unpack("!H", await reader.readexactly(2))
    return cmd, host, port


class _UpstreamUDPProtocol(asyncio.DatagramProtocol):
    """Receives datagrams from remote targets and forwards them back to the client."""

    def __init__(self, relay: "_ClientUDPRelay") -> None:
        self.relay = relay
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self.relay.send_to_client(data, addr)


class _ClientUDPRelay(asyncio.DatagramProtocol):
    """Handles SOCKS5 UDP ASSOCIATE packets from a single client."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        allowed_client_ip: str,
        config: Socks5Config,
        stats: ServerStats,
    ) -> None:
        self.loop = loop
        self.allowed_client_ip = allowed_client_ip
        self.config = config
        self.stats = stats
        self.client_transport: Optional[asyncio.DatagramTransport] = None
        self.client_addr: Optional[Tuple[str, int]] = None
        self.upstream_v4: Optional[asyncio.DatagramTransport] = None
        self.upstream_v6: Optional[asyncio.DatagramTransport] = None
        self._dns_cache: dict[str, Tuple[str, int, float]] = {}
        self._closed = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.client_transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if self._closed:
            return
        if self.allowed_client_ip and addr[0] != self.allowed_client_ip:
            return
        self.client_addr = addr

        parsed = _parse_udp_packet(data)
        if parsed is None:
            return
        atyp, host, port, payload = parsed
        self.stats.bytes_in += len(payload)

        if atyp == ATYP_DOMAIN:
            self.loop.create_task(self._resolve_and_send(host, port, payload))
        else:
            family = socket.AF_INET6 if atyp == ATYP_IPV6 else socket.AF_INET
            self._send_upstream(host, port, payload, family)

    async def _resolve_and_send(self, host: str, port: int, payload: bytes) -> None:
        now = time.monotonic()
        cached = self._dns_cache.get(host)
        if cached and cached[2] > now:
            ip, family, _ = cached
            self._send_upstream(ip, port, payload, family)
            return

        family_req = socket.AF_INET if self.config.ipv4_only else socket.AF_UNSPEC
        try:
            infos = await asyncio.wait_for(
                self.loop.getaddrinfo(host, port, family=family_req, type=socket.SOCK_DGRAM),
                timeout=self.config.timeout,
            )
            if not infos or self._closed:
                return
            fam, _, _, _, sockaddr = infos[0]
            ip = sockaddr[0]
            self._dns_cache[host] = (ip, fam, now + 60.0)
            self._send_upstream(ip, port, payload, fam)
        except Exception:
            self.stats.errors += 1

    def _send_upstream(self, ip: str, port: int, payload: bytes, family: int) -> None:
        if self._closed:
            return
        if family == socket.AF_INET6:
            if self.upstream_v6 is not None:
                try:
                    self.upstream_v6.sendto(payload, (ip, port))
                except OSError:
                    pass
            else:
                self.loop.create_task(self._ensure_v6_and_send(ip, port, payload))
        else:
            if self.upstream_v4 is not None:
                try:
                    self.upstream_v4.sendto(payload, (ip, port))
                except OSError:
                    pass

    async def _ensure_v6_and_send(self, ip: str, port: int, payload: bytes) -> None:
        if self._closed or self.config.ipv4_only:
            return
        if self.upstream_v6 is None:
            try:
                transport, _ = await self.loop.create_datagram_endpoint(
                    lambda: _UpstreamUDPProtocol(self),
                    family=socket.AF_INET6,
                )
                self.upstream_v6 = transport
            except OSError:
                return
        if not self._closed and self.upstream_v6 is not None:
            try:
                self.upstream_v6.sendto(payload, (ip, port))
            except OSError:
                pass

    def send_to_client(self, payload: bytes, remote_addr: Tuple[str, int]) -> None:
        if self._closed or self.client_transport is None or self.client_addr is None:
            return
        self.stats.bytes_out += len(payload)
        packet = _build_udp_packet(remote_addr[0], remote_addr[1], payload)
        try:
            self.client_transport.sendto(packet, self.client_addr)
        except OSError:
            pass

    def close(self) -> None:
        self._closed = True
        for transport in (self.client_transport, self.upstream_v4, self.upstream_v6):
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass


async def _handle_udp_associate(
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
    config: Socks5Config,
    stats: ServerStats,
    peer_ip: str,
) -> None:
    loop = asyncio.get_running_loop()
    local_sock = c_writer.get_extra_info("sockname")
    bind_ip = local_sock[0] if local_sock else "0.0.0.0"
    bind_family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET

    relay = _ClientUDPRelay(loop, peer_ip, config, stats)
    try:
        client_transport, _ = await loop.create_datagram_endpoint(
            lambda: relay,
            local_addr=(bind_ip, 0),
            family=bind_family,
        )
        upstream_v4, _ = await loop.create_datagram_endpoint(
            lambda: _UpstreamUDPProtocol(relay),
            family=socket.AF_INET,
        )
        relay.upstream_v4 = upstream_v4
    except OSError as exc:
        stats.errors += 1
        stats.add_event(f"[ERR] UDP bind failed: {exc}", config.plain_log)
        c_writer.write(_reply_packet(REP_GENERAL_FAILURE))
        await c_writer.drain()
        relay.close()
        return

    udp_sock = client_transport.get_extra_info("sockname")
    udp_host, udp_port = udp_sock[0], udp_sock[1]

    c_writer.write(_reply_packet(REP_SUCCEEDED, udp_host, udp_port))
    await c_writer.drain()

    stats.active_udp += 1
    stats.total_udp += 1
    stats.add_event(f"[UDP] {peer_ip} relay :{udp_port}", config.plain_log)

    try:
        while await c_reader.read(1024):
            pass
    except (ConnectionResetError, OSError, asyncio.CancelledError):
        pass
    finally:
        stats.active_udp = max(0, stats.active_udp - 1)
        relay.close()


async def handle_client(
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
    config: Socks5Config,
    stats: ServerStats,
) -> None:
    peer_info = c_writer.get_extra_info("peername")
    peer_ip = peer_info[0] if peer_info else ""
    peer = f"{peer_info[0]}:{peer_info[1]}" if peer_info else "unknown"
    r_writer: Optional[asyncio.StreamWriter] = None

    try:
        _enable_keepalive(c_writer)

        if not await _negotiate_auth(c_reader, c_writer, config, stats, peer):
            return

        try:
            cmd, target_host, target_port = await _read_target(c_reader)
        except NotImplementedError:
            c_writer.write(_reply_packet(REP_ADDRESS_TYPE_NOT_SUPPORTED))
            await c_writer.drain()
            return

        if cmd == CMD_UDP_ASSOCIATE:
            await _handle_udp_associate(c_reader, c_writer, config, stats, peer_ip)
            return

        if cmd != CMD_CONNECT:
            c_writer.write(_reply_packet(REP_COMMAND_NOT_SUPPORTED))
            await c_writer.drain()
            return

        family = socket.AF_INET if config.ipv4_only else socket.AF_UNSPEC
        try:
            r_reader, r_writer = await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port, family=family),
                timeout=config.timeout,
            )
            _enable_keepalive(r_writer)
        except ConnectionRefusedError:
            stats.errors += 1
            stats.add_event(f"[ERR] Refused {target_host}:{target_port}", config.plain_log)
            c_writer.write(_reply_packet(REP_CONNECTION_REFUSED))
            await c_writer.drain()
            return
        except (TimeoutError, asyncio.TimeoutError):
            stats.errors += 1
            stats.add_event(f"[ERR] Timeout {target_host}:{target_port}", config.plain_log)
            c_writer.write(_reply_packet(REP_GENERAL_FAILURE))
            await c_writer.drain()
            return
        except OSError as exc:
            stats.errors += 1
            stats.add_event(f"[ERR] {target_host}:{target_port} ({exc.strerror or exc})", config.plain_log)
            c_writer.write(_reply_packet(REP_GENERAL_FAILURE))
            await c_writer.drain()
            return

        sockname = r_writer.get_extra_info("sockname")
        bind_host, bind_port = (sockname[0], sockname[1]) if sockname else ("0.0.0.0", 0)
        c_writer.write(_reply_packet(REP_SUCCEEDED, bind_host, bind_port))
        await c_writer.drain()

        stats.active_tcp += 1
        stats.total_tcp += 1
        stats.add_event(f"[TCP] {target_host}:{target_port}", config.plain_log)

        try:
            await asyncio.gather(
                _pipe(c_reader, r_writer, config.buffer_size, stats, is_inbound=True),
                _pipe(r_reader, c_writer, config.buffer_size, stats, is_inbound=False),
                return_exceptions=True,
            )
        finally:
            stats.active_tcp = max(0, stats.active_tcp - 1)

    except (asyncio.IncompleteReadError, ConnectionResetError, OSError):
        pass
    except Exception as exc:
        stats.errors += 1
        stats.add_event(f"[ERR] Unexpected: {exc}", config.plain_log)
    finally:
        await _safe_close(r_writer)
        await _safe_close(c_writer)


class _TerminalUI:
    """Fixed-height dashboard + OLED screensaver.

    Uses a daemon thread for stdin reads so the asyncio event loop can NEVER
    block on a-Shell's virtual terminal fd.
    """

    def __init__(
        self,
        config: Socks5Config,
        stats: ServerStats,
        loop: asyncio.AbstractEventLoop,
        stop_event: asyncio.Event,
    ) -> None:
        self.config = config
        self.stats = stats
        self.loop = loop
        self.stop_event = stop_event
        self.last_interaction = time.monotonic()
        self.in_screensaver = False
        self._stop_input = threading.Event()
        self._orig_termios = None
        self._stdin_fd: Optional[int] = None
        self._blink_visible = True
        self._star_pos: Tuple[int, int] = (2, 2)
        self._last_star_move = 0.0
        self._force_redraw = True

    def _request_stop(self) -> None:
        self._stop_input.set()
        try:
            self.loop.call_soon_threadsafe(self.stop_event.set)
        except RuntimeError:
            pass

    def _input_worker(self) -> None:
        """Background daemon thread listening for keypresses, ANSI taps, Ctrl+C, or q."""
        while not self._stop_input.is_set():
            try:
                ch = sys.stdin.read(1)
            except Exception:
                return
            if not ch:
                return
            # Handle raw Ctrl+C (0x03) directly (a-Shell sends 0x03 on stdin in non-canonical mode)
            if ch == "\x03":
                self._request_stop()
                return
            self.last_interaction = time.monotonic()
            if self.in_screensaver:
                self.in_screensaver = False
                self._force_redraw = True
            elif ch in ("q", "Q"):
                self._request_stop()
                return

    def setup(self) -> None:
        if termios is not None and sys.stdin.isatty():
            try:
                self._stdin_fd = sys.stdin.fileno()
                self._orig_termios = termios.tcgetattr(self._stdin_fd)
                attrs = termios.tcgetattr(self._stdin_fd)
                attrs[3] &= ~(termios.ICANON | termios.ECHO)
                termios.tcsetattr(self._stdin_fd, termios.TCSANOW, attrs)
            except Exception:
                self._stdin_fd = None

        if sys.stdin.isatty():
            t = threading.Thread(target=self._input_worker, daemon=True)
            t.start()

        sys.stdout.write("\x1b[?1049h\x1b[2J\x1b[H\x1b[?25l\x1b[?1000h\x1b[?1006h")
        sys.stdout.flush()

    def teardown(self) -> None:
        self._stop_input.set()
        if self._orig_termios is not None and self._stdin_fd is not None and termios is not None:
            try:
                termios.tcsetattr(self._stdin_fd, termios.TCSANOW, self._orig_termios)
            except Exception:
                pass
        sys.stdout.write("\x1b[?1000l\x1b[?1006l\x1b[0m\x1b[?25h\x1b[?1049l\n")
        sys.stdout.flush()

    def _render_dashboard(self) -> None:
        auth_mode = "user/pass" if self.config.auth_required else "no-auth"
        ip_mode = "IPv4" if self.config.ipv4_only else "dual"
        term_cols = max(32, shutil.get_terminal_size(fallback=(48, 20)).columns)
        width = min(78, term_cols)

        lines = [
            f"SOCKS5 {self.config.host}:{self.config.port} | {auth_mode} | {ip_mode} | up {self.stats.uptime_str} | q:quit",
            f"In={self.stats.in_mb:.2f} MB  Out={self.stats.out_mb:.2f} MB | TCP:{self.stats.active_tcp}({self.stats.total_tcp}) UDP:{self.stats.active_udp}({self.stats.total_udp}) ERR:{self.stats.errors}",
            "-" * min(72, width),
        ]
        recent = list(self.stats.events)
        for i in range(self.config.log_lines):
            lines.append(recent[i][:width] if i < len(recent) else "")

        frame = "\x1b[H" + "\n".join(f"{line[:width]}\x1b[K" for line in lines) + "\x1b[J"
        sys.stdout.write(frame)
        sys.stdout.flush()

    def _render_screensaver(self) -> None:
        now = time.monotonic()
        size = shutil.get_terminal_size(fallback=(40, 20))
        max_row = max(2, size.lines - 1)
        max_col = max(2, size.columns - 1)

        if now - self._last_star_move >= 2.0:
            self._star_pos = (random.randint(1, max_row), random.randint(1, max_col))
            self._last_star_move = now
            self._blink_visible = True
        else:
            self._blink_visible = not self._blink_visible

        row, col = self._star_pos
        if self._blink_visible:
            frame = f"\x1b[2J\x1b[{row};{col}H\x1b[90m*\x1b[0m"
        else:
            frame = "\x1b[2J\x1b[H"
        sys.stdout.write(frame)
        sys.stdout.flush()

    async def run(self) -> None:
        self.setup()
        last_render = 0.0
        try:
            # Always draw dashboard immediately on startup
            self._render_dashboard()
            last_render = time.monotonic()
            self._force_redraw = False

            while True:
                now = time.monotonic()
                if (
                    self.config.screensaver_sec > 0
                    and not self.in_screensaver
                    and (now - self.last_interaction) >= self.config.screensaver_sec
                ):
                    self.in_screensaver = True
                    self._last_star_move = 0.0
                    self._force_redraw = True

                interval = 1.0 if self.in_screensaver else 0.5
                if self._force_redraw or (now - last_render) >= interval:
                    if self.in_screensaver:
                        self._render_screensaver()
                    else:
                        self._render_dashboard()
                    last_render = now
                    self._force_redraw = False

                await asyncio.sleep(0.2)
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            sys.stdout.write(f"\n[UI ERR] {exc}\n")
            sys.stdout.flush()
        finally:
            self.teardown()


async def run_server(config: Socks5Config) -> None:
    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()
    stats = ServerStats(max_events=config.log_lines)
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, config, stats),
        host=config.host,
        port=config.port,
        reuse_address=True,
    )

    stats.add_event(f"[SYS] Listening on {config.host}:{config.port} (TCP+UDP)", config.plain_log)

    ui_task: Optional[asyncio.Task[None]] = None
    if not config.plain_log and sys.stdout.isatty():
        ui = _TerminalUI(config, stats, loop, stop_event)
        ui_task = asyncio.create_task(ui.run())
    elif not config.plain_log:
        print(f"SOCKS5 listening on {config.host}:{config.port} (non-TTY, using plain log)", flush=True)
        config.plain_log = True

    try:
        async with server:
            await stop_event.wait()
    finally:
        if ui_task is not None:
            ui_task.cancel()
            await asyncio.gather(ui_task, return_exceptions=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Zero-dependency asyncio SOCKS5 proxy server with TCP+UDP, dashboard, and OLED screensaver."
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Bind address (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Bind port (default: {DEFAULT_PORT})",
    )
    parser.add_argument("--user", default=None, help="Optional username for RFC 1929 auth")
    parser.add_argument("--password", default=None, help="Optional password for RFC 1929 auth")
    parser.add_argument("--timeout", type=float, default=10.0, help="Upstream connect timeout in seconds")
    parser.add_argument(
        "--ipv4-only",
        action="store_true",
        help="Force IPv4 resolution (helps on flaky IPv6/tethering networks)",
    )
    parser.add_argument(
        "--lines",
        type=int,
        default=DEFAULT_LOG_LINES,
        help=f"Number of recent log lines in dashboard (default: {DEFAULT_LOG_LINES})",
    )
    parser.add_argument(
        "--screensaver",
        type=int,
        default=DEFAULT_SCREENSAVER_SEC,
        help=f"Idle seconds before OLED screensaver activates; 0 to disable (default: {DEFAULT_SCREENSAVER_SEC})",
    )
    parser.add_argument(
        "--plain",
        action="store_true",
        help="Disable fixed dashboard/screensaver and print plain scrolling logs",
    )
    args = parser.parse_args()
    if (args.user is None) != (args.password is None):
        parser.error("--user and --password must be provided together.")
    return args


def main() -> None:
    args = parse_args()
    config = Socks5Config(
        host=args.host,
        port=args.port,
        username=args.user,
        password=args.password,
        timeout=args.timeout,
        ipv4_only=args.ipv4_only,
        log_lines=args.lines,
        plain_log=args.plain,
        screensaver_sec=args.screensaver,
    )
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    task = loop.create_task(run_server(config))
    try:
        loop.run_until_complete(task)
    except KeyboardInterrupt:
        task.cancel()
        try:
            loop.run_until_complete(asyncio.gather(task, return_exceptions=True))
        except Exception:
            pass
        print("\nServer stopped.")
    finally:
        try:
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.run_until_complete(loop.shutdown_default_executor())
        except Exception:
            pass
        loop.close()


if __name__ == "__main__":
    main()

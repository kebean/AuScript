#!/usr/bin/env python3
"""
Lightweight SOCKS5 server (RFC 1928 / RFC 1929) for iOS a-Shell / a-Shell mini.
- Standard library only (asyncio)
- TCP CONNECT (CMD=1) & UDP ASSOCIATE (CMD=3)
- Optional username/password auth, --ipv4-only, TCP keepalive, half-close
- 10-line fixed ANSI dashboard (alternate screen buffer) & OLED screensaver
- Safe forced shutdown (no hang on active clients, no pending task warnings)
"""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from dataclasses import dataclass
import os
import random
import select
import shutil
import signal
import socket
import struct
import sys
import threading
import time
from typing import Optional

try:
    import termios
except ImportError:
    termios = None  # Windows 등 비-POSIX 환경 대응

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 9876

SOCKS_VERSION = 5
AUTH_NO_AUTH = 0x00
AUTH_USER_PASS = 0x02
AUTH_NO_ACCEPTABLE = 0xFF

CMD_CONNECT = 0x01
CMD_UDP_ASSOCIATE = 0x03

ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCEEDED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_HOST_UNREACHABLE = 0x04
REP_CONNECTION_REFUSED = 0x05
REP_CMD_NOT_SUPPORTED = 0x07
REP_ATYP_NOT_SUPPORTED = 0x08


@dataclass
class Socks5Config:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    username: Optional[str] = None
    password: Optional[str] = None
    ipv4_only: bool = False
    connect_timeout: float = 10.0
    lines: int = 10
    screensaver: int = 60
    plain: bool = False


class Stats:
    def __init__(self, max_logs: int = 10, plain: bool = False):
        self.in_bytes = 0
        self.out_bytes = 0
        self.tcp_active = 0
        self.tcp_total = 0
        self.udp_active = 0
        self.udp_total = 0
        self.errors = 0
        self.plain = plain
        self.logs: deque[str] = deque(maxlen=max(1, max_logs))
        self.start_time = time.monotonic()

    def log(self, tag: str, message: str) -> None:
        ts = time.strftime("%H:%M:%S")
        line = f"{ts} [{tag}] {message}"
        if self.plain:
            print(line, flush=True)
        else:
            self.logs.append(line)

    @staticmethod
    def _fmt_mb(num_bytes: int) -> str:
        return f"{num_bytes / (1024 * 1024):.2f} MB"

    def traffic_str(self) -> str:
        return f"In={self._fmt_mb(self.in_bytes)}  Out={self._fmt_mb(self.out_bytes)}"


def enable_tcp_keepalive(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
        elif hasattr(socket, "TCP_KEEPALIVE"):  # macOS / iOS
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPALIVE, 30)
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except OSError:
        pass


def pack_socks_address(host: str, port: int) -> bytes:
    try:
        packed = socket.inet_pton(socket.AF_INET, host)
        return bytes([ATYP_IPV4]) + packed + struct.pack("!H", port)
    except OSError:
        pass
    try:
        packed = socket.inet_pton(socket.AF_INET6, host)
        return bytes([ATYP_IPV6]) + packed + struct.pack("!H", port)
    except OSError:
        host_bytes = host.encode("utf-8")[:255]
        return bytes([ATYP_DOMAIN, len(host_bytes)]) + host_bytes + struct.pack("!H", port)


def build_reply(rep: int, bind_host: str = "0.0.0.0", bind_port: int = 0) -> bytes:
    return bytes([SOCKS_VERSION, rep, 0x00]) + pack_socks_address(bind_host, bind_port)


def parse_udp_packet(data: bytes) -> Optional[tuple[str, int, bytes]]:
    if len(data) < 4:
        return None
    frag = data[2]
    if frag != 0:
        return None
    atyp = data[3]
    offset = 4
    if atyp == ATYP_IPV4:
        if len(data) < offset + 6:
            return None
        host = socket.inet_ntop(socket.AF_INET, data[offset : offset + 4])
        offset += 4
    elif atyp == ATYP_DOMAIN:
        if len(data) < offset + 1:
            return None
        dlen = data[offset]
        offset += 1
        if len(data) < offset + dlen + 2:
            return None
        host = data[offset : offset + dlen].decode("utf-8", errors="replace")
        offset += dlen
    elif atyp == ATYP_IPV6:
        if len(data) < offset + 18:
            return None
        host = socket.inet_ntop(socket.AF_INET6, data[offset : offset + 16])
        offset += 16
    else:
        return None
    (port,) = struct.unpack("!H", data[offset : offset + 2])
    payload = data[offset + 2 :]
    return host, port, payload


class _UDPRemoteProtocol(asyncio.DatagramProtocol):
    def __init__(self, session: "UDPRelaySession"):
        self.session = session

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.session.on_remote_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        pass


class _UDPClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, session: "UDPRelaySession"):
        self.session = session

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.session.on_client_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        pass


class UDPRelaySession:
    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        stats: Stats,
        ipv4_only: bool,
        allowed_client_ip: str,
        active_tasks: set[asyncio.Task],
    ):
        self.loop = loop
        self.stats = stats
        self.ipv4_only = ipv4_only
        self.allowed_client_ip = allowed_client_ip
        self.active_tasks = active_tasks
        self.client_transport: Optional[asyncio.DatagramTransport] = None
        self.remote_transport: Optional[asyncio.DatagramTransport] = None
        self.client_addr: Optional[tuple[str, int]] = None
        self._closed = False

    def on_client_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._closed or self.remote_transport is None:
            return
        if self.allowed_client_ip and addr[0] != self.allowed_client_ip:
            return
        self.client_addr = addr
        parsed = parse_udp_packet(data)
        if parsed is None:
            return
        dst_host, dst_port, payload = parsed
        self.stats.out_bytes += len(payload)

        # IP 주소면 바로 전송, 도메인이면 비동기 해석 후 전송
        try:
            socket.inet_pton(socket.AF_INET, dst_host)
            self.remote_transport.sendto(payload, (dst_host, dst_port))
            return
        except OSError:
            pass
        if not self.ipv4_only:
            try:
                socket.inet_pton(socket.AF_INET6, dst_host)
                self.remote_transport.sendto(payload, (dst_host, dst_port))
                return
            except OSError:
                pass

        task = self.loop.create_task(self._resolve_and_send(dst_host, dst_port, payload))
        self.active_tasks.add(task)
        task.add_done_callback(self.active_tasks.discard)

    async def _resolve_and_send(self, host: str, port: int, payload: bytes) -> None:
        if self._closed or self.remote_transport is None:
            return
        try:
            family = socket.AF_INET if self.ipv4_only else socket.AF_UNSPEC
            infos = await self.loop.getaddrinfo(host, port, family=family, type=socket.SOCK_DGRAM)
            if infos and not self._closed and self.remote_transport is not None:
                target = infos[0][4][:2]
                self.remote_transport.sendto(payload, target)
        except Exception:
            pass

    def on_remote_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._closed or self.client_transport is None or self.client_addr is None:
            return
        self.stats.in_bytes += len(data)
        header = b"\x00\x00\x00" + pack_socks_address(addr[0], addr[1])
        try:
            self.client_transport.sendto(header + data, self.client_addr)
        except OSError:
            pass

    def close(self) -> None:
        self._closed = True
        for tr in (self.client_transport, self.remote_transport):
            if tr is not None:
                try:
                    tr.close()
                except Exception:
                    pass
        self.client_transport = None
        self.remote_transport = None


class DashboardUI:
    def __init__(
        self,
        config: Socks5Config,
        stats: Stats,
        stop_event: asyncio.Event,
        loop: asyncio.AbstractEventLoop,
    ):
        self.config = config
        self.stats = stats
        self.stop_event = stop_event
        self.loop = loop
        self.enabled = (not config.plain) and sys.stdout.isatty() and sys.stdin.isatty()
        self.screensaver_active = False
        self.last_activity = time.monotonic()
        self._last_star_time = 0.0
        self._old_termios = None
        self._input_stop = threading.Event()
        self._input_thread: Optional[threading.Thread] = None

    def setup(self) -> None:
        if not self.enabled:
            return
        if termios is not None:
            try:
                fd = sys.stdin.fileno()
                self._old_termios = termios.tcgetattr(fd)
                new = termios.tcgetattr(fd)
                # 비정규 입력 + 에코 해제 + ISIG 해제(\x03을 직접 수신)
                new[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG)
                new[6][termios.VMIN] = 1
                new[6][termios.VTIME] = 0
                termios.tcsetattr(fd, termios.TCSADRAIN, new)
            except Exception:
                self._old_termios = None

        # 대체 화면 버퍼 + 커서 숨김 + 마우스(탭) 이벤트 활성화
        sys.stdout.write("\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h\x1b[2J\x1b[H")
        sys.stdout.flush()
        self.render_dashboard()

        self._input_thread = threading.Thread(
            target=self._input_worker, name="stdin-watcher", daemon=True
        )
        self._input_thread.start()

    def teardown(self) -> None:
        self._input_stop.set()
        if not self.enabled:
            return
        if termios is not None and self._old_termios is not None:
            try:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, self._old_termios)
            except Exception:
                pass
            self._old_termios = None
        # 마우스 해제 + 커서 복원 + 원래 터미널 화면 복귀
        sys.stdout.write("\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l")
        sys.stdout.flush()

    def _input_worker(self) -> None:
        fd = sys.stdin.fileno()
        while not self._input_stop.is_set():
            try:
                rlist, _, _ = select.select([fd], [], [], 0.2)
                if not rlist:
                    continue
                data = os.read(fd, 64)
                if not data:
                    continue
                self.loop.call_soon_threadsafe(self._handle_input_bytes, data)
            except Exception:
                break

    def _handle_input_bytes(self, data: bytes) -> None:
        # Ctrl+C (\x03)는 스크린세이버 여부와 무관하게 즉시 종료
        if b"\x03" in data:
            self.stop_event.set()
            return

        self.last_activity = time.monotonic()

        # 스크린세이버 중이면 첫 입력/탭으로 대시보드 복귀
        if self.screensaver_active:
            self.screensaver_active = False
            self.render_dashboard()
            return

        # 대시보드 상태에서 q/Q 입력 시 정상 종료
        if b"q" in data or b"Q" in data:
            self.stop_event.set()

    def render_dashboard(self) -> None:
        if not self.enabled or self.screensaver_active:
            return
        cols = max(30, shutil.get_terminal_size(fallback=(60, 20)).columns)
        auth_label = "AUTH" if self.config.username else "NO-AUTH"
        ip_label = "IPv4" if self.config.ipv4_only else "IPv4/6"
        header1 = f"SOCKS5 {self.config.host}:{self.config.port} [{auth_label}|{ip_label}] (q: quit)"
        header2 = (
            f"Traffic: {self.stats.traffic_str()} | "
            f"TCP:{self.stats.tcp_active}/{self.stats.tcp_total} "
            f"UDP:{self.stats.udp_active}/{self.stats.udp_total} "
            f"ERR:{self.stats.errors}"
        )
        sep = "-" * min(cols, 72)

        buf = ["\x1b[H"]
        for line in (header1, header2, sep):
            buf.append(f"{line[:cols]}\x1b[K\n")

        logs = list(self.stats.logs)
        for i in range(self.config.lines):
            text = logs[i][:cols] if i < len(logs) else ""
            buf.append(f"{text}\x1b[K\n")
        buf.append("\x1b[J")
        sys.stdout.write("".join(buf))
        sys.stdout.flush()

    def render_screensaver(self) -> None:
        if not self.enabled:
            return
        size = shutil.get_terminal_size(fallback=(40, 20))
        row = random.randint(2, max(2, size.lines - 1))
        col = random.randint(2, max(2, size.columns - 1))
        # 화면 비우고 어두운 회색(*) 1개만 랜덤 위치에 출력
        sys.stdout.write(f"\x1b[2J\x1b[{row};{col}H\x1b[90m*\x1b[0m")
        sys.stdout.flush()

    async def run(self) -> None:
        if not self.enabled:
            return
        try:
            while not self.stop_event.is_set():
                now = time.monotonic()
                if (
                    self.config.screensaver > 0
                    and not self.screensaver_active
                    and (now - self.last_activity) >= self.config.screensaver
                ):
                    self.screensaver_active = True
                    self._last_star_time = 0.0

                if self.screensaver_active:
                    if now - self._last_star_time >= 2.0:
                        self.render_screensaver()
                        self._last_star_time = now
                else:
                    self.render_dashboard()

                try:
                    await asyncio.wait_for(self.stop_event.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    pass
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            self.stats.log("UI ERR", f"{type(exc).__name__}: {exc}")


class Socks5Server:
    def __init__(self, config: Socks5Config):
        self.config = config
        self.stats = Stats(max_logs=config.lines, plain=config.plain)
        self.stop_event = asyncio.Event()
        self.active_tasks: set[asyncio.Task] = set()
        self.active_writers: set[asyncio.StreamWriter] = set()
        self.active_udp_sessions: set[UDPRelaySession] = set()

    def _client_connected_cb(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.active_writers.add(writer)
        task = asyncio.create_task(self.handle_client(reader, writer))
        self.active_tasks.add(task)

        def _cleanup(t: asyncio.Task) -> None:
            self.active_tasks.discard(t)
            self.active_writers.discard(writer)

        task.add_done_callback(_cleanup)

    async def _pipe(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        is_outbound: bool,
    ) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                if is_outbound:
                    self.stats.out_bytes += len(data)
                else:
                    self.stats.in_bytes += len(data)
                writer.write(data)
                await writer.drain()
            if writer.can_write_eof():
                try:
                    writer.write_eof()
                except Exception:
                    pass
        except (ConnectionResetError, BrokenPipeError, OSError, asyncio.CancelledError):
            pass

    async def _authenticate(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer_ip: str
    ) -> bool:
        ver, nmethods = await reader.readexactly(2)
        if ver != SOCKS_VERSION:
            return False
        methods = await reader.readexactly(nmethods)

        require_auth = self.config.username is not None
        if require_auth:
            if AUTH_USER_PASS not in methods:
                writer.write(bytes([SOCKS_VERSION, AUTH_NO_ACCEPTABLE]))
                await writer.drain()
                self.stats.errors += 1
                self.stats.log("AUTH", f"{peer_ip} no user/pass method")
                return False
            writer.write(bytes([SOCKS_VERSION, AUTH_USER_PASS]))
            await writer.drain()

            sub_ver, ulen = await reader.readexactly(2)
            uname = (await reader.readexactly(ulen)).decode("utf-8", errors="replace")
            plen = (await reader.readexactly(1))[0]
            passwd = (await reader.readexactly(plen)).decode("utf-8", errors="replace")

            if sub_ver == 1 and uname == self.config.username and passwd == (self.config.password or ""):
                writer.write(b"\x01\x00")
                await writer.drain()
                return True
            writer.write(b"\x01\x01")
            await writer.drain()
            self.stats.errors += 1
            self.stats.log("AUTH", f"{peer_ip} failed ({uname})")
            return False

        if AUTH_NO_AUTH not in methods:
            writer.write(bytes([SOCKS_VERSION, AUTH_NO_ACCEPTABLE]))
            await writer.drain()
            return False
        writer.write(bytes([SOCKS_VERSION, AUTH_NO_AUTH]))
        await writer.drain()
        return True

    async def _read_address(self, reader: asyncio.StreamReader, atyp: int) -> Optional[tuple[str, int]]:
        if atyp == ATYP_IPV4:
            addr = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
        elif atyp == ATYP_DOMAIN:
            dlen = (await reader.readexactly(1))[0]
            addr = (await reader.readexactly(dlen)).decode("utf-8", errors="replace")
        elif atyp == ATYP_IPV6:
            addr = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
        else:
            return None
        (port,) = struct.unpack("!H", await reader.readexactly(2))
        return addr, port

    async def _handle_tcp_connect(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
        dst_addr: str,
        dst_port: int,
    ) -> None:
        r_writer: Optional[asyncio.StreamWriter] = None
        family = socket.AF_INET if self.config.ipv4_only else 0
        try:
            r_reader, r_writer = await asyncio.wait_for(
                asyncio.open_connection(dst_addr, dst_port, family=family),
                timeout=self.config.connect_timeout,
            )
            self.active_writers.add(r_writer)
            enable_tcp_keepalive(r_writer)
        except Exception as exc:
            self.stats.errors += 1
            self.stats.log("ERR", f"TCP {dst_addr}:{dst_port} ({type(exc).__name__})")
            c_writer.write(build_reply(REP_CONNECTION_REFUSED))
            await c_writer.drain()
            return

        self.stats.tcp_total += 1
        self.stats.tcp_active += 1
        self.stats.log("TCP", f"-> {dst_addr}:{dst_port}")
        try:
            bind_sock = r_writer.get_extra_info("sockname") or ("0.0.0.0", 0)
            c_writer.write(build_reply(REP_SUCCEEDED, bind_sock[0], bind_sock[1]))
            await c_writer.drain()

            t1 = asyncio.create_task(self._pipe(c_reader, r_writer, is_outbound=True))
            t2 = asyncio.create_task(self._pipe(r_reader, c_writer, is_outbound=False))
            self.active_tasks.update((t1, t2))
            try:
                await asyncio.gather(t1, t2, return_exceptions=True)
            finally:
                for t in (t1, t2):
                    if not t.done():
                        t.cancel()
                    self.active_tasks.discard(t)
        finally:
            self.stats.tcp_active = max(0, self.stats.tcp_active - 1)
            if r_writer is not None:
                self.active_writers.discard(r_writer)
                try:
                    r_writer.close()
                    await asyncio.wait_for(r_writer.wait_closed(), timeout=0.5)
                except Exception:
                    pass

    async def _handle_udp_associate(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
        peer_ip: str,
    ) -> None:
        loop = asyncio.get_running_loop()
        local_sock = c_writer.get_extra_info("sockname")
        bind_ip = local_sock[0] if local_sock else "0.0.0.0"

        session = UDPRelaySession(
            loop=loop,
            stats=self.stats,
            ipv4_only=self.config.ipv4_only,
            allowed_client_ip=peer_ip,
            active_tasks=self.active_tasks,
        )
        try:
            client_family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
            c_tr, _ = await loop.create_datagram_endpoint(
                lambda: _UDPClientProtocol(session),
                local_addr=(bind_ip, 0),
                family=client_family,
            )
            remote_family = socket.AF_INET if self.config.ipv4_only else socket.AF_INET
            r_tr, _ = await loop.create_datagram_endpoint(
                lambda: _UDPRemoteProtocol(session),
                local_addr=("0.0.0.0", 0),
                family=remote_family,
            )
            session.client_transport = c_tr
            session.remote_transport = r_tr
        except Exception as exc:
            session.close()
            self.stats.errors += 1
            self.stats.log("ERR", f"UDP bind fail ({type(exc).__name__})")
            c_writer.write(build_reply(REP_GENERAL_FAILURE))
            await c_writer.drain()
            return

        self.active_udp_sessions.add(session)
        self.stats.udp_total += 1
        self.stats.udp_active += 1
        udp_port = session.client_transport.get_extra_info("sockname")[1]
        self.stats.log("UDP", f"{peer_ip} relay :{udp_port}")

        try:
            c_writer.write(build_reply(REP_SUCCEEDED, bind_ip, udp_port))
            await c_writer.drain()
            # TCP 제어 연결이 닫히거나 서버 종료 시까지 대기
            while not self.stop_event.is_set():
                chunk = await c_reader.read(1024)
                if not chunk:
                    break
        except (asyncio.CancelledError, ConnectionResetError, OSError):
            pass
        finally:
            self.stats.udp_active = max(0, self.stats.udp_active - 1)
            self.active_udp_sessions.discard(session)
            session.close()

    async def handle_client(
        self, c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter
    ) -> None:
        peer = c_writer.get_extra_info("peername")
        peer_ip = peer[0] if peer else ""
        enable_tcp_keepalive(c_writer)
        try:
            if not await self._authenticate(c_reader, c_writer, peer_ip):
                return

            ver, cmd, _, atyp = await c_reader.readexactly(4)
            if ver != SOCKS_VERSION:
                return

            target = await self._read_address(c_reader, atyp)
            if target is None:
                c_writer.write(build_reply(REP_ATYP_NOT_SUPPORTED))
                await c_writer.drain()
                return

            dst_addr, dst_port = target
            if cmd == CMD_CONNECT:
                await self._handle_tcp_connect(c_reader, c_writer, dst_addr, dst_port)
            elif cmd == CMD_UDP_ASSOCIATE:
                await self._handle_udp_associate(c_reader, c_writer, peer_ip)
            else:
                self.stats.errors += 1
                self.stats.log("ERR", f"Unsupported CMD={cmd}")
                c_writer.write(build_reply(REP_CMD_NOT_SUPPORTED))
                await c_writer.drain()
        except (
            asyncio.IncompleteReadError,
            ConnectionResetError,
            BrokenPipeError,
            OSError,
            asyncio.CancelledError,
        ):
            pass
        finally:
            self.active_writers.discard(c_writer)
            try:
                c_writer.close()
                await asyncio.wait_for(c_writer.wait_closed(), timeout=0.5)
            except Exception:
                pass

    async def serve(self) -> None:
        loop = asyncio.get_running_loop()
        server = await asyncio.start_server(
            self._client_connected_cb, self.config.host, self.config.port
        )
        ui = DashboardUI(self.config, self.stats, self.stop_event, loop)
        ui.setup()
        self.stats.log("SYS", f"Listening on {self.config.host}:{self.config.port}")

        ui_task = asyncio.create_task(ui.run())

        try:
            await self.stop_event.wait()
        finally:
            # 1) 새 연결 수락 중단
            server.close()

            # 2) 이미 연결된 클라이언트 TCP 소켓 즉시 강제 종료
            if hasattr(server, "abort_clients"):
                server.abort_clients()
            for w in list(self.active_writers):
                try:
                    w.close()
                except Exception:
                    pass

            # 3) 열려 있는 UDP 릴레이 세션 즉시 종료
            for sess in list(self.active_udp_sessions):
                sess.close()
            self.active_udp_sessions.clear()

            # 4) UI 및 실행 중인 모든 중계 태스크 취소 후 대기
            ui_task.cancel()
            tasks_to_cancel = list(self.active_tasks) + [ui_task]
            for t in tasks_to_cancel:
                if not t.done():
                    t.cancel()
            if tasks_to_cancel:
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*tasks_to_cancel, return_exceptions=True),
                        timeout=1.5,
                    )
                except asyncio.TimeoutError:
                    pass

            # 5) wait_closed() 무한 대기 방지 타임아웃
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=1.0)
            except asyncio.TimeoutError:
                pass

            ui.teardown()


def parse_args() -> Socks5Config:
    parser = argparse.ArgumentParser(description="Lightweight SOCKS5 server for iOS a-Shell")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind address (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT})")
    parser.add_argument("--user", default=None, help="Optional SOCKS5 username")
    parser.add_argument("--password", default=None, help="Optional SOCKS5 password")
    parser.add_argument("--ipv4-only", action="store_true", help="Force IPv4 for outbound connections")
    parser.add_argument("--timeout", type=float, default=10.0, help="Outbound connect timeout (sec)")
    parser.add_argument("--lines", type=int, default=10, help="Dashboard log line count (default: 10)")
    parser.add_argument("--screensaver", type=int, default=60, help="OLED screensaver idle sec (0=off)")
    parser.add_argument("--plain", action="store_true", help="Disable ANSI dashboard and use plain logs")
    args = parser.parse_args()
    return Socks5Config(
        host=args.host,
        port=args.port,
        username=args.user,
        password=args.password,
        ipv4_only=args.ipv4_only,
        connect_timeout=args.timeout,
        lines=args.lines,
        screensaver=args.screensaver,
        plain=args.plain,
    )


def main() -> None:
    config = parse_args()
    srv = Socks5Server(config)

    # a-Shell mini의 Python 3.13 재사용 구조에서 스레드 꼬임 방지를 위해 루프를 명시 관리
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def _on_signal(*_args) -> None:
        loop.call_soon_threadsafe(srv.stop_event.set)

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_signal)
            except Exception:
                pass

    try:
        loop.run_until_complete(srv.serve())
    except KeyboardInterrupt:
        pass
    finally:
        # 이벤트 루프 종료 전 잔여 pending 태스크 일괄 취소 및 수거
        pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
        for t in pending:
            t.cancel()
        if pending:
            try:
                loop.run_until_complete(
                    asyncio.wait_for(
                        asyncio.gather(*pending, return_exceptions=True),
                        timeout=1.5,
                    )
                )
            except Exception:
                pass
        try:
            loop.run_until_complete(loop.shutdown_asyncgens())
        except Exception:
            pass
        try:
            loop.run_until_complete(loop.shutdown_default_executor())
        except Exception:
            pass
        loop.close()
        print("Server stopped.")


if __name__ == "__main__":
    main()

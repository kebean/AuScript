#!/usr/bin/env python3
"""Lightweight, zero-dependency asyncio SOCKS5 proxy server (RFC 1928 / RFC 1929).

Supports:
- TCP CONNECT for IPv4, IPv6, and domain names
- Optional username/password authentication (RFC 1929)
- Half-close (EOF) safe bidirectional relaying
- Optional IPv4-only upstream resolution (useful on flaky IPv6/tethering links)
- Configurable connect timeout, TCP keepalive, and logging level
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import socket
import struct
from typing import Optional

SOCKS_VERSION = 5
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 9876

# Auth methods (RFC 1928)
AUTH_NONE = 0x00
AUTH_USERPASS = 0x02
AUTH_NO_ACCEPTABLE = 0xFF

# Commands
CMD_CONNECT = 0x01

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

logger = logging.getLogger("socks5")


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
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.timeout = timeout
        self.ipv4_only = ipv4_only
        self.buffer_size = buffer_size

    @property
    def auth_required(self) -> bool:
        return self.username is not None and self.password is not None


def _reply_packet(rep: int, bind_host: str = "0.0.0.0", bind_port: int = 0) -> bytes:
    """Build a SOCKS5 reply packet."""
    try:
        packed_ip = socket.inet_pton(socket.AF_INET, bind_host)
        return struct.pack("!BBBB", SOCKS_VERSION, rep, 0x00, ATYP_IPV4) + packed_ip + struct.pack("!H", bind_port)
    except OSError:
        try:
            packed_ip = socket.inet_pton(socket.AF_INET6, bind_host)
            return struct.pack("!BBBB", SOCKS_VERSION, rep, 0x00, ATYP_IPV6) + packed_ip + struct.pack("!H", bind_port)
        except OSError:
            return struct.pack("!BBBB", SOCKS_VERSION, rep, 0x00, ATYP_IPV4) + b"\x00" * 6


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
) -> None:
    """Relay bytes one way, propagating EOF cleanly before closing."""
    try:
        while data := await reader.read(buffer_size):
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
    peer: str,
) -> bool:
    ver, nmethods = await reader.readexactly(2)
    if ver != SOCKS_VERSION:
        logger.debug("[%s] Non-SOCKS5 handshake (ver=%s)", peer, ver)
        return False

    methods = await reader.readexactly(nmethods)

    if config.auth_required:
        if AUTH_USERPASS not in methods:
            writer.write(bytes((SOCKS_VERSION, AUTH_NO_ACCEPTABLE)))
            await writer.drain()
            logger.warning("[%s] Client did not offer username/password auth", peer)
            return False

        writer.write(bytes((SOCKS_VERSION, AUTH_USERPASS)))
        await writer.drain()

        # RFC 1929 subnegotiation: VER(1) | ULEN(1) | UNAME | PLEN(1) | PASSWD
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
        logger.warning("[%s] Authentication failed for user=%r", peer, uname)
        return False

    if AUTH_NONE not in methods:
        writer.write(bytes((SOCKS_VERSION, AUTH_NO_ACCEPTABLE)))
        await writer.drain()
        logger.warning("[%s] Client did not offer no-auth method", peer)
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


async def handle_client(
    c_reader: asyncio.StreamReader,
    c_writer: asyncio.StreamWriter,
    config: Socks5Config,
) -> None:
    peer_info = c_writer.get_extra_info("peername")
    peer = f"{peer_info[0]}:{peer_info[1]}" if peer_info else "unknown"
    r_writer: Optional[asyncio.StreamWriter] = None

    try:
        _enable_keepalive(c_writer)

        if not await _negotiate_auth(c_reader, c_writer, config, peer):
            return

        try:
            cmd, target_host, target_port = await _read_target(c_reader)
        except NotImplementedError as exc:
            logger.warning("[%s] %s", peer, exc)
            c_writer.write(_reply_packet(REP_ADDRESS_TYPE_NOT_SUPPORTED))
            await c_writer.drain()
            return

        if cmd != CMD_CONNECT:
            logger.warning("[%s] Unsupported CMD=%s (only CONNECT=1 is supported)", peer, cmd)
            c_writer.write(_reply_packet(REP_COMMAND_NOT_SUPPORTED))
            await c_writer.drain()
            return

        logger.info("[%s] CONNECT %s:%d", peer, target_host, target_port)

        family = socket.AF_INET if config.ipv4_only else socket.AF_UNSPEC
        try:
            r_reader, r_writer = await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port, family=family),
                timeout=config.timeout,
            )
            _enable_keepalive(r_writer)
        except ConnectionRefusedError:
            logger.warning("[%s] Refused: %s:%d", peer, target_host, target_port)
            c_writer.write(_reply_packet(REP_CONNECTION_REFUSED))
            await c_writer.drain()
            return
        except (TimeoutError, asyncio.TimeoutError):
            logger.warning("[%s] Timeout: %s:%d", peer, target_host, target_port)
            c_writer.write(_reply_packet(REP_GENERAL_FAILURE))
            await c_writer.drain()
            return
        except OSError as exc:
            logger.warning("[%s] Connect failed %s:%d: %s", peer, target_host, target_port, exc)
            c_writer.write(_reply_packet(REP_GENERAL_FAILURE))
            await c_writer.drain()
            return

        sockname = r_writer.get_extra_info("sockname")
        bind_host, bind_port = (sockname[0], sockname[1]) if sockname else ("0.0.0.0", 0)
        c_writer.write(_reply_packet(REP_SUCCEEDED, bind_host, bind_port))
        await c_writer.drain()

        await asyncio.gather(
            _pipe(c_reader, r_writer, config.buffer_size),
            _pipe(r_reader, c_writer, config.buffer_size),
            return_exceptions=True,
        )
        logger.debug("[%s] Closed %s:%d", peer, target_host, target_port)

    except (asyncio.IncompleteReadError, ConnectionResetError, OSError) as exc:
        logger.debug("[%s] Session ended: %s", peer, exc)
    except Exception:
        logger.exception("[%s] Unexpected error", peer)
    finally:
        await _safe_close(r_writer)
        await _safe_close(c_writer)


async def run_server(config: Socks5Config) -> None:
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, config),
        host=config.host,
        port=config.port,
        reuse_address=True,
    )
    auth_mode = "username/password" if config.auth_required else "no-auth"
    ip_mode = "IPv4-only" if config.ipv4_only else "dual-stack"
    logger.info(
        "SOCKS5 server listening on %s:%d (auth=%s, mode=%s, timeout=%.1fs)",
        config.host,
        config.port,
        auth_mode,
        ip_mode,
        config.timeout,
    )
    async with server:
        await server.serve_forever()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Zero-dependency asyncio SOCKS5 proxy server (RFC 1928 / RFC 1929)."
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
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity (default: INFO)",
    )
    args = parser.parse_args()
    if (args.user is None) != (args.password is None):
        parser.error("--user and --password must be provided together.")
    return args


def main() -> None:
    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    config = Socks5Config(
        host=args.host,
        port=args.port,
        username=args.user,
        password=args.password,
        timeout=args.timeout,
        ipv4_only=args.ipv4_only,
    )
    try:
        asyncio.run(run_server(config))
    except KeyboardInterrupt:
        logger.info("Server stopped by user.")


if __name__ == "__main__":
    main()
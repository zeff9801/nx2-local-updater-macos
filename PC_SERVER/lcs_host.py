#!/usr/bin/env python3
"""nn::lcs (LcsHost) lobby control server on TCP 55555 (0xD903).

Pairs with:
  - Layer 1: kinnay/LDN AP hosting (using build_lcs_advertise_data())
  - Layer 3: nx2_pc_server.py --nim-only (TCP 55556 contents delivery)

Pure Python 3 standard library. Zero embedded keys or Nintendo assets.
"""

from __future__ import annotations

import argparse
import logging
import socket
import struct
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

LOG = logging.getLogger("lcs_host")

LCS_CTRL_PORT = 55555       # 0xD903 (nim delivery runs on 55556 / 0xD904)
LCS_PROTO_TAG = 0x10

MSG_CLIENT_JOIN = 0x05
MSG_CLIENT_LEAVE = 0x06
MSG_HOST_JOIN_ACK = 0x07
MSG_HOST_ERROR = 0x08
MSG_HOST_LOBBY_STATE = 0x09
MSG_HOST_START_COMM = 0x0A
MSG_HOST_PHASE = 0x0C
MSG_CLIENT_PHASE_ACK = 0x0D
MSG_HOST_ASSIGN_SENDER = 0x0E
MSG_HOST_ASSIGN_SYSUPDATE_RECV = 0x10
MSG_CLIENT_ASSIGN_ACK = 0x11
MSG_CLIENT_RESYNC_JOIN = 0x18
MSG_CLIENT_READY_ACK = 0x1A

LCS_HDR_STRUCT = struct.Struct(">BBHI")  # byte[0]=0x10, byte[1]=msg_id, pad(2), payload_len(be32)
# Pack explicitly as <BBH then >I -> use "!BBHI" (big-endian u8,u8,u16,u32; u16 pad is 0).


def pack_lcs_message(msg_id: int, payload: bytes) -> bytes:
    """Wrap payload with the 8-byte nn::lcs TCP header."""
    hdr = struct.pack("!BBHI", LCS_PROTO_TAG, msg_id, 0, len(payload))
    return hdr + payload


def recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            if not buf:
                return None
            raise EOFError(f"Short read ({len(buf)}/{n} bytes)")
        buf.extend(chunk)
    return bytes(buf)


def recv_lcs_message(sock: socket.socket) -> tuple[int, bytes] | None:
    """Read one framed nn::lcs message from TCP."""
    hdr = recv_exact(sock, 8)
    if hdr is None:
        return None
    tag, msg_id, _pad, payload_len = struct.unpack("!BBHI", hdr)
    if tag != LCS_PROTO_TAG:
        raise ValueError(f"Unexpected LCS protocol tag 0x{tag:02x}")
    if payload_len > 1024 * 1024:
        raise ValueError(f"Suspicious LCS payload length {payload_len}")
    payload = recv_exact(sock, payload_len) if payload_len > 0 else b""
    if payload is None and payload_len > 0:
        raise EOFError("EOF while reading LCS payload")
    return msg_id, (payload or b"")


def build_lcs_advertise_data(
    nickname: str = "PCUpdater",
    session_token: int = 0x2B38E6C3,
    accept_join: bool = True,
    current_members: int = 1,
    max_members: int = 8,
    lobby_state: int = 0,
    carrier_title_id: int | None = None,
    carrier_app_version: int = 0,
    carrier_size: int = 0,
    carrier_display_version: str = "",
) -> bytes:
    """Build the 256-byte LcsAdvertiseData payload matching FUN_00421668 / FUN_00421928."""
    if not (1 <= max_members <= 8) or not (1 <= current_members <= max_members):
        raise ValueError("Invalid member counts (must satisfy 1 <= current <= max <= 8)")

    buf = bytearray(256)
    buf[0x00] = 0x13
    buf[0x01] = 1 if accept_join else 0
    buf[0x02] = current_members
    buf[0x03] = max_members
    buf[0x04] = 1 if carrier_title_id is not None else 0
    buf[0x06] = lobby_state & 0xFF
    struct.pack_into("<I", buf, 0x10, session_token & 0xFFFFFFFF)

    nick_bytes = nickname.encode("utf-8")[:0x7F]
    buf[0x17:0x17 + len(nick_bytes)] = nick_bytes

    if carrier_title_id is not None:
        buf[0xD8] = 4
        struct.pack_into(">I", buf, 0xDC, carrier_app_version)
        struct.pack_into(">Q", buf, 0xE0, carrier_title_id)
        struct.pack_into(">Q", buf, 0xE8, carrier_size)
        if carrier_display_version:
            ver_bytes = carrier_display_version.encode("utf-8")[:15]
            buf[0xF0:0xF0 + len(ver_bytes)] = ver_bytes

    return bytes(buf)


def build_join_ack(assigned_member_id: int) -> bytes:
    """Build msg 0x07 payload (4 bytes = 12 bytes total on wire): be32(assigned_member_id)."""
    payload = struct.pack("!I", assigned_member_id)
    return pack_lcs_message(MSG_HOST_JOIN_ACK, payload)


def build_lobby_state_broadcast(
    members: list[tuple[int, str]],
    app_block: bytes | None = None,
) -> bytes:
    """Build msg 0x09 payload: app_count=1 + App Block (0x88 + sub*0x100) + 0x8C member entries."""
    blk = app_block if app_block is not None else bytes(0x88)
    header = struct.pack("!BB6x", 1, len(members))
    entries = bytearray()
    for member_id, nick in members:
        entry = bytearray(0x8C)
        struct.pack_into(">I", entry, 0, member_id)
        nb = nick.encode("utf-8")[:0x80]
        entry[11:11 + len(nb)] = nb
        entries.extend(entry)
    return pack_lcs_message(MSG_HOST_LOBBY_STATE, header + blk + bytes(entries))


def build_phase_notify(phase: int) -> bytes:
    """Build msg 0x0c payload (4 bytes)."""
    return pack_lcs_message(MSG_HOST_PHASE, struct.pack("<I", phase))


def build_assign_sysupdate_receiver(
    sender_ip: str,
    sender_member_id: int,
    delivery_info: bytes,
) -> bytes:
    """Build msg 0x10 payload (0x110 = 272 bytes) triggering ReceiveSystemUpdate on Switch 2."""
    if len(delivery_info) != 256:
        raise ValueError(f"delivery_info must be 256 bytes, got {len(delivery_info)}")
    ip_bytes = socket.inet_aton(sender_ip)
    meta = struct.pack("!BBBB4sII", 2, 0x14, 0, 0, ip_bytes, sender_member_id, 0)
    assert len(meta) == 16
    return pack_lcs_message(MSG_HOST_ASSIGN_SYSUPDATE_RECV, meta + delivery_info)


@dataclass
class JoinedClient:
    member_id: int
    nickname: str
    app_count: int
    client_delivery_info: bytes
    app_block: bytes = b""


def parse_join_payload(payload: bytes) -> JoinedClient:
    """Parse msg 0x05 / 0x18 client JOIN payload (>= 0x188 bytes)."""
    if len(payload) < 0x188:
        raise ValueError(f"Client JOIN payload too short: {len(payload)} < 392")
    _flag = payload[0]
    app_count = payload[1]
    raw_nick = payload[3:0x84]
    nick = raw_nick.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    client_delivery_info = payload[0x88:0x188]
    app_block = bytes(0x88)
    if app_count == 1 and len(payload) >= 0x188 + 0x88:
        sub_cnt = payload[0x188]
        elen = 0x88 + sub_cnt * 0x100
        if len(payload) >= 0x188 + elen:
            app_block = payload[0x188:0x188 + elen]
    return JoinedClient(
        member_id=2,
        nickname=nick or "Switch2",
        app_count=app_count,
        client_delivery_info=client_delivery_info,
        app_block=app_block,
    )


class LcsHostServer:
    """TCP 55555 (0xD903) lobby coordinator for nn::lcs Switch 2 SystemUpdate delivery."""

    def __init__(
        self,
        bind_ip: str,
        sender_ip: str,
        delivery_info: bytes,
        host_nickname: str = "PCUpdater",
        port: int = LCS_CTRL_PORT,
        auto_start: bool = True,
        on_client_joined: Callable[[JoinedClient], None] | None = None,
        on_transfer_started: Callable[[], None] | None = None,
        on_client_left: Callable[[], None] | None = None,
    ) -> None:
        if len(delivery_info) != 256:
            raise ValueError("delivery_info must be 256 bytes")
        self.bind_ip = bind_ip
        self.sender_ip = sender_ip
        self.delivery_info = delivery_info
        self.host_nickname = host_nickname
        self.port = port
        self.auto_start = auto_start
        self.on_client_joined = on_client_joined
        self.on_transfer_started = on_transfer_started
        self.on_client_left = on_client_left

    def serve(self, once: bool = False, stop_event: threading.Event | None = None) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.5)
        sock.bind((self.bind_ip, self.port))
        sock.listen(4)
        LOG.info("LcsHost listening on %s:%d (sender_ip=%s)", self.bind_ip, self.port, self.sender_ip)
        try:
            while not (stop_event and stop_event.is_set()):
                try:
                    cli, addr = sock.accept()
                except TimeoutError:
                    continue
                self._handle_client(cli, addr, stop_event)
                if once:
                    break
        finally:
            sock.close()

    def _recv_msg(
        self,
        cli: socket.socket,
        stop_event: threading.Event | None,
        max_wait_s: float | None = None,
    ) -> tuple[int, bytes] | None:
        cli.settimeout(0.5)
        deadline = (time.monotonic() + max_wait_s) if max_wait_s is not None else None
        while not (stop_event and stop_event.is_set()):
            try:
                return recv_lcs_message(cli)
            except TimeoutError:
                if deadline is not None and time.monotonic() >= deadline:
                    return None
                continue
        return None

    def _handle_client(
        self,
        cli: socket.socket,
        addr: tuple[str, int],
        stop_event: threading.Event | None = None,
    ) -> None:
        LOG.info("LCS TCP connection from %s:%d", addr[0], addr[1])
        joined = False
        try:
            res = self._recv_msg(cli, stop_event, max_wait_s=10.0)
            if res is None:
                return
            msg_id, payload = res
            if msg_id not in (MSG_CLIENT_JOIN, MSG_CLIENT_RESYNC_JOIN):
                raise ValueError(f"Expected JOIN (0x05/0x18), got 0x{msg_id:02x}")
            client = parse_join_payload(payload)
            (peer_ver,) = struct.unpack_from("<I", client.client_delivery_info, 0x0C)
            peer_exfat = client.client_delivery_info[0x08]
            peer_plat = client.client_delivery_info[0x1B]
            LOG.info(
                "Client JOIN: nick=%r apps=%d peer_ver=0x%08x plat=%d has_exfat=%d",
                client.nickname, client.app_count, peer_ver, peer_plat, peer_exfat,
            )

            cli.sendall(build_join_ack(client.member_id))
            cli.sendall(
                build_lobby_state_broadcast(
                    [(1, self.host_nickname), (client.member_id, client.nickname)],
                    app_block=client.app_block,
                )
            )
            LOG.info("Sent JOIN ACK (member_id=%d) + Lobby State (0x09)", client.member_id)
            joined = True
            if self.on_client_joined is not None:
                self.on_client_joined(client)

            if not self.auto_start:
                input("Press Enter to instruct Switch 2 to start SystemUpdate download...")
            else:
                time.sleep(0.5)

            if stop_event and stop_event.is_set():
                return

            cli.sendall(pack_lcs_message(MSG_HOST_START_COMM, b""))
            while not (stop_event and stop_event.is_set()):
                nxt = self._recv_msg(cli, stop_event, max_wait_s=5.0)
                if nxt is None:
                    return
                nid, npayload = nxt
                LOG.info("Received pre-0x0c client msg 0x%02x (len=%d)", nid, len(npayload))
                if nid == MSG_CLIENT_RESYNC_JOIN:
                    break
                if nid == MSG_CLIENT_LEAVE:
                    return

            cli.sendall(build_phase_notify(2))
            while not (stop_event and stop_event.is_set()):
                nxt = self._recv_msg(cli, stop_event, max_wait_s=5.0)
                if nxt is None:
                    return
                nid, npayload = nxt
                LOG.info("Received pre-0x10 client msg 0x%02x (len=%d)", nid, len(npayload))
                if nid == MSG_CLIENT_PHASE_ACK:
                    break
                if nid == MSG_CLIENT_LEAVE:
                    return

            cli.sendall(build_assign_sysupdate_receiver(self.sender_ip, 1, self.delivery_info))
            LOG.info(
                "Sent SystemUpdate trigger (msg 0x10 -> %s:55556); waiting for Ready/Leave...",
                self.sender_ip,
            )
            if self.on_transfer_started is not None:
                self.on_transfer_started()

            while not (stop_event and stop_event.is_set()):
                nxt = self._recv_msg(cli, stop_event, max_wait_s=None)
                if nxt is None:
                    break
                nid, _npayload = nxt
                LOG.info("Received post-trigger client msg 0x%02x", nid)
                if nid in (MSG_CLIENT_READY_ACK, MSG_CLIENT_LEAVE):
                    break
        except Exception as exc:
            LOG.error("LCS client error (%s:%d): %s", addr[0], addr[1], exc)
        finally:
            try:
                cli.close()
            except OSError:
                pass
            if joined and self.on_client_left is not None:
                self.on_client_left()


def run_self_test() -> None:
    """Verify LcsAdvertiseData encoding and full LcsHost TCP 55555 handshake on localhost."""
    adv = build_lcs_advertise_data(
        nickname="TestHost",
        carrier_title_id=0x0100152000022000,
        carrier_app_version=0,
        carrier_size=0x123456789ABCDEF0,
        carrier_display_version="3.0.4",
    )
    assert len(adv) == 256
    assert adv[0] == 0x13 and adv[1] == 1 and adv[2] == 1 and adv[3] == 8 and adv[4] == 1
    assert adv[0x17:0x1F] == b"TestHost"
    assert adv[0xD8] == 4
    assert struct.unpack_from(">IQQ", adv, 0xDC) == (0, 0x0100152000022000, 0x123456789ABCDEF0)
    assert adv[0xF0:0xF6] == b"3.0.4\x00"

    events: list[str] = []
    dummy_info = bytes(range(256))
    srv = LcsHostServer(
        bind_ip="127.0.0.1",
        sender_ip="169.254.42.1",
        delivery_info=dummy_info,
        host_nickname="PCUpdater",
        port=55755,
        auto_start=True,
        on_client_joined=lambda c: events.append(f"joined:{c.nickname}"),
        on_transfer_started=lambda: events.append("xfer"),
        on_client_left=lambda: events.append("left"),
    )
    t = threading.Thread(target=srv.serve, kwargs={"once": True}, daemon=True)
    t.start()
    time.sleep(0.15)

    with socket.create_connection(("127.0.0.1", 55755), timeout=5.0) as cli:
        # Build mock Switch 2 Client JOIN (0x05)
        join_body = bytearray(0x188)
        join_body[0] = 1
        join_body[1] = 0
        join_body[3:10] = b"Switch2"
        client_info = bytearray(256)
        struct.pack_into("<I", client_info, 0x0C, 0x5C007802)
        client_info[0x1B] = 1
        join_body[0x88:0x188] = client_info
        cli.sendall(pack_lcs_message(MSG_CLIENT_JOIN, bytes(join_body)))

        # Expect 0x07 JOIN ACK
        m_id, p_ack = recv_lcs_message(cli)
        assert m_id == MSG_HOST_JOIN_ACK and len(p_ack) == 4
        assert struct.unpack_from("!I", p_ack, 0)[0] == 2

        # Expect 0x09 Lobby State
        m_id, p_lobby = recv_lcs_message(cli)
        assert m_id == MSG_HOST_LOBBY_STATE and p_lobby[0] == 1 and p_lobby[1] == 2
        assert len(p_lobby) == 8 + 0x88 + 2 * 0x8C
        m1_id = struct.unpack_from(">I", p_lobby, 8 + 0x88)[0]
        m2_id = struct.unpack_from(">I", p_lobby, 8 + 0x88 + 0x8C)[0]
        assert (m1_id, m2_id) == (1, 2)

        # Expect 0x0a Start Communication, reply 0x18 Resync JOIN
        m_id, p_start = recv_lcs_message(cli)
        assert m_id == MSG_HOST_START_COMM and len(p_start) == 0
        cli.sendall(pack_lcs_message(MSG_CLIENT_RESYNC_JOIN, bytes(join_body)))

        # Expect 0x0c phase notify (phase=2), reply 0x0d ACK, then 0x10 Assign SystemUpdate Receiver
        m_id, p_phase = recv_lcs_message(cli)
        assert m_id == MSG_HOST_PHASE and struct.unpack("<I", p_phase)[0] == 2
        cli.sendall(pack_lcs_message(MSG_CLIENT_PHASE_ACK, bytes(260)))

        m_id, p_recv = recv_lcs_message(cli)
        assert m_id == MSG_HOST_ASSIGN_SYSUPDATE_RECV and len(p_recv) == 0x110
        role, c14, is_su, _z, ip_raw, sender_mid, _z2 = struct.unpack("!BBBB4sII", p_recv[:16])
        assert (role, c14, is_su, sender_mid) == (2, 0x14, 0, 1)
        assert socket.inet_ntoa(ip_raw) == "169.254.42.1"
        assert p_recv[16:272] == dummy_info

        cli.sendall(pack_lcs_message(MSG_CLIENT_ASSIGN_ACK, bytes(260)))
        cli.sendall(pack_lcs_message(MSG_CLIENT_READY_ACK, b""))

    t.join(timeout=5.0)
    assert not t.is_alive()
    assert events == ["joined:Switch2", "xfer", "left"], events
    print("[PASS] LcsAdvertiseData + LcsHost TCP 55555 (0x05 -> 0x07 -> 0x09 -> 0x0a -> 0x18 -> 0x0c -> 0x0d -> 0x10 -> 0x11 -> 0x1a)")


def main() -> int:
    ap = argparse.ArgumentParser(description="nn::lcs LcsHost TCP control server")
    ap.add_argument("--self-test", action="store_true", help="Run localhost wire-protocol self-test")
    ap.add_argument("--bind-ip", default="0.0.0.0", help="Local bind IPv4")
    ap.add_argument("--sender-ip", default="169.254.42.1", help="IPv4 Switch 2 should pull TCP 55556 from")
    ap.add_argument("--port", type=int, default=LCS_CTRL_PORT, help="LCS TCP port (default: 55555)")
    ap.add_argument("--delivery-info", help="Path to 256-byte signed NsSystemDeliveryInfo")
    ap.add_argument("--nickname", default="PCUpdater", help="Host nickname shown in lobby")
    ap.add_argument("--manual", action="store_true", help="Prompt before sending 0x10 SystemUpdate trigger")
    ap.add_argument("--once", action="store_true", help="Exit after one client")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    if args.self_test:
        run_self_test()
        return 0

    if not args.delivery_info:
        ap.error("--delivery-info is required unless --self-test is passed")
    info = Path(args.delivery_info).read_bytes()
    srv = LcsHostServer(
        bind_ip=args.bind_ip,
        sender_ip=args.sender_ip,
        delivery_info=info,
        host_nickname=args.nickname,
        port=args.port,
        auto_start=not args.manual,
    )
    srv.serve(once=args.once)
    return 0


if __name__ == "__main__":
    sys.exit(main())

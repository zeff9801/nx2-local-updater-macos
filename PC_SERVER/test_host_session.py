"""Exercise the shared LCS + nim session on localhost without console files."""

from __future__ import annotations

import hashlib
import socket
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from pathlib import Path

from host_session import serve_update_session
from lcs_host import (
    MSG_CLIENT_ASSIGN_ACK,
    MSG_CLIENT_JOIN,
    MSG_CLIENT_PHASE_ACK,
    MSG_CLIENT_READY_ACK,
    MSG_CLIENT_RESYNC_JOIN,
    MSG_HOST_ASSIGN_SYSUPDATE_RECV,
    MSG_HOST_JOIN_ACK,
    MSG_HOST_LOBBY_STATE,
    MSG_HOST_PHASE,
    MSG_HOST_START_COMM,
    pack_lcs_message,
    recv_lcs_message,
)
from nx2_pc_server import (
    DELIVERY_HEADER_STRUCT,
    DELIVERY_MAGIC_REPLY,
    DELIVERY_MAGIC_REQUEST,
    GET_CONTENT_ARG_STRUCT,
    META_KEY_STRUCT,
    MSG_EXIT,
    MSG_GET_CONTENT,
    MSG_GET_META_PACKAGED_CONTENT_INFO,
    FileEntry,
    FirmwareCatalog,
    MetaEntry,
)


class LoopbackRadio:
    host_ip = "127.0.0.1"

    def __init__(self) -> None:
        self.started = False
        self.stopped = False
        self.advertisements: list[bytes] = []

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    def set_application_data(self, data: bytes) -> None:
        self.advertisements.append(data)


def _unused_ports() -> tuple[int, int]:
    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        return first.getsockname()[1], second.getsockname()[1]


def _connect(port: int) -> socket.socket:
    deadline = time.monotonic() + 3
    while True:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=1)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        part = sock.recv(size - len(result))
        if not part:
            raise EOFError(f"socket closed after {len(result)} of {size} bytes")
        result.extend(part)
    return bytes(result)


class HostSessionTest(unittest.TestCase):
    def test_full_local_session_on_host_os(self) -> None:
        payload = b"synthetic metadata NCA for transport test"
        cid = hashlib.sha256(payload).digest()[:16]
        with tempfile.TemporaryDirectory() as tmp:
            content_path = Path(tmp) / f"{cid.hex()}.cnmt.nca"
            content_path.write_bytes(payload)
            entry = FileEntry(cid, len(payload), hashlib.sha256(payload).digest(), content_path)
            meta = MetaEntry(0x0100000000000816, 0x5C01753D, 3, 0, entry)
            catalog = FirmwareCatalog(
                files_by_id={cid: entry},
                metas_by_key={(meta.title_id, meta.version, meta.meta_type): meta},
                metas_by_id_type={(meta.title_id, meta.meta_type): [meta]},
                sysupdate_meta=meta,
                has_exfat=True,
            )
            args = Namespace(
                nickname="MacHost", manual=False, dry_run=False,
                carrier_tid=0x0100152000022000, carrier_size=0, carrier_ver="3.0.4",
            )
            radio = LoopbackRadio()
            stop = threading.Event()
            lcs_port, nim_port = _unused_ports()
            delivery_info = bytes(range(256))
            runner = threading.Thread(
                target=serve_update_session,
                args=(args, radio, catalog, delivery_info),
                kwargs={"token": 1234, "stop_event": stop, "lcs_port": lcs_port, "delivery_port": nim_port},
                daemon=True,
            )
            runner.start()
            try:
                with _connect(lcs_port) as lcs:
                    lcs.settimeout(4)
                    join = bytearray(0x188)
                    join[0] = 1
                    join[3:10] = b"Switch2"
                    lcs.sendall(pack_lcs_message(MSG_CLIENT_JOIN, bytes(join)))
                    self.assertEqual(recv_lcs_message(lcs)[0], MSG_HOST_JOIN_ACK)
                    self.assertEqual(recv_lcs_message(lcs)[0], MSG_HOST_LOBBY_STATE)
                    self.assertEqual(recv_lcs_message(lcs)[0], MSG_HOST_START_COMM)
                    lcs.sendall(pack_lcs_message(MSG_CLIENT_RESYNC_JOIN, bytes(join)))
                    self.assertEqual(recv_lcs_message(lcs)[0], MSG_HOST_PHASE)
                    lcs.sendall(pack_lcs_message(MSG_CLIENT_PHASE_ACK, bytes(260)))
                    msg_id, trigger = recv_lcs_message(lcs)
                    self.assertEqual(msg_id, MSG_HOST_ASSIGN_SYSUPDATE_RECV)
                    self.assertEqual(trigger[16:272], delivery_info)
                    lcs.sendall(pack_lcs_message(MSG_CLIENT_ASSIGN_ACK, bytes(260)))

                    with _connect(nim_port) as nim:
                        nim.settimeout(4)
                        request = META_KEY_STRUCT.pack(meta.title_id, meta.version, meta.meta_type, 0)
                        nim.sendall(DELIVERY_HEADER_STRUCT.pack(
                            DELIVERY_MAGIC_REQUEST, MSG_GET_META_PACKAGED_CONTENT_INFO, 0, 0, len(request)
                        ) + request)
                        magic, msg_id, _, _, size = DELIVERY_HEADER_STRUCT.unpack(
                            _recv_exact(nim, DELIVERY_HEADER_STRUCT.size)
                        )
                        self.assertEqual((magic, msg_id, size),
                                         (DELIVERY_MAGIC_REPLY, MSG_GET_META_PACKAGED_CONTENT_INFO, 56))
                        content_info = _recv_exact(nim, size)
                        self.assertEqual(content_info[32:48], cid)

                        request = GET_CONTENT_ARG_STRUCT.pack(cid, 0)
                        nim.sendall(DELIVERY_HEADER_STRUCT.pack(
                            DELIVERY_MAGIC_REQUEST, MSG_GET_CONTENT, 0, 0, len(request)
                        ) + request)
                        magic, msg_id, _, _, size = DELIVERY_HEADER_STRUCT.unpack(
                            _recv_exact(nim, DELIVERY_HEADER_STRUCT.size)
                        )
                        self.assertEqual((magic, msg_id, size),
                                         (DELIVERY_MAGIC_REPLY, MSG_GET_CONTENT, len(payload)))
                        self.assertEqual(_recv_exact(nim, size), payload)
                        nim.sendall(DELIVERY_HEADER_STRUCT.pack(DELIVERY_MAGIC_REQUEST, MSG_EXIT, 0, 0, 0))
                    lcs.sendall(pack_lcs_message(MSG_CLIENT_READY_ACK, b""))
            finally:
                stop.set()
                runner.join(timeout=3)
            self.assertFalse(runner.is_alive())
            self.assertTrue(radio.started and radio.stopped)
            self.assertGreaterEqual(len(radio.advertisements), 2)


if __name__ == "__main__":
    unittest.main()

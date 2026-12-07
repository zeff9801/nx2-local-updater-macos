#!/usr/bin/env python3
"""End-to-end localhost self-test for nx2_pc_server.py."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from nx2_pc_server import (
    DELIVERY_HEADER_STRUCT,
    DELIVERY_MAGIC_REPLY,
    DELIVERY_MAGIC_REQUEST,
    GET_CONTENT_ARG_STRUCT,
    LAN_DISC_REPLY_STRUCT,
    LAN_DISC_REQ,
    LAN_READY_STRUCT,
    META_KEY_STRUCT,
    MSG_EXIT,
    MSG_GET_CONTENT,
    MSG_GET_META_PACKAGED_CONTENT_INFO,
    MSG_UPDATE_PROGRESS,
    PACKAGED_INFO_STRUCT,
    extract_hmac_key_from_nx1,
)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Short read: expected {n}, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def send_req(sock: socket.socket, msg_id: int, payload: bytes = b"") -> None:
    hdr = DELIVERY_HEADER_STRUCT.pack(DELIVERY_MAGIC_REQUEST, msg_id, 0, 0, len(payload))
    sock.sendall(hdr + payload)


def recv_reply(sock: socket.socket, expected_id: int) -> bytes:
    raw_hdr = recv_exact(sock, DELIVERY_HEADER_STRUCT.size)
    magic, msg_id, _pad, meta_size, data_size = DELIVERY_HEADER_STRUCT.unpack(raw_hdr)
    assert magic == DELIVERY_MAGIC_REPLY, f"bad magic 0x{magic:08x}"
    assert msg_id == expected_id, f"bad id {msg_id} != {expected_id}"
    assert meta_size == 0
    return recv_exact(sock, data_size) if data_size > 0 else b""


def verify_delivery_info(info: bytes, test_key: bytes) -> None:
    assert len(info) == 256
    p0, p1, has_exfat, ver, old_id, var_id, grp_id, reg, plat, pres, info_id = struct.unpack_from(
        "<IIB3xIQBBBBB3xQ", info, 0
    )
    assert (p0, p1) == (1, 1)
    assert has_exfat == 1, f"expected has_exfat=1, got {has_exfat}"
    assert ver == 0x5C01753C, f"unexpected version 0x{ver:08x}"
    assert old_id == 0x0100000000000816, f"unexpected old_id 0x{old_id:016x}"
    assert (var_id, grp_id, reg, plat, pres) == (12, 8, 0, 1, 1)
    assert info_id == 0x0400000000000816
    expected_mac = hmac.digest(test_key, info[:0xE0], "sha256")
    assert info[0xE0:] == expected_mac, "HMAC-SHA256 verification failed"


def run_test(
    fw_dir: Path,
    exfat_only: bool = False,
    prod_keys: Path | None = None,
    nx1_fw: Path | None = None,
) -> None:
    ctrl_port = 55655
    nim_port = 55656
    server_py = Path(__file__).with_name("nx2_pc_server.py")

    cmd = [
        sys.executable,
        str(server_py),
        "--fw-dir", str(fw_dir),
        "--bind-ip", "127.0.0.1",
        "--ctrl-port", str(ctrl_port),
        "--nim-port", str(nim_port),
        "--once",
    ]
    if exfat_only:
        cmd.append("--exfat-only")
    if prod_keys and nx1_fw:
        expected_key = extract_hmac_key_from_nx1(prod_keys, nx1_fw)
        cmd.extend(["--prod-keys", str(prod_keys), "--nx1-fw", str(nx1_fw)])
    else:
        expected_key = bytes(range(32))
        cmd.extend(["--hmac-key", expected_key.hex()])

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        # 1. Wait until UDP discovery responds (after catalog SHA-256 scan finishes)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(0.25)
        reply_raw = None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read() if proc.stdout else ""
                raise RuntimeError(f"Server exited early ({proc.returncode}):\n{out}")
            udp.sendto(LAN_DISC_REQ, ("127.0.0.1", ctrl_port))
            try:
                reply_raw, _ = udp.recvfrom(512)
                break
            except TimeoutError:
                time.sleep(0.1)
        udp.close()
        assert reply_raw is not None and len(reply_raw) == LAN_DISC_REPLY_STRUCT.size

        magic, ver, ip_bytes, disc_info = LAN_DISC_REPLY_STRUCT.unpack(reply_raw)
        assert magic == b"NX2E" and ver == 1 and ip_bytes in (b"\x00\x00\x00\x00", socket.inet_aton("127.0.0.1"))
        verify_delivery_info(disc_info, expected_key)
        print("[PASS] UDP LAN discovery + NsSystemDeliveryInfo HMAC/layout")

        # 2. TCP RDY0 handshake on control port
        with socket.create_connection(("127.0.0.1", ctrl_port), timeout=5.0) as c:
            rdy_raw = recv_exact(c, LAN_READY_STRUCT.size)
        rdy_magic, rdy_info = LAN_READY_STRUCT.unpack(rdy_raw)
        assert rdy_magic == b"RDY0" and rdy_info == disc_info
        print("[PASS] TCP LAN RDY0 handshake")

        # 3. Full nim TCP Contents Delivery flow
        with socket.create_connection(("127.0.0.1", nim_port), timeout=10.0) as nim:
            targets = [
                (0x0400000000000816, 0x5C01753C, 3, "7a596467ac9a087c2db8a4373b2c653b"),
                (0x040000000000081B, 0x5C007802, 4, "579787c4004ec39b7ab554072afe722b"),
            ]
            for tid, tver, mtype, exp_cid_hex in targets:
                req = META_KEY_STRUCT.pack(tid, tver, mtype, 0)
                send_req(nim, MSG_GET_META_PACKAGED_CONTENT_INFO, req)
                pkg = recv_reply(nim, MSG_GET_META_PACKAGED_CONTENT_INFO)
                assert len(pkg) == PACKAGED_INFO_STRUCT.size
                digest, cid, sz_le48, ctype, id_off = PACKAGED_INFO_STRUCT.unpack(pkg)
                assert cid == bytes.fromhex(exp_cid_hex), f"unexpected cid {cid.hex()}"
                assert digest[:16] == cid and ctype == 0 and id_off == 0
                sz = int.from_bytes(sz_le48, "little")
                assert sz > 0

                send_req(nim, MSG_GET_CONTENT, GET_CONTENT_ARG_STRUCT.pack(cid, 0))
                content_blob = recv_reply(nim, MSG_GET_CONTENT)
                assert len(content_blob) == sz
                assert hashlib.sha256(content_blob).digest() == digest
            print("[PASS] GetMetaPackagedContentInfo + GetContent SHA-256 (0816 & 081b metas)")

            send_req(nim, MSG_UPDATE_PROGRESS, struct.pack("<q", 5289472))
            upd = recv_reply(nim, MSG_UPDATE_PROGRESS)
            assert upd == b""
            print("[PASS] UpdateProgress ACK")

            exfat_cid = bytes.fromhex("912e76d4503be72deb015da193bbd0e7")
            send_req(nim, MSG_GET_CONTENT, GET_CONTENT_ARG_STRUCT.pack(exfat_cid, 0))
            exfat_blob = recv_reply(nim, MSG_GET_CONTENT)
            assert len(exfat_blob) == 5276160, f"unexpected size {len(exfat_blob)}"
            assert hashlib.sha256(exfat_blob).digest()[:16] == exfat_cid
            print("[PASS] GetContent streamed 5,276,160B exFAT content NCA (SHA-256 verified)")

            send_req(nim, MSG_EXIT, b"")

        rc = proc.wait(timeout=5.0)
        assert rc == 0, f"Server returned {rc}"
        print("[PASS] Server exited cleanly after --once session")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5.0)


def main() -> int:
    ap = argparse.ArgumentParser(description="Self-test nx2_pc_server.py on localhost")
    ap.add_argument(
        "--fw-dir",
        default=str(Path(__file__).resolve().parent.parent / "NX2_23_0_1"),
        help="Firmware directory",
    )
    ap.add_argument("--exfat-only", action="store_true", help="Test fast --exfat-only mode")
    ap.add_argument("--prod-keys", default=None, help="Optional Switch 1 prod.keys path")
    ap.add_argument("--nx1-fw", default=None, help="Optional Switch 1 firmware dir or .zip")
    args = ap.parse_args()
    run_test(
        Path(args.fw_dir),
        exfat_only=args.exfat_only,
        prod_keys=Path(args.prod_keys) if args.prod_keys else None,
        nx1_fw=Path(args.nx1_fw) if args.nx1_fw else None,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""PC-based Nintendo Switch 2 Local Version Matching & Contents Delivery Server.

Implements:
  1. Dynamic firmware catalog indexer (.cnmt + SHA-256 verified .nca/.cnmt.nca),
     with fast `--exfat-only` mode (~5.04 MB) for offline exFAT activation.
  2. Authenticated 256-byte NsSystemDeliveryInfo builder (using `--hmac-key*`,
     `--delivery-info`, or RAM-only extraction via `--prod-keys` + `--nx1-fw`).
  3. Native Contents Delivery TCP server (port 55556: Exit, GetMetaPackagedContentInfo,
     GetContent, UpdateProgress).
  4. LAN discovery/control responder (UDP/TCP 55555) compatible with
     nx2-exfat-installer.nro (`[X] Install exFAT via LAN`).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import logging
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from nx1_keys import extract_hmac_key_from_nx1  # noqa: F401

LOG = logging.getLogger("nx2_pc_server")

DELIVERY_PORT_DEFAULT = 55556
LAN_CTRL_PORT_DEFAULT = 55555
LAN_DISC_REQ = b"NX2EXFAT_DISC"

DELIVERY_MAGIC_REQUEST = 0x7152444C  # "LDRq"
DELIVERY_MAGIC_REPLY = 0x7352444C    # "LDRs"

MSG_EXIT = 0
MSG_GET_META_PACKAGED_CONTENT_INFO = 1
MSG_GET_CONTENT = 2
MSG_GET_COMMON_TICKET = 3
MSG_UPDATE_PROGRESS = 4

META_TYPE_SYSTEM_UPDATE = 3
META_TYPE_BOOT_IMAGE_PACKAGE = 4
BIP_EXFAT_TITLE_ID = 0x040000000000081B
RETAIL_OLD_SYSUP_ID = 0x0100000000000816
NS_PROGRAM_ID = 0x010000000000001F

CONTENT_TYPE_META = 0
DELIVERY_HEADER_STRUCT = struct.Struct("<IBBHq")          # 16 bytes
META_KEY_STRUCT = struct.Struct("<QIBB2x")                # 16 bytes
GET_CONTENT_ARG_STRUCT = struct.Struct("<16sB7x")         # 24 bytes
PACKAGED_INFO_STRUCT = struct.Struct("<32s16s6sBB")       # 56 bytes
DELIVERY_BODY_STRUCT = struct.Struct("<IIB3xIQBBBBB3xQ184x")  # 224 bytes (0xE0)
LAN_DISC_REPLY_STRUCT = struct.Struct("<4sI4s256s")       # 268 bytes
LAN_READY_STRUCT = struct.Struct("<4s256s")               # 260 bytes

CHUNK_SIZE = 128 * 1024


@dataclass(frozen=True)
class FileEntry:
    content_id: bytes
    size: int
    sha256: bytes
    path: Path


@dataclass(frozen=True)
class MetaEntry:
    title_id: int
    version: int
    meta_type: int
    attributes: int
    file_entry: FileEntry

    def to_packaged_content_info(self) -> bytes:
        size_le48 = self.file_entry.size.to_bytes(6, "little")
        return PACKAGED_INFO_STRUCT.pack(
            self.file_entry.sha256,
            self.file_entry.content_id,
            size_le48,
            CONTENT_TYPE_META,
            0,
        )


@dataclass
class FirmwareCatalog:
    files_by_id: dict[bytes, FileEntry]
    metas_by_key: dict[tuple[int, int, int], MetaEntry]
    metas_by_id_type: dict[tuple[int, int], list[MetaEntry]]
    sysupdate_meta: MetaEntry | None
    has_exfat: bool


def _is_hex32(name: str) -> bool:
    if len(name) != 32:
        return False
    try:
        bytes.fromhex(name)
        return True
    except ValueError:
        return False


def _sha256_file(path: Path) -> tuple[bytes, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            buf = f.read(CHUNK_SIZE)
            if not buf:
                break
            h.update(buf)
            total += len(buf)
    return h.digest(), total


def _index_file_entry(cid: bytes, path: Path, verify_sha256: bool) -> FileEntry:
    if verify_sha256:
        digest, size = _sha256_file(path)
        if digest[:16] != cid:
            raise ValueError(
                f"SHA-256 prefix mismatch for {path.name}: "
                f"expected {cid.hex()}, got {digest[:16].hex()}"
            )
    else:
        size = path.stat().st_size
        digest = cid + bytes(16)
    return FileEntry(content_id=cid, size=size, sha256=digest, path=path)


def load_firmware_catalog(
    fw_dir: Path,
    verify_sha256: bool = True,
    exfat_only: bool = False,
) -> FirmwareCatalog:
    """Index .nca/.cnmt.nca and .cnmt files from fw_dir and verify integrity."""
    if not fw_dir.is_dir():
        raise FileNotFoundError(f"Firmware directory not found: {fw_dir}")

    nca_paths: dict[bytes, Path] = {}
    cnmt_paths: list[tuple[bytes, Path]] = []

    for entry in sorted(fw_dir.iterdir()):
        if not entry.is_file() or entry.name.startswith("."):
            continue
        name = entry.name
        if name.endswith(".cnmt"):
            stem = name[:-5]
            if _is_hex32(stem):
                cnmt_paths.append((bytes.fromhex(stem), entry))
            continue

        cid_hex: str | None = None
        if name.endswith(".cnmt.nca"):
            cand = name[:-9]
            if _is_hex32(cand):
                cid_hex = cand
        elif name.endswith(".nca"):
            cand = name[:-4]
            if _is_hex32(cand):
                cid_hex = cand
        if cid_hex is None:
            continue

        cid = bytes.fromhex(cid_hex)
        # Prefer .cnmt.nca over duplicate .nca if both ever exist.
        if cid not in nca_paths or name.endswith(".cnmt.nca"):
            nca_paths[cid] = entry

    cnmt_hdr_struct = struct.Struct("<QIBBHHHBB")
    parsed_cnmts: list[tuple[bytes, Path, int, int, int, int, int, int, bytes]] = []
    for cid, cpath in cnmt_paths:
        raw = cpath.read_bytes()
        if len(raw) < 0x20:
            raise ValueError(f"Truncated CNMT file: {cpath}")
        tid, ver, mtype, _res, ext_sz, cnt_cnt, _meta_cnt, attr, _stor = cnmt_hdr_struct.unpack_from(raw, 0)
        parsed_cnmts.append((cid, cpath, tid, ver, mtype, ext_sz, cnt_cnt, attr, raw))

    needed_cids: set[bytes] | None = None
    expected_content_checks: dict[bytes, tuple[bytes, int]] = {}
    if exfat_only:
        sysups = [c for c in parsed_cnmts if c[4] == META_TYPE_SYSTEM_UPDATE]
        if not sysups:
            raise ValueError(f"No SystemUpdate (meta_type=3) .cnmt found in {fw_dir}")
        best_sysup = max(sysups, key=lambda c: c[3])

        exfat_metas = [
            c for c in parsed_cnmts
            if c[2] == BIP_EXFAT_TITLE_ID or (c[4] == META_TYPE_BOOT_IMAGE_PACKAGE and (c[7] & 1))
        ]
        if not exfat_metas:
            raise ValueError(f"No exFAT BootImagePackage (0x{BIP_EXFAT_TITLE_ID:016x}) .cnmt found in {fw_dir}")

        needed_cids = {best_sysup[0]}
        for cid, cpath, tid, _ver, _mtype, ext_sz, cnt_cnt, _attr, raw in exfat_metas:
            needed_cids.add(cid)
            rec_off = 0x20 + ext_sz
            if rec_off + cnt_cnt * 56 > len(raw):
                raise ValueError(f"Truncated content table in {cpath}")
            for i in range(cnt_cnt):
                rec56 = raw[rec_off + i * 56 : rec_off + (i + 1) * 56]
                exp_sha = rec56[0:32]
                ccid = rec56[32:48]
                exp_sz = int.from_bytes(rec56[48:53], "little")  # 40-bit LE in NX2 PackagedContentInfo
                needed_cids.add(ccid)
                expected_content_checks[ccid] = (exp_sha, exp_sz)

        selected_cnmts = [best_sysup, *exfat_metas]
    else:
        selected_cnmts = parsed_cnmts

    files_by_id: dict[bytes, FileEntry] = {}
    target_cids = needed_cids if needed_cids is not None else set(nca_paths.keys())
    for cid in sorted(target_cids):
        path = nca_paths.get(cid)
        if path is None:
            raise FileNotFoundError(f"Missing required NCA {cid.hex()} in {fw_dir}")
        fe = _index_file_entry(cid, path, verify_sha256)
        if cid in expected_content_checks:
            exp_sha, exp_sz = expected_content_checks[cid]
            if fe.size != exp_sz:
                raise ValueError(f"Size mismatch for {path.name}: {fe.size} != {exp_sz}")
            if verify_sha256 and fe.sha256 != exp_sha:
                raise ValueError(f"Full SHA-256 mismatch for {path.name}")
        files_by_id[cid] = fe

    metas_by_key: dict[tuple[int, int, int], MetaEntry] = {}
    metas_by_id_type: dict[tuple[int, int], list[MetaEntry]] = {}
    sysupdate_candidates: list[MetaEntry] = []
    has_exfat = False

    for cid, cpath, tid, ver, mtype, _ext_sz, _cnt_cnt, attr, _raw in selected_cnmts:
        fe = files_by_id.get(cid)
        if fe is None:
            LOG.warning("CNMT %s has no matching .nca/.cnmt.nca in %s", cpath.name, fw_dir)
            continue
        me = MetaEntry(title_id=tid, version=ver, meta_type=mtype, attributes=attr, file_entry=fe)
        metas_by_key[(tid, ver, mtype)] = me
        metas_by_id_type.setdefault((tid, mtype), []).append(me)

        if mtype == META_TYPE_SYSTEM_UPDATE:
            sysupdate_candidates.append(me)
        if tid == BIP_EXFAT_TITLE_ID or (mtype == META_TYPE_BOOT_IMAGE_PACKAGE and (attr & 1)):
            has_exfat = True

    sysupdate_meta = max(sysupdate_candidates, key=lambda m: m.version) if sysupdate_candidates else None
    return FirmwareCatalog(
        files_by_id=files_by_id,
        metas_by_key=metas_by_key,
        metas_by_id_type=metas_by_id_type,
        sysupdate_meta=sysupdate_meta,
        has_exfat=has_exfat,
    )


def build_delivery_info(
    version: int,
    system_update_id: int,
    has_exfat: bool,
    hmac_key: bytes,
    old_system_update_id: int = RETAIL_OLD_SYSUP_ID,
    variation_id: int = 12,
    firmware_group_id: int = 8,
    region: int = 0,
    platform: int = 1,
) -> bytes:
    """Build and HMAC-SHA256-sign a 256-byte NsSystemDeliveryInfo structure."""
    if len(hmac_key) != 32:
        raise ValueError(f"HMAC key must be 32 bytes, got {len(hmac_key)}")

    body = DELIVERY_BODY_STRUCT.pack(
        1,                       # 0x00: system_delivery_protocol_version
        1,                       # 0x04: application_delivery_protocol_version
        1 if has_exfat else 0,   # 0x08: has_exfat
        version,                 # 0x0C: system_update_version
        old_system_update_id,    # 0x10: old_system_update_id
        variation_id,            # 0x18: firmware_variation_id
        firmware_group_id,       # 0x19: updatable_firmware_group_id
        region,                  # 0x1A: platform_region (0=Global)
        platform,                # 0x1B: system_delivery_info_platform (1=Ounce)
        1,                       # 0x1C: system_update_id_flag
        system_update_id,        # 0x20: system_update_id
    )
    assert len(body) == 0xE0
    tag = hmac.digest(hmac_key, body, "sha256")
    return body + tag


def load_hmac_key(hmac_key_hex: str | None, hmac_key_file: Path | None) -> bytes:
    """Load a user-supplied 32-byte HMAC-SHA256 key from CLI hex or file."""
    if hmac_key_hex:
        raw_hex = hmac_key_hex.strip()
        key = bytes.fromhex(raw_hex)
        if len(key) != 32:
            raise ValueError(f"--hmac-key must decode to 32 bytes, got {len(key)}")
        return key

    assert hmac_key_file is not None
    data = hmac_key_file.read_bytes()
    if len(data) == 32:
        return data
    text = data.decode("utf-8", errors="ignore").strip()
    if len(text) == 64:
        key = bytes.fromhex(text)
        if len(key) == 32:
            return key
    raise ValueError(f"{hmac_key_file} must contain 32 raw bytes or 64 hex chars")


def resolve_delivery_info(args: argparse.Namespace, catalog: FirmwareCatalog) -> bytes:
    """Return the 256-byte NsSystemDeliveryInfo blob from user inputs."""
    if args.delivery_info:
        blob = Path(args.delivery_info).read_bytes()
        if len(blob) != 256:
            raise ValueError(f"--delivery-info must be exactly 256 bytes, got {len(blob)}")
        return blob

    if catalog.sysupdate_meta is None:
        raise ValueError(
            "No SystemUpdate (meta_type=3) .cnmt found in --fw-dir to infer version/id; "
            "pass --delivery-info or provide --fw-dir with extracted .cnmt files."
        )

    if args.prod_keys:
        hmac_key = extract_hmac_key_from_nx1(Path(args.prod_keys), Path(args.nx1_fw))
    else:
        hmac_key = load_hmac_key(
            args.hmac_key,
            Path(args.hmac_key_file) if args.hmac_key_file else None,
        )
    version = args.version if args.version is not None else catalog.sysupdate_meta.version
    sysup_id = args.sysup_id if args.sysup_id is not None else catalog.sysupdate_meta.title_id
    return build_delivery_info(
        version=version,
        system_update_id=sysup_id,
        has_exfat=catalog.has_exfat if args.has_exfat is None else bool(args.has_exfat),
        hmac_key=hmac_key,
        old_system_update_id=args.old_sysup_id,
        variation_id=args.variation_id,
        firmware_group_id=args.group_id,
        platform=1,
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            if not chunks:
                return None
            raise EOFError(f"Peer closed socket mid-frame ({remaining} bytes remaining)")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _send_reply_header(sock: socket.socket, msg_id: int, data_size: int) -> None:
    hdr = DELIVERY_HEADER_STRUCT.pack(DELIVERY_MAGIC_REPLY, msg_id, 0, 0, data_size)
    sock.sendall(hdr)


def handle_nim_client(
    conn: socket.socket,
    addr: tuple[str, int],
    catalog: FirmwareCatalog,
    dry_run: bool = False,
) -> None:
    """Serve one Nintendo Switch / Switch 2 Contents Delivery session on TCP."""
    LOG.info("nim client connected: %s:%d%s", addr[0], addr[1], " [dry-run]" if dry_run else "")
    total_streamed = 0
    total_reported: int | None = None
    meta_count = 0
    content_count = 0

    try:
        while True:
            raw_hdr = _recv_exact(conn, DELIVERY_HEADER_STRUCT.size)
            if raw_hdr is None:
                LOG.info("nim client %s disconnected cleanly", addr[0])
                break
            magic, msg_id, _pad, meta_size, data_size = DELIVERY_HEADER_STRUCT.unpack(raw_hdr)
            if magic != DELIVERY_MAGIC_REQUEST:
                raise ValueError(f"Invalid delivery magic 0x{magic:08x}")
            if data_size < 0:
                raise ValueError(f"Negative data_size {data_size}")
            if meta_size > 0x1000:
                raise ValueError(f"meta_size too large: {meta_size}")
            if meta_size > 0:
                _recv_exact(conn, meta_size)

            if msg_id == MSG_EXIT:
                LOG.info("Client requested Exit (meta=%d, content=%d, bytes=%d)",
                         meta_count, content_count, total_streamed)
                break

            if msg_id == MSG_GET_META_PACKAGED_CONTENT_INFO:
                if data_size != META_KEY_STRUCT.size:
                    raise ValueError(f"GetMetaPackagedContentInfo expected 16B, got {data_size}")
                key_bytes = _recv_exact(conn, META_KEY_STRUCT.size)
                assert key_bytes is not None
                tid, ver, mtype, _install_type = META_KEY_STRUCT.unpack(key_bytes)
                if dry_run and content_count >= 1:
                    LOG.info("[DRY-RUN] Switch 2 requested 2nd meta (0x%016x) -> stopping cleanly", tid)
                    break
                me = catalog.metas_by_key.get((tid, ver, mtype))
                if me is None:
                    matches = catalog.metas_by_id_type.get((tid, mtype), [])
                    if len(matches) == 1:
                        me = matches[0]
                if me is None:
                    raise KeyError(
                        f"Meta not found: title_id=0x{tid:016x} ver=0x{ver:08x} type={mtype}"
                    )
                payload = me.to_packaged_content_info()
                _send_reply_header(conn, MSG_GET_META_PACKAGED_CONTENT_INFO, len(payload))
                conn.sendall(payload)
                meta_count += 1
                LOG.debug("Meta[%d] 0x%016x v0x%08x -> %s",
                          meta_count, tid, ver, me.file_entry.content_id.hex())

            elif msg_id == MSG_GET_CONTENT:
                if data_size != GET_CONTENT_ARG_STRUCT.size:
                    raise ValueError(f"GetContent expected 24B, got {data_size}")
                arg_bytes = _recv_exact(conn, GET_CONTENT_ARG_STRUCT.size)
                assert arg_bytes is not None
                cid, flag = GET_CONTENT_ARG_STRUCT.unpack(arg_bytes)
                if dry_run and content_count >= 1:
                    LOG.info("[DRY-RUN] Switch 2 requested 2nd NCA (%s) -> stopping cleanly", cid.hex())
                    break
                fe = catalog.files_by_id.get(cid)
                if fe is None:
                    raise KeyError(f"ContentId not found: {cid.hex()}")

                t0 = time.monotonic()
                _send_reply_header(conn, MSG_GET_CONTENT, fe.size)
                with fe.path.open("rb") as f:
                    while True:
                        chunk = f.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        conn.sendall(chunk)
                dt = max(time.monotonic() - t0, 1e-6)
                content_count += 1
                if flag == 0:
                    total_streamed += fe.size
                LOG.info(
                    "Sent[%d] %s (%d bytes in %.2fs, %.1f MB/s)",
                    content_count, fe.path.name, fe.size, dt, (fe.size / (1024 * 1024)) / dt,
                )

            elif msg_id == MSG_UPDATE_PROGRESS:
                if data_size != 8:
                    raise ValueError(f"UpdateProgress expected 8B, got {data_size}")
                prog_bytes = _recv_exact(conn, 8)
                assert prog_bytes is not None
                (total_reported,) = struct.unpack("<q", prog_bytes)
                if dry_run:
                    LOG.info("[DRY-RUN] Client UpdateProgress (%d bytes) -> stopping cleanly", total_reported)
                    break
                _send_reply_header(conn, MSG_UPDATE_PROGRESS, 0)
                LOG.info("Client UpdateProgress total_size = %d bytes", total_reported)

            else:
                raise ValueError(f"Unsupported delivery message id={msg_id}")
    except Exception as exc:
        LOG.error("nim session error (%s:%d): %s", addr[0], addr[1], exc)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def run_lan_control_threads(
    bind_ip: str,
    advertise_ip: str | None,
    ctrl_port: int,
    delivery_info: bytes,
    stop_event: threading.Event,
) -> list[threading.Thread]:
    """Start UDP discovery + TCP RDY0 handshake threads compatible with nx2-exfat-installer."""
    adv_ip_bytes = socket.inet_aton(advertise_ip) if advertise_ip else b"\x00\x00\x00\x00"
    adv_label = advertise_ip or "auto (peer uses UDP source IP)"

    def udp_loop() -> None:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        udp.settimeout(0.5)
        # Linux drops UDP broadcast packets on sockets bound to a specific unicast IP.
        udp_bind_ip = "0.0.0.0" if bind_ip != "127.0.0.1" else bind_ip
        udp.bind((udp_bind_ip, ctrl_port))
        LOG.info("LAN UDP discovery listening on %s:%d (advertising %s)", udp_bind_ip, ctrl_port, adv_label)
        try:
            while not stop_event.is_set():
                try:
                    data, peer = udp.recvfrom(256)
                except TimeoutError:
                    continue
                if data.startswith(LAN_DISC_REQ):
                    reply = LAN_DISC_REPLY_STRUCT.pack(b"NX2E", 1, adv_ip_bytes, delivery_info)
                    udp.sendto(reply, peer)
                    LOG.info("UDP discovery reply sent to %s:%d", peer[0], peer[1])
        finally:
            udp.close()

    def tcp_ctrl_loop() -> None:
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.settimeout(0.5)
        tcp.bind((bind_ip, ctrl_port))
        tcp.listen(4)
        LOG.info("LAN TCP handshake listening on %s:%d", bind_ip, ctrl_port)
        try:
            while not stop_event.is_set():
                try:
                    cli, peer = tcp.accept()
                except TimeoutError:
                    continue
                with cli:
                    LOG.info("LAN TCP handshake from %s:%d -> sending RDY0", peer[0], peer[1])
                    pkt = LAN_READY_STRUCT.pack(b"RDY0", delivery_info)
                    cli.sendall(pkt)
        finally:
            tcp.close()

    threads = [
        threading.Thread(target=udp_loop, name="lan-udp", daemon=True),
        threading.Thread(target=tcp_ctrl_loop, name="lan-tcp-ctrl", daemon=True),
    ]
    for t in threads:
        t.start()
    return threads


def serve(args: argparse.Namespace) -> None:
    catalog = load_firmware_catalog(
        Path(args.fw_dir),
        verify_sha256=not args.no_hash_verify,
        exfat_only=args.exfat_only,
    )
    total_mb = sum(fe.size for fe in catalog.files_by_id.values()) / (1024 * 1024)
    LOG.info(
        "Indexed %d NCAs (%.2f MB), %d content metas | sysupdate=%s | has_exfat=%s%s",
        len(catalog.files_by_id),
        total_mb,
        len(catalog.metas_by_key),
        f"0x{catalog.sysupdate_meta.title_id:016x} v0x{catalog.sysupdate_meta.version:08x}"
        if catalog.sysupdate_meta else "none",
        catalog.has_exfat,
        " [exfat-only]" if args.exfat_only else "",
    )

    delivery_info = resolve_delivery_info(args, catalog)
    stop_event = threading.Event()

    if not args.nim_only:
        run_lan_control_threads(args.bind_ip, args.advertise_ip, args.ctrl_port, delivery_info, stop_event)

    nim_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    nim_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    nim_sock.settimeout(0.5)
    nim_sock.bind((args.bind_ip, args.nim_port))
    nim_sock.listen(4)
    LOG.info("nim Contents Delivery server listening on %s:%d", args.bind_ip, args.nim_port)

    try:
        while True:
            try:
                conn, addr = nim_sock.accept()
            except TimeoutError:
                continue
            handle_nim_client(conn, addr, catalog)
            if args.once:
                break
    except KeyboardInterrupt:
        LOG.info("Shutting down on SIGINT")
    finally:
        stop_event.set()
        nim_sock.close()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Switch 2 PC Contents Delivery / exFAT LAN Server")
    p.add_argument("--fw-dir", required=True, help="Directory with .cnmt and .nca/.cnmt.nca files")
    p.add_argument(
        "--exfat-only",
        action="store_true",
        help="Only verify & serve SystemUpdate meta + BootImagePackageExFat (~5.04 MB)",
    )

    auth = p.add_mutually_exclusive_group(required=False)
    auth.add_argument("--delivery-info", help="Path to pre-signed 256-byte NsSystemDeliveryInfo blob")
    auth.add_argument("--hmac-key", help="64-character hex 32-byte SystemDeliveryInfo HMAC-SHA256 key")
    auth.add_argument("--hmac-key-file", help="Path to 32-byte raw or 64-char hex HMAC-SHA256 key")
    auth.add_argument("--prod-keys", help="Path to Switch 1 prod.keys (requires --nx1-fw)")
    p.add_argument("--nx1-fw", help="Switch 1 firmware dir or .zip (used with --prod-keys to extract HMAC key in RAM)")

    p.add_argument("--bind-ip", default="0.0.0.0", help="Local bind IPv4 address (default: 0.0.0.0)")
    p.add_argument(
        "--advertise-ip",
        default=None,
        help="Explicit IPv4 advertised in UDP LAN reply (default: 0.0.0.0 so client uses packet source IP)",
    )
    p.add_argument("--ctrl-port", type=int, default=LAN_CTRL_PORT_DEFAULT, help="LAN UDP/TCP control port")
    p.add_argument("--nim-port", type=int, default=DELIVERY_PORT_DEFAULT, help="nim TCP delivery port")
    p.add_argument("--nim-only", action="store_true", help="Disable LAN UDP/TCP 55555 discovery/control")
    p.add_argument("--once", action="store_true", help="Exit after servicing one nim TCP client")
    p.add_argument("--no-hash-verify", action="store_true", help="Skip SHA-256 verification on startup")

    p.add_argument("--version", type=lambda x: int(x, 0), default=None, help="Override firmware version")
    p.add_argument("--sysup-id", type=lambda x: int(x, 0), default=None, help="Override SystemUpdate title ID")
    p.add_argument(
        "--old-sysup-id",
        type=lambda x: int(x, 0),
        default=RETAIL_OLD_SYSUP_ID,
        help=f"old_system_update_id (default: 0x{RETAIL_OLD_SYSUP_ID:016x})",
    )
    p.add_argument("--variation-id", type=int, default=12, help="firmware_variation_id (default: 12)")
    p.add_argument("--group-id", type=int, default=8, help="updatable_firmware_group_id (default: 8)")
    p.add_argument("--has-exfat", type=int, choices=[0, 1], default=None, help="Override has_exfat bit")
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    args = p.parse_args(argv)
    if not (args.delivery_info or args.hmac_key or args.hmac_key_file or args.prod_keys):
        p.error("Supply one of --delivery-info, --hmac-key, --hmac-key-file, or --prod-keys")
    if args.prod_keys and not args.nx1_fw:
        p.error("--prod-keys requires --nx1-fw")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    serve(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())

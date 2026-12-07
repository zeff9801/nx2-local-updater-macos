#!/usr/bin/env python3
"""Standalone Linux PC LDN Local Version Matching Server for Stock Switch 2.

Stacks all three native protocols on one Linux wireless adapter (tested for RTL8192EU):
  Layer 1 (LDN Wi-Fi AP): nl80211 AP + LDN v1/v4 Action/Auth/Challenge (`ldn_nl80211.py`)
  Layer 2 (nn::lcs Host): TCP 55555 lobby & SystemUpdate trigger (`lcs_host.py`)
  Layer 3 (nim Delivery): TCP 55556 full NX2 firmware streamer (`nx2_pc_server.py`)

Zero Nintendo keys or firmware files are embedded; all secrets are extracted in RAM
from user-supplied `--prod-keys` and `--nx1-fw`.
"""

from __future__ import annotations

import argparse
import logging
import os
import random
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from lcs_host import (
    LCS_CTRL_PORT,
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
    LcsHostServer,
    build_lcs_advertise_data,
    pack_lcs_message,
    recv_lcs_message,
)
from ldn_nl80211 import (
    CHANNELS,
    NL80211_ATTR_IFINDEX,
    NL80211_ATTR_SSID,
    NL80211_CMD_START_AP,
    PLATFORM_OUNCE,
    QLAUNCH_LOCAL_COMM_ID,
    LCS_SCENE_ID,
    LdnAccessPoint,
    LdnKeyDerivation,
    ParticipantInfo,
    decode_advertisement_action,
    decode_auth_frame,
    decode_challenge_request,
    encode_advertisement_action,
    encode_advertisement_info_v1,
    encode_auth_response,
    encode_challenge_response,
    nla_pack,
    nla_pack_u32,
    nla_parse,
    pack_ccmp_data_frame,
    parse_arp_request,
    unpack_ccmp_data_frame,
    build_arp_reply_eth,
)
from nx1_keys import Nx1Secrets, extract_all_nx1_secrets
from nx2_pc_server import (
    DELIVERY_HEADER_STRUCT,
    DELIVERY_MAGIC_REPLY,
    DELIVERY_MAGIC_REQUEST,
    DELIVERY_PORT_DEFAULT,
    GET_CONTENT_ARG_STRUCT,
    META_KEY_STRUCT,
    MSG_EXIT,
    MSG_GET_CONTENT,
    MSG_GET_META_PACKAGED_CONTENT_INFO,
    MSG_UPDATE_PROGRESS,
    RETAIL_OLD_SYSUP_ID,
    FirmwareCatalog,
    build_delivery_info,
    handle_nim_client,
    load_firmware_catalog,
)

LOG = logging.getLogger("nx2_ldn_server")

BASE_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class WifiAdapterInfo:
    ifname: str
    phy: str
    driver: str
    mac: str
    has_ap: bool
    has_monitor: bool
    has_ctrl_port: bool

    @property
    def score(self) -> int:
        if not (self.has_ap and self.has_monitor and self.has_ctrl_port):
            return -1
        if self.driver == "iwlwifi":
            return 1
        return 10

    @property
    def verdict(self) -> str:
        if not self.has_ap:
            return "NO AP mode"
        if not self.has_monitor:
            return "NO monitor mode"
        if not self.has_ctrl_port:
            return "NO CONTROL_PORT_OVER_NL80211"
        if self.driver == "iwlwifi":
            return "COMPATIBLE (low priority: iwlwifi often drops LDN/AP frames)"
        return "RECOMMENDED"


def _query_phy_caps(phy: str) -> tuple[bool, bool, bool]:
    try:
        res = subprocess.run(["iw", "phy", phy, "info"], check=False, capture_output=True, text=True)
        out = res.stdout
    except OSError:
        return False, False, False

    in_modes = False
    modes: set[str] = set()
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Supported interface modes:"):
            in_modes = True
            continue
        if in_modes:
            if s.startswith("*"):
                modes.add(s.lstrip("* ").strip())
            else:
                in_modes = False
    has_ap = "AP" in modes
    has_monitor = "monitor" in modes
    has_ctrl_port = "CONTROL_PORT_OVER_NL80211" in out
    return has_ap, has_monitor, has_ctrl_port


def discover_wireless_interfaces() -> list[WifiAdapterInfo]:
    """Enumerate Linux Wi-Fi interfaces and inspect AP/monitor/nl80211 support."""
    net_dir = Path("/sys/class/net")
    if not net_dir.is_dir():
        return []
    out: list[WifiAdapterInfo] = []
    for entry in sorted(net_dir.iterdir()):
        phy_dir = entry / "phy80211"
        if not phy_dir.is_dir():
            continue
        ifname = entry.name
        if ifname in ("ldn_mon", "ldn-tap"):
            continue
        try:
            phy = (phy_dir / "name").read_text(encoding="utf-8").strip()
        except OSError:
            continue
        drv = "unknown"
        drv_link = entry / "device" / "driver"
        if drv_link.exists():
            drv = os.path.basename(os.path.realpath(drv_link))
        mac = "00:00:00:00:00:00"
        try:
            mac = (entry / "address").read_text(encoding="utf-8").strip()
        except OSError:
            pass
        has_ap, has_mon, has_cp = _query_phy_caps(phy)
        out.append(WifiAdapterInfo(ifname, phy, drv, mac, has_ap, has_mon, has_cp))
    return out


def select_default_iface() -> str:
    adapters = [a for a in discover_wireless_interfaces() if a.score >= 0]
    if not adapters:
        raise RuntimeError(
            "No compatible Wi-Fi adapter found (requires AP + monitor + CONTROL_PORT_OVER_NL80211). "
            "Run with --list-ifaces to inspect adapters."
        )
    best = max(adapters, key=lambda a: (a.score, a.ifname))
    return best.ifname


def _resolve_fw_dir(cli_val: str | None) -> Path:
    if cli_val:
        return Path(cli_val).expanduser()
    fw_sub = BASE_DIR / "firmwares"
    if fw_sub.is_dir():
        subdirs = [p for p in sorted(fw_sub.iterdir()) if p.is_dir() and any(p.glob("*.cnmt"))]
        if len(subdirs) == 1:
            return subdirs[0]
        if len(subdirs) > 1:
            names = ", ".join(p.name for p in subdirs)
            raise ValueError(f"Multiple firmware folders in {fw_sub} ({names}); pass --fw-dir explicitly.")
    for cand in (
        BASE_DIR / "NX2_FW",
        BASE_DIR / "NX2_23_0_1",
        BASE_DIR.parent / "NX2_23_0_1",
    ):
        if cand.is_dir() and any(cand.glob("*.cnmt")):
            return cand
    raise FileNotFoundError(
        f"Switch 2 firmware folder not found. Place it under {BASE_DIR / 'firmwares'}/<NX2_FW>/ or pass --fw-dir."
    )


def _resolve_prod_keys(cli_val: str | None) -> Path:
    if cli_val:
        return Path(cli_val).expanduser()
    for cand in (
        BASE_DIR / "prod.keys",
        BASE_DIR.parent / "prod.keys",
        BASE_DIR.parent / "NX1_23_0_1" / "prod.keys",
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        f"Switch 1 prod.keys not found. Place it at {BASE_DIR / 'prod.keys'} or pass --prod-keys."
    )


def _resolve_nx1_fw(cli_val: str | None) -> Path:
    if cli_val:
        return Path(cli_val).expanduser()
    for cand in (
        BASE_DIR / "NX1_FW",
        BASE_DIR / "NX1_FW.zip",
        BASE_DIR / "NX1_23_0_1",
        BASE_DIR.parent / "NX1_23_0_1" / "NX1_23_0_1",
    ):
        if cand.exists():
            return cand
    # Also accept a single Firmware.*.zip directly in BASE_DIR
    zips = sorted(BASE_DIR.glob("Firmware*.zip"))
    if len(zips) == 1:
        return zips[0]
    raise FileNotFoundError(
        f"Switch 1 firmware dir/.zip not found. Place it at {BASE_DIR / 'NX1_FW'} (or NX1_FW.zip) or pass --nx1-fw."
    )


def _run_nim_server(
    bind_ip: str,
    port: int,
    catalog: FirmwareCatalog,
    dry_run: bool,
    stop_event: threading.Event,
) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(0.5)
    sock.bind((bind_ip, port))
    sock.listen(4)
    LOG.info("nim Contents Delivery server listening on %s:%d%s", bind_ip, port, " [dry-run]" if dry_run else "")
    try:
        while not stop_event.is_set():
            try:
                conn, addr = sock.accept()
            except TimeoutError:
                continue
            handle_nim_client(conn, addr, catalog, dry_run=dry_run)
    finally:
        sock.close()


def run_self_test(prod_keys_path: Path, nx1_fw_path: Path, fw_dir: Path) -> None:
    """Offline verification without root or Wi-Fi hardware."""
    LOG.info("1/5 Testing RAM secret extraction from Switch 1 firmware...")
    sec = extract_all_nx1_secrets(prod_keys_path, nx1_fw_path)
    assert len(sec.ns_hmac_key) == 32
    assert len(sec.lcs_passphrase) == 16
    assert len(sec.ldn_advertise_source) == 16
    assert len(sec.ldn_data_source) == 16
    assert len(sec.ldn_challenge_key) == 32
    assert len(sec.master_key_00) == 16

    LOG.info("2/5 Testing full NX2 firmware catalog indexing & DeliveryInfo signing...")
    catalog = load_firmware_catalog(fw_dir, verify_sha256=True, exfat_only=False)
    assert catalog.sysupdate_meta is not None and catalog.has_exfat
    assert len(catalog.files_by_id) >= 200 and len(catalog.metas_by_key) >= 140
    delivery_info = build_delivery_info(
        version=catalog.sysupdate_meta.version,
        system_update_id=catalog.sysupdate_meta.title_id,
        has_exfat=catalog.has_exfat,
        hmac_key=sec.ns_hmac_key,
    )
    assert len(delivery_info) == 256

    LOG.info("3/5 Testing LDN key derivation, Advertisement AES-CTR, Challenge HMAC, CCMP DataFrame...")
    kd = LdnKeyDerivation(sec)
    srv_rand = os.urandom(16)
    cli_rand = os.urandom(16)
    ssid = os.urandom(16)
    nonce4 = os.urandom(4)
    data_key = kd.derive_data_key(srv_rand, sec.lcs_passphrase)
    assert len(data_key) == 16

    adv_app = build_lcs_advertise_data(
        nickname="PCUpdater",
        carrier_title_id=0x0100152000022000,
        carrier_size=0,
        carrier_display_version="3.0.4",
    )
    p0 = ParticipantInfo(ip_address="169.254.42.1", mac_address=b"\x02\x00\x00\x00\x00\x01", connected=True, name=b"LcsHost", app_version=1, platform=PLATFORM_OUNCE)
    pt = encode_advertisement_info_v1(srv_rand, 1, 0, 2, 1, 8, 1, [p0], adv_app, 0xCAFEBABE12345678)
    action = encode_advertisement_action(kd, QLAUNCH_LOCAL_COMM_ID, LCS_SCENE_ID, ssid, 4, nonce4, pt)
    cid, sid, dec_ssid, ver, dec_pt = decode_advertisement_action(kd, action)
    assert (cid, sid, dec_ssid, ver) == (QLAUNCH_LOCAL_COMM_ID, LCS_SCENE_ID, ssid, 4)
    assert dec_pt == pt

    # ChallengeRequest (0x300) + ChallengeResponse (0x100) + AuthResponse
    import hmac as _hmac
    chal_body = bytearray(0x2D0)
    chal_body[4] = 0
    struct.pack_into("<QQQ16s", chal_body, 8, 0xCAFEBABE12345678, 0x1122334455667788, 0x99AABBCCDDEEFF00, b"\xAA" * 16)
    chal_mac = _hmac.digest(sec.ldn_challenge_key, bytes(chal_body), "sha256")
    chal_req_bytes = struct.pack("<I32s12x", 0, chal_mac) + bytes(chal_body)
    creq = decode_challenge_request(chal_req_bytes, sec.ldn_challenge_key)
    assert creq.token == 0xCAFEBABE12345678 and creq.nonce == 0x1122334455667788 and creq.unk == b"\xAA" * 16

    cresp_bytes = encode_challenge_response(sec.ldn_challenge_key, creq.nonce, creq.device_id, 0x1234, creq.unk)
    assert len(cresp_bytes) == 0x100
    auth_resp = encode_auth_response(4, 0, QLAUNCH_LOCAL_COMM_ID, LCS_SCENE_ID, ssid, srv_rand, cli_rand, PLATFORM_OUNCE, cresp_bytes)
    dec_ar = decode_auth_frame(auth_resp)
    assert dec_ar.is_response and dec_ar.platform == PLATFORM_OUNCE and dec_ar.challenge == cresp_bytes

    raw_df = pack_ccmp_data_frame(
        target_mac=b"\x02\x00\x00\x00\x00\x02",
        source_mac=b"\x02\x00\x00\x00\x00\x01",
        bssid_mac=b"\x02\x00\x00\x00\x00\x01",
        eth_proto=0x0800,
        payload=b"TEST_IPV4_PACKET_1234",
        key=data_key,
        nonce_num=42,
    )
    up = unpack_ccmp_data_frame(raw_df, data_key)
    assert up is not None and up[5] == 0x0800 and up[6] == b"TEST_IPV4_PACKET_1234"

    arp_rep = build_arp_reply_eth(b"\x02\x00\x00\x00\x00\x01", "169.254.76.1", b"\x02\x00\x00\x00\x00\x02", "169.254.76.2")
    assert len(arp_rep) == 42 and struct.unpack_from(">H", arp_rep, 12)[0] == 0x0806
    assert parse_arp_request(bytes(28)) is None

    LOG.info("4/5 Testing nl80211 NLA TLV round-trip...")
    packed = nla_pack_u32(NL80211_ATTR_IFINDEX, 17) + nla_pack(NL80211_ATTR_SSID, b"testssid")
    parsed = nla_parse(packed)
    assert struct.unpack("<I", parsed[NL80211_ATTR_IFINDEX])[0] == 17
    assert parsed[NL80211_ATTR_SSID] == b"testssid"
    assert NL80211_CMD_START_AP == 15

    LOG.info("5/5 Testing full LcsHost (55555) + nim (55556) localhost integration...")
    stop_ev = threading.Event()
    lcs_srv = LcsHostServer(
        bind_ip="127.0.0.1",
        sender_ip="127.0.0.1",
        delivery_info=delivery_info,
        host_nickname="PCUpdater",
        port=55855,
        auto_start=True,
    )
    t_lcs = threading.Thread(target=lcs_srv.serve, kwargs={"once": True, "stop_event": stop_ev}, daemon=True)
    t_nim = threading.Thread(target=_run_nim_server, args=("127.0.0.1", 55856, catalog, True, stop_ev), daemon=True)
    t_lcs.start()
    t_nim.start()
    time.sleep(0.15)

    try:
        with socket.create_connection(("127.0.0.1", 55855), timeout=5.0) as c_lcs:
            join = bytearray(0x188)
            join[0] = 1
            join[3:10] = b"Switch2"
            c_lcs.sendall(pack_lcs_message(MSG_CLIENT_JOIN, bytes(join)))
            assert recv_lcs_message(c_lcs)[0] == MSG_HOST_JOIN_ACK
            assert recv_lcs_message(c_lcs)[0] == MSG_HOST_LOBBY_STATE
            assert recv_lcs_message(c_lcs)[0] == MSG_HOST_START_COMM
            c_lcs.sendall(pack_lcs_message(MSG_CLIENT_RESYNC_JOIN, bytes(join)))
            assert recv_lcs_message(c_lcs)[0] == MSG_HOST_PHASE
            c_lcs.sendall(pack_lcs_message(MSG_CLIENT_PHASE_ACK, bytes(260)))
            mid, trig = recv_lcs_message(c_lcs)
            assert mid == MSG_HOST_ASSIGN_SYSUPDATE_RECV and trig[16:272] == delivery_info
            c_lcs.sendall(pack_lcs_message(MSG_CLIENT_ASSIGN_ACK, bytes(260)))

            # Pull SystemUpdate meta via nim TCP port 55856
            with socket.create_connection(("127.0.0.1", 55856), timeout=5.0) as c_nim:
                su = catalog.sysupdate_meta
                assert su is not None
                req1 = META_KEY_STRUCT.pack(su.title_id, su.version, su.meta_type, 0)
                c_nim.sendall(DELIVERY_HEADER_STRUCT.pack(DELIVERY_MAGIC_REQUEST, MSG_GET_META_PACKAGED_CONTENT_INFO, 0, 0, len(req1)) + req1)
                rhdr = c_nim.recv(DELIVERY_HEADER_STRUCT.size)
                rmagic, rcmd, _rp, _rm, rsz = DELIVERY_HEADER_STRUCT.unpack(rhdr)
                assert (rmagic, rcmd, rsz) == (DELIVERY_MAGIC_REPLY, MSG_GET_META_PACKAGED_CONTENT_INFO, 56)
                info56 = c_nim.recv(56)
                cid_req = info56[32:48]

                req2 = GET_CONTENT_ARG_STRUCT.pack(cid_req, 0)
                c_nim.sendall(DELIVERY_HEADER_STRUCT.pack(DELIVERY_MAGIC_REQUEST, MSG_GET_CONTENT, 0, 0, len(req2)) + req2)
                rhdr2 = c_nim.recv(DELIVERY_HEADER_STRUCT.size)
                rmagic2, rcmd2, _rp2, _rm2, rsz2 = DELIVERY_HEADER_STRUCT.unpack(rhdr2)
                assert (rmagic2, rcmd2, rsz2) == (DELIVERY_MAGIC_REPLY, MSG_GET_CONTENT, su.file_entry.size)
                got = b""
                while len(got) < rsz2:
                    got += c_nim.recv(rsz2 - len(got))
                assert len(got) == su.file_entry.size
                c_nim.sendall(DELIVERY_HEADER_STRUCT.pack(DELIVERY_MAGIC_REQUEST, MSG_EXIT, 0, 0, 0))

            c_lcs.sendall(pack_lcs_message(MSG_CLIENT_READY_ACK, b""))
    finally:
        stop_ev.set()
        t_lcs.join(timeout=3.0)
        t_nim.join(timeout=3.0)

    print("[PASS] nx2_ldn_server offline self-test complete (keys, catalog, LDN crypto, nl80211 TLV, LCS+nim E2E)")


def _print_ifaces() -> int:
    adapters = discover_wireless_interfaces()
    if not adapters:
        print("No wireless interfaces found under /sys/class/net/*/phy80211.")
        return 1
    try:
        best = select_default_iface()
    except RuntimeError:
        best = ""
    print(f"{'IFACE':<18} {'PHY':<6} {'DRIVER':<12} {'MAC':<18} {'AP':<4} {'MON':<4} {'CTRL':<5} STATUS")
    print("-" * 92)
    for a in adapters:
        mark = " *AUTO*" if a.ifname == best else ""
        print(
            f"{a.ifname:<18} {a.phy:<6} {a.driver:<12} {a.mac:<18} "
            f"{'yes' if a.has_ap else 'no':<4} {'yes' if a.has_monitor else 'no':<4} "
            f"{'yes' if a.has_ctrl_port else 'no':<5} {a.verdict}{mark}"
        )
    return 0


def serve_live(args: argparse.Namespace) -> int:
    if os.geteuid() != 0:
        LOG.error("Root privileges required for nl80211 / AP mode. Run via: sudo %s/serve_ldn_matching.sh", BASE_DIR)
        return 1

    iface = select_default_iface() if args.iface == "auto" else args.iface
    fw_dir = _resolve_fw_dir(args.fw_dir)
    prod_keys = _resolve_prod_keys(args.prod_keys)
    nx1_fw = _resolve_nx1_fw(args.nx1_fw)
    LOG.info("Using Wi-Fi adapter: %s | fw_dir=%s | prod_keys=%s | nx1_fw=%s", iface, fw_dir, prod_keys, nx1_fw)

    LOG.info("Indexing Switch 2 firmware catalog from %s ...", fw_dir)
    catalog = load_firmware_catalog(fw_dir, verify_sha256=not args.no_hash_verify, exfat_only=False)
    total_mb = sum(fe.size for fe in catalog.files_by_id.values()) / (1024 * 1024)
    LOG.info(
        "Indexed %d NCAs (%.2f MB), %d content metas | sysupdate=%s | has_exfat=%s",
        len(catalog.files_by_id),
        total_mb,
        len(catalog.metas_by_key),
        f"0x{catalog.sysupdate_meta.title_id:016x} v0x{catalog.sysupdate_meta.version:08x}" if catalog.sysupdate_meta else "none",
        catalog.has_exfat,
    )
    if catalog.sysupdate_meta is None:
        raise ValueError(f"No SystemUpdate meta found in {fw_dir}")

    sec = extract_all_nx1_secrets(prod_keys, nx1_fw)
    version = args.version if args.version is not None else catalog.sysupdate_meta.version
    sysup_id = args.sysup_id if args.sysup_id is not None else catalog.sysupdate_meta.title_id
    delivery_info = build_delivery_info(
        version=version,
        system_update_id=sysup_id,
        has_exfat=catalog.has_exfat if args.has_exfat is None else bool(args.has_exfat),
        hmac_key=sec.ns_hmac_key,
        old_system_update_id=args.old_sysup_id,
        variation_id=args.variation_id,
        firmware_group_id=args.group_id,
        platform=1,
    )
    LOG.info(
        "Prepared signed NsSystemDeliveryInfo: ver=0x%08x sysup=0x%016x var=%d grp=%d exfat=%d",
        version, sysup_id, args.variation_id, args.group_id, int(catalog.has_exfat if args.has_exfat is None else bool(args.has_exfat)),
    )

    session_token = random.randint(1, 0xFFFFFFFF)
    init_adv = build_lcs_advertise_data(
        nickname=args.nickname,
        session_token=session_token,
        accept_join=True,
        current_members=1,
        max_members=8,
        lobby_state=0,
        carrier_title_id=args.carrier_tid,
        carrier_size=args.carrier_size,
        carrier_display_version=args.carrier_ver,
    )

    ap = LdnAccessPoint(
        ifname=iface,
        channel=args.channel,
        secrets_obj=sec,
        application_data=init_adv,
        mode=args.mode,
        sniff_diag=args.sniff_diag,
    )

    def _update_adv(accept_join: bool, current_members: int, lobby_state: int) -> None:
        ap.set_application_data(
            build_lcs_advertise_data(
                nickname=args.nickname,
                session_token=session_token,
                accept_join=accept_join,
                current_members=current_members,
                max_members=8,
                lobby_state=lobby_state,
                carrier_title_id=args.carrier_tid,
                carrier_size=args.carrier_size,
                carrier_display_version=args.carrier_ver,
            )
        )

    stop_event = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())

    ap.start()
    try:
        lcs_srv = LcsHostServer(
            bind_ip=ap.host_ip,
            sender_ip=ap.host_ip,
            delivery_info=delivery_info,
            host_nickname=args.nickname,
            port=LCS_CTRL_PORT,
            auto_start=not args.manual,
            on_client_joined=lambda _c: _update_adv(True, 2, 0),
            on_transfer_started=lambda: _update_adv(False, 2, 2),
            on_client_left=lambda: _update_adv(True, 1, 0),
        )
        t_lcs = threading.Thread(target=lcs_srv.serve, kwargs={"once": False, "stop_event": stop_event}, name="lcs-host", daemon=True)
        t_nim = threading.Thread(target=_run_nim_server, args=(ap.host_ip, DELIVERY_PORT_DEFAULT, catalog, args.dry_run, stop_event), name="nim-dlv", daemon=True)
        t_lcs.start()
        t_nim.start()

        LOG.info(
            "Ready! On Switch 2 HOME: highlight carrier game (0x%016x) -> '+' -> Software Update -> Match Version with Local Users -> Join '%s'. Press Ctrl+C to stop.",
            args.carrier_tid, args.nickname,
        )
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        LOG.info("Stopping LDN / LCS / nim servers and restoring %s...", iface)
        stop_event.set()
        ap.stop()
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="PC LDN Local Version Matching Server for Stock Switch 2")
    p.add_argument("--list-ifaces", action="store_true", help="List Linux Wi-Fi interfaces and AP/LDN compatibility, then exit")
    p.add_argument("--detect-iface", action="store_true", help="Print best auto-detected Wi-Fi interface name, then exit")
    p.add_argument("--self-test", action="store_true", help="Run offline test suite (no root / Wi-Fi required)")
    p.add_argument("--iface", default="auto", help="Linux Wi-Fi interface or 'auto' (default: auto)")
    p.add_argument("--channel", type=int, choices=sorted(CHANNELS.keys()), default=1, help="LDN channel (default: 1)")
    p.add_argument("--mode", choices=["ap", "ap-tap"], default="ap", help="Data path mode: ap (fast kernel) or ap-tap (monitor+TAP)")
    p.add_argument("--sniff-diag", action="store_true", help="Attach passive monitor sniffer in ap mode to log DataFrame ToDS/FromDS")

    p.add_argument("--fw-dir", default=None, help="Switch 2 firmware dir (auto-detected under ./firmwares/ if omitted)")
    p.add_argument("--prod-keys", default=None, help="Switch 1 prod.keys path (auto-detected at ./prod.keys if omitted)")
    p.add_argument("--nx1-fw", default=None, help="Switch 1 firmware dir or .zip (auto-detected at ./NX1_FW[.zip] if omitted)")

    p.add_argument("--nickname", default="PCUpdater", help="Host nickname shown in Switch 2 lobby")
    p.add_argument("--carrier-tid", type=lambda x: int(x, 0), default=0x0100152000022000, help="Carrier Title ID in LcsAdvertiseData (default: MK8D)")
    p.add_argument("--carrier-ver", default="3.0.4", help="Carrier display version string (default: 3.0.4)")
    p.add_argument("--carrier-size", type=lambda x: int(x, 0), default=0, help="Carrier content size (default: 0)")

    p.add_argument("--version", type=lambda x: int(x, 0), default=None, help="Override advertised system_update_version (e.g. 0x5c01753d)")
    p.add_argument("--sysup-id", type=lambda x: int(x, 0), default=None, help="Override system_update_id")
    p.add_argument("--old-sysup-id", type=lambda x: int(x, 0), default=RETAIL_OLD_SYSUP_ID)
    p.add_argument("--variation-id", type=int, default=12)
    p.add_argument("--group-id", type=int, default=8)
    p.add_argument("--has-exfat", type=int, choices=[0, 1], default=None)
    p.add_argument("--dry-run", action="store_true", help="Stop nim cleanly after streaming 1st meta NCA (no flash)")
    p.add_argument("--manual", action="store_true", help="Wait for Enter before sending LCS SystemUpdate trigger")
    p.add_argument("--no-hash-verify", action="store_true", help="Skip SHA-256 verification on startup")
    p.add_argument("--log-file", default=str(BASE_DIR / "nx2_ldn_server.log"), help="Log file path (default: ./nx2_ldn_server.log)")
    p.add_argument("--no-log-file", action="store_true", help="Disable writing log file")
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.list_ifaces:
        return _print_ifaces()
    if args.detect_iface:
        try:
            print(select_default_iface())
            return 0
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1

    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if not args.no_log_file and args.log_file:
        try:
            fh = logging.FileHandler(args.log_file, encoding="utf-8")
            handlers.append(fh)
        except OSError as exc:
            print(f"Warning: cannot open log file {args.log_file}: {exc}", file=sys.stderr)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=handlers,
    )
    if args.self_test:
        run_self_test(_resolve_prod_keys(args.prod_keys), _resolve_nx1_fw(args.nx1_fw), _resolve_fw_dir(args.fw_dir))
        return 0
    return serve_live(args)


if __name__ == "__main__":
    sys.exit(main())

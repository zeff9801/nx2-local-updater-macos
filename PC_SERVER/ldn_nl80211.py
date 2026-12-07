#!/usr/bin/env python3
"""Pure-Python nl80211 AP + LDN Layer-1/2 engine for Switch 2 Local Version Matching.

Uses Linux AF_NETLINK (NETLINK_GENERIC / nl80211), optional passive AF_PACKET
monitor / TUN-TAP (`--mode ap-tap` or `--sniff-diag`), and `cryptography`.
Zero external pip packages (no trio, netlink, or pycryptodome required).
Zero embedded Nintendo keys.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import logging
import os
import queue
import random
import secrets
import select
import socket
import struct
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from nx1_keys import Nx1Secrets

LOG = logging.getLogger("ldn_nl80211")

# ---------------------------------------------------------------------------
# Linux Netlink / nl80211 constants (verified against /usr/include/linux/)
# ---------------------------------------------------------------------------
NETLINK_GENERIC = 16
SOL_NETLINK = 270
NETLINK_ADD_MEMBERSHIP = 1

NLM_F_REQUEST = 0x01
NLM_F_MULTI = 0x02
NLM_F_ACK = 0x04
NLM_F_DUMP = 0x300

NLMSG_NOOP = 0x01
NLMSG_ERROR = 0x02
NLMSG_DONE = 0x03

GENL_ID_CTRL = 0x10
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2
CTRL_ATTR_MCAST_GROUPS = 7
CTRL_ATTR_MCAST_GRP_NAME = 1
CTRL_ATTR_MCAST_GRP_ID = 2

NLA_F_NESTED = 0x8000

NL80211_CMD_GET_WIPHY = 1
NL80211_CMD_SET_INTERFACE = 6
NL80211_CMD_NEW_INTERFACE = 7
NL80211_CMD_DEL_INTERFACE = 8
NL80211_CMD_SET_KEY = 10
NL80211_CMD_NEW_KEY = 11
NL80211_CMD_START_AP = 15
NL80211_CMD_STOP_AP = 16
NL80211_CMD_SET_STATION = 18
NL80211_CMD_NEW_STATION = 19
NL80211_CMD_DEL_STATION = 20
NL80211_CMD_REGISTER_FRAME = 58
NL80211_CMD_FRAME = 59
NL80211_CMD_CONTROL_PORT_FRAME = 129

NL80211_ATTR_WIPHY = 1
NL80211_ATTR_WIPHY_NAME = 2
NL80211_ATTR_IFINDEX = 3
NL80211_ATTR_IFNAME = 4
NL80211_ATTR_IFTYPE = 5
NL80211_ATTR_MAC = 6
NL80211_ATTR_BEACON_INTERVAL = 12
NL80211_ATTR_DTIM_PERIOD = 13
NL80211_ATTR_BEACON_HEAD = 14
NL80211_ATTR_BEACON_TAIL = 15
NL80211_ATTR_STA_AID = 16
NL80211_ATTR_STA_LISTEN_INTERVAL = 18
NL80211_ATTR_STA_SUPPORTED_RATES = 19
NL80211_ATTR_MNTR_FLAGS = 23
NL80211_ATTR_HT_CAPABILITY = 31
NL80211_ATTR_WIPHY_FREQ = 38
NL80211_ATTR_MGMT_SUBTYPE = 41
NL80211_ATTR_FRAME = 51
NL80211_ATTR_SSID = 52
NL80211_ATTR_REASON_CODE = 54
NL80211_ATTR_STA_FLAGS2 = 67
NL80211_ATTR_CONTROL_PORT = 68
NL80211_ATTR_PRIVACY = 70
NL80211_ATTR_STATUS_CODE = 72
NL80211_ATTR_CIPHER_SUITES_PAIRWISE = 73
NL80211_ATTR_CIPHER_SUITE_GROUP = 74
NL80211_ATTR_AKM_SUITES = 76
NL80211_ATTR_KEY = 80
NL80211_ATTR_COOKIE = 88
NL80211_ATTR_FRAME_MATCH = 91
NL80211_ATTR_FRAME_TYPE = 101
NL80211_ATTR_CONTROL_PORT_ETHERTYPE = 102
NL80211_ATTR_HIDDEN_SSID = 126
NL80211_ATTR_DONT_WAIT_FOR_ACK = 142
NL80211_ATTR_CHANNEL_WIDTH = 159
NL80211_ATTR_CENTER_FREQ1 = 160
NL80211_ATTR_STA_CAPABILITY = 171
NL80211_ATTR_STA_EXT_CAPABILITY = 172
NL80211_ATTR_STA_SUPPORTED_CHANNELS = 189
NL80211_ATTR_SOCKET_OWNER = 204
NL80211_ATTR_CONTROL_PORT_OVER_NL80211 = 264

NL80211_IFTYPE_STATION = 2
NL80211_IFTYPE_AP = 3
NL80211_IFTYPE_MONITOR = 6
NL80211_HIDDEN_SSID_ZERO_CONTENTS = 2
NL80211_KEY_DATA = 1
NL80211_KEY_IDX = 2
NL80211_KEY_CIPHER = 3
NL80211_KEY_DEFAULT = 5
NL80211_KEY_DEFAULT_TYPES = 8
NL80211_KEY_DEFAULT_TYPE_MULTICAST = 2
NL80211_STA_FLAG_AUTHORIZED = 1
NL80211_MNTR_FLAG_OTHER_BSS = 4
NL80211_CHAN_WIDTH_20_NOHT = 0
NL80211_CHAN_WIDTH_20 = 1

TUNSETIFF = 0x400454CA
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806
ETH_P_OUI = 0x88B7

# 802.11 Constants
IEEE80211_FTYPE_MGMT = 0
IEEE80211_FTYPE_DATA = 2

IEEE80211_STYPE_ASSOC_REQ = 0
IEEE80211_STYPE_ASSOC_RESP = 1
IEEE80211_STYPE_PROBE_REQ = 4
IEEE80211_STYPE_PROBE_RESP = 5
IEEE80211_STYPE_BEACON = 8
IEEE80211_STYPE_DISASSOC = 10
IEEE80211_STYPE_AUTH = 11
IEEE80211_STYPE_DEAUTH = 12
IEEE80211_STYPE_ACTION = 13

WLAN_STATUS_SUCCESS = 0
WLAN_STATUS_ASSOC_DENIED_UNSPEC = 12
WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA = 17
WLAN_REASON_UNSPECIFIED = 1

WLAN_CIPHER_SUITE_CCMP = 0x000FAC04
WLAN_AKM_SUITE_PSK = 0x000FAC02
WLAN_AUTH_OPEN = 0

WLAN_EID_SSID = 0
WLAN_EID_SUPP_RATES = 1
WLAN_EID_DS_PARAMS = 3
WLAN_EID_TIM = 5
WLAN_EID_SUPPORTED_CHANNELS = 36
WLAN_EID_HT_CAPABILITY = 45
WLAN_EID_RSN = 48
WLAN_EID_EXT_CAPABILITY = 127

CHANNELS = {
    1: 2412,
    6: 2437,
    11: 2462,
    36: 5180,
    40: 5200,
    44: 5220,
    48: 5240,
}
FREQUENCIES = {v: k for k, v in CHANNELS.items()}
CHANNEL_BANDS = {1: 2, 6: 2, 11: 2, 36: 5, 40: 5, 44: 5, 48: 5}

# LDN Constants
ADVERTISE_FORMAT_PLAIN = 1
ADVERTISE_FORMAT_AES_CTR = 2
ADVERTISE_FORMAT_AES_GCM = 3

AUTH_SUCCESS = 0
AUTH_DENIED_BY_POLICY = 1
AUTH_MALFORMED_REQUEST = 2
AUTH_INVALID_VERSION = 4
AUTH_CHALLENGE_FAILURE = 6

AUTH_FORMAT_PLAIN = 0
DISCONNECT_NETWORK_DESTROYED = 3

ACCEPT_ALL = 0
PLATFORM_NX = 0
PLATFORM_OUNCE = 1
SECURITY_MODE_PROD = 1

QLAUNCH_LOCAL_COMM_ID = 0x0100000000001000
LCS_SCENE_ID = 1


# ---------------------------------------------------------------------------
# Generic Netlink (nl80211) TLV codec & socket
# ---------------------------------------------------------------------------
def nla_pack(attr_type: int, payload: bytes) -> bytes:
    nla_len = 4 + len(payload)
    pad = (4 - (nla_len & 3)) & 3
    return struct.pack("<HH", nla_len, attr_type) + payload + (b"\x00" * pad)


def nla_pack_u8(attr_type: int, val: int) -> bytes:
    return nla_pack(attr_type, struct.pack("<B", val))


def nla_pack_u16(attr_type: int, val: int) -> bytes:
    return nla_pack(attr_type, struct.pack("<H", val))


def nla_pack_u32(attr_type: int, val: int) -> bytes:
    return nla_pack(attr_type, struct.pack("<I", val))


def nla_pack_str(attr_type: int, s: str) -> bytes:
    return nla_pack(attr_type, s.encode("utf-8") + b"\x00")


def nla_pack_flag(attr_type: int, enabled: bool = True) -> bytes:
    return nla_pack(attr_type, b"") if enabled else b""


def nla_pack_nested(attr_type: int, inner: bytes) -> bytes:
    return nla_pack(attr_type | NLA_F_NESTED, inner)


def nla_parse(data: bytes) -> dict[int, bytes]:
    attrs: dict[int, bytes] = {}
    off = 0
    while off + 4 <= len(data):
        nla_len, nla_type = struct.unpack_from("<HH", data, off)
        if nla_len < 4 or off + nla_len > len(data):
            break
        attrs[nla_type & 0x7FFF] = data[off + 4 : off + nla_len]
        off += (nla_len + 3) & ~3
    return attrs


@dataclass
class GenlMessage:
    msg_type: int
    flags: int
    seq: int
    cmd: int
    version: int
    attrs: dict[int, bytes]


class NetlinkError(OSError):
    pass


class Nl80211Socket:
    """Thread-safe Generic Netlink client for nl80211 requests and MLME events."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
        self._sock.bind((0, 0))
        self._sock.settimeout(0.25)
        self._seq = 1
        self._seq_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, tuple[threading.Event, list[GenlMessage], list[int]]] = {}
        self._events: queue.Queue[GenlMessage] = queue.Queue()
        self._stop = threading.Event()
        self._rx_thread = threading.Thread(target=self._recv_loop, name="nl80211-rx", daemon=True)
        self._rx_thread.start()

        self.family_id, mcast_groups = self._resolve_family("nl80211")
        if "mlme" in mcast_groups:
            self._sock.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, mcast_groups["mlme"])

    def close(self) -> None:
        self._stop.set()
        if self._rx_thread.is_alive():
            self._rx_thread.join(timeout=1.0)
        try:
            self._sock.close()
        except OSError:
            pass

    def _next_seq(self) -> int:
        with self._seq_lock:
            s = self._seq
            self._seq += 1
            return s

    def _recv_loop(self) -> None:
        while not self._stop.is_set():
            try:
                raw = self._sock.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                break

            off = 0
            while off + 16 <= len(raw):
                nl_len, nl_type, nl_flags, nl_seq, _nl_pid = struct.unpack_from("<IHHII", raw, off)
                if nl_len < 16 or off + nl_len > len(raw):
                    break
                body = raw[off + 16 : off + nl_len]
                off += (nl_len + 3) & ~3

                if nl_type == NLMSG_NOOP:
                    continue
                if nl_type == NLMSG_ERROR:
                    (errno_neg,) = struct.unpack_from("<i", body, 0)
                    with self._pending_lock:
                        entry = self._pending.get(nl_seq)
                    if entry is not None:
                        ev, _msgs, errs = entry
                        errs.append(-errno_neg)
                        ev.set()
                    continue
                if nl_type == NLMSG_DONE:
                    with self._pending_lock:
                        entry = self._pending.get(nl_seq)
                    if entry is not None:
                        entry[0].set()
                    continue

                if len(body) < 4:
                    continue
                cmd, ver, _res = struct.unpack_from("<BBH", body, 0)
                attrs = nla_parse(body[4:])
                msg = GenlMessage(nl_type, nl_flags, nl_seq, cmd, ver, attrs)

                with self._pending_lock:
                    entry = self._pending.get(nl_seq)
                if entry is not None:
                    ev, msgs, _errs = entry
                    msgs.append(msg)
                    if not (nl_flags & NLM_F_MULTI):
                        # Non-dump commands with NLM_F_ACK still get an NLMSG_ERROR(0) after any payload.
                        pass
                else:
                    self._events.put(msg)

    def _request_raw(
        self,
        family_id: int,
        cmd: int,
        nla_bytes: bytes,
        dump: bool = False,
        timeout: float = 4.0,
    ) -> list[GenlMessage]:
        seq = self._next_seq()
        flags = NLM_F_REQUEST | NLM_F_ACK | (NLM_F_DUMP if dump else 0)
        genl_hdr = struct.pack("<BBH", cmd, 1, 0)
        total_len = 16 + 4 + len(nla_bytes)
        nl_hdr = struct.pack("<IHHII", total_len, family_id, flags, seq, 0)
        pkt = nl_hdr + genl_hdr + nla_bytes

        ev = threading.Event()
        msgs: list[GenlMessage] = []
        errs: list[int] = []
        with self._pending_lock:
            self._pending[seq] = (ev, msgs, errs)
        try:
            self._sock.send(pkt)
            if not ev.wait(timeout):
                raise TimeoutError(f"nl80211 request timeout (cmd={cmd}, seq={seq})")
            if errs and errs[0] != 0:
                err = errs[0]
                raise NetlinkError(err, os.strerror(err) + f" (nl80211 cmd={cmd})")
            return msgs
        finally:
            with self._pending_lock:
                self._pending.pop(seq, None)

    def _resolve_family(self, name: str) -> tuple[int, dict[str, int]]:
        msgs = self._request_raw(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, nla_pack_str(CTRL_ATTR_FAMILY_NAME, name))
        if not msgs:
            raise RuntimeError(f"Failed to resolve generic netlink family '{name}'")
        attrs = msgs[0].attrs
        (fam_id,) = struct.unpack("<H", attrs[CTRL_ATTR_FAMILY_ID])
        groups: dict[str, int] = {}
        if CTRL_ATTR_MCAST_GROUPS in attrs:
            for _idx, grp_bytes in nla_parse(attrs[CTRL_ATTR_MCAST_GROUPS]).items():
                ga = nla_parse(grp_bytes)
                if CTRL_ATTR_MCAST_GRP_NAME in ga and CTRL_ATTR_MCAST_GRP_ID in ga:
                    gname = ga[CTRL_ATTR_MCAST_GRP_NAME].rstrip(b"\x00").decode("utf-8", errors="ignore")
                    (gid,) = struct.unpack("<I", ga[CTRL_ATTR_MCAST_GRP_ID])
                    groups[gname] = gid
        return fam_id, groups

    def request(self, cmd: int, nla_bytes: bytes, dump: bool = False) -> list[GenlMessage]:
        return self._request_raw(self.family_id, cmd, nla_bytes, dump=dump)

    def pop_event(self, timeout: float = 0.05) -> GenlMessage | None:
        try:
            return self._events.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_wiphy_info(self, phy_index: int) -> dict[int, bytes]:
        msgs = self.request(NL80211_CMD_GET_WIPHY, nla_pack_u32(NL80211_ATTR_WIPHY, phy_index), dump=True)
        return msgs[0].attrs if msgs else {}


# ---------------------------------------------------------------------------
# 802.11 Frame Encoders / Decoders
# ---------------------------------------------------------------------------
def parse_mac(mac: str | bytes) -> bytes:
    if isinstance(mac, bytes):
        if len(mac) != 6:
            raise ValueError(f"MAC must be 6 bytes, got {len(mac)}")
        return mac
    parts = mac.split(":")
    if len(parts) != 6:
        raise ValueError(f"Invalid MAC string: {mac!r}")
    return bytes(int(p, 16) for p in parts)


def fmt_mac(mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in mac)


def encode_ies(elements: list[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    for eid, val in elements:
        out.append(eid)
        out.append(len(val))
        out.extend(val)
    return bytes(out)


def decode_ies(data: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    off = 0
    while off + 2 <= len(data):
        eid = data[off]
        ln = data[off + 1]
        if off + 2 + ln > len(data):
            break
        out[eid] = data[off + 2 : off + 2 + ln]
        off += 2 + ln
    return out


def build_rsn_ie() -> bytes:
    # Version=1, Group=CCMP-128, Pairwise=[CCMP-128], AKM=[PSK], RSN Caps=0x000c
    return struct.pack(
        "<HIHIHIH",
        1,
        socket.htonl(WLAN_CIPHER_SUITE_CCMP),
        1,
        socket.htonl(WLAN_CIPHER_SUITE_CCMP),
        1,
        socket.htonl(WLAN_AKM_SUITE_PSK),
        12,
    )


def pack_mac_header(
    ftype: int,
    subtype: int,
    flags: int,
    addr1: bytes,
    addr2: bytes,
    addr3: bytes,
    seq_num: int = 0,
) -> bytes:
    fc = (ftype << 2) | (subtype << 4) | (flags << 8)
    seq_ctrl = (seq_num & 0xFFF) << 4
    return struct.pack("<HH6s6s6sH", fc, 0, addr1, addr2, addr3, seq_ctrl)


SUPPORTED_RATES = bytes([0x82, 0x84, 0x8B, 0x96, 0x24, 0x30, 0x48, 0x6C])


def build_beacon_head_tail(
    ap_mac: bytes,
    channel: int,
    encrypted: bool = True,
) -> tuple[bytes, bytes]:
    cap = 0x501 | (0x10 if encrypted else 0)
    hdr = pack_mac_header(
        IEEE80211_FTYPE_MGMT,
        IEEE80211_STYPE_BEACON,
        0,
        b"\xff" * 6,
        ap_mac,
        ap_mac,
    )
    fixed = struct.pack("<QHH", 0, 100, cap)
    head_ies = encode_ies([
        (WLAN_EID_SSID, b"\x00" * 32),
        (WLAN_EID_SUPP_RATES, SUPPORTED_RATES),
        (WLAN_EID_DS_PARAMS, bytes([channel])),
    ])
    tail_ies = encode_ies([(WLAN_EID_RSN, build_rsn_ie())]) if encrypted else b""
    return hdr + fixed + head_ies, tail_ies


def build_probe_response(
    ap_mac: bytes,
    target_mac: bytes,
    ssid: str,
    channel: int,
    seq_num: int,
    encrypted: bool = True,
) -> bytes:
    cap = 0x501 | (0x10 if encrypted else 0)
    hdr = pack_mac_header(
        IEEE80211_FTYPE_MGMT,
        IEEE80211_STYPE_PROBE_RESP,
        0,
        target_mac,
        ap_mac,
        ap_mac,
        seq_num,
    )
    fixed = struct.pack("<QHH", 0, 100, cap)
    elems: list[tuple[int, bytes]] = [
        (WLAN_EID_SSID, ssid.encode("ascii")),
        (WLAN_EID_SUPP_RATES, SUPPORTED_RATES),
        (WLAN_EID_DS_PARAMS, bytes([channel])),
    ]
    if encrypted:
        elems.append((WLAN_EID_RSN, build_rsn_ie()))
    return hdr + fixed + encode_ies(elems)


def build_auth_response(
    ap_mac: bytes,
    target_mac: bytes,
    seq_num: int,
    status_code: int = WLAN_STATUS_SUCCESS,
) -> bytes:
    hdr = pack_mac_header(
        IEEE80211_FTYPE_MGMT,
        IEEE80211_STYPE_AUTH,
        0,
        target_mac,
        ap_mac,
        ap_mac,
        seq_num,
    )
    return hdr + struct.pack("<HHH", WLAN_AUTH_OPEN, 2, status_code)


def build_assoc_response(
    ap_mac: bytes,
    target_mac: bytes,
    aid: int,
    seq_num: int,
    status_code: int = WLAN_STATUS_SUCCESS,
) -> bytes:
    hdr = pack_mac_header(
        IEEE80211_FTYPE_MGMT,
        IEEE80211_STYPE_ASSOC_RESP,
        0,
        target_mac,
        ap_mac,
        ap_mac,
        seq_num,
    )
    aid_field = (aid | 0xC000) if status_code == WLAN_STATUS_SUCCESS else 0
    ies = encode_ies([(WLAN_EID_SUPP_RATES, SUPPORTED_RATES)]) if status_code == WLAN_STATUS_SUCCESS else b""
    return hdr + struct.pack("<HHH", 0x411, status_code, aid_field) + ies


def build_action_frame(ap_mac: bytes, action_body: bytes, seq_num: int = 0) -> bytes:
    hdr = pack_mac_header(
        IEEE80211_FTYPE_MGMT,
        IEEE80211_STYPE_ACTION,
        0,
        b"\xff" * 6,
        ap_mac,
        b"\xff" * 6,
        seq_num,
    )
    return hdr + action_body


def build_deauth_frame(ap_mac: bytes, target_mac: bytes, seq_num: int, reason: int = WLAN_REASON_UNSPECIFIED) -> bytes:
    hdr = pack_mac_header(
        IEEE80211_FTYPE_MGMT,
        IEEE80211_STYPE_DEAUTH,
        0,
        target_mac,
        ap_mac,
        ap_mac,
        seq_num,
    )
    return hdr + struct.pack("<H", reason)


def pack_ccmp_data_frame(
    target_mac: bytes,
    source_mac: bytes,
    bssid_mac: bytes,
    eth_proto: int,
    payload: bytes,
    key: bytes | None,
    nonce_num: int,
    seq_num: int = 0,
    fromds: bool = True,
    tods: bool = False,
) -> bytes:
    llc_snap = b"\xAA\xAA\x03\x00\x00\x00" + struct.pack(">H", eth_proto) + payload
    key_id = 1 if target_mac == b"\xff" * 6 else 0
    protected = key is not None
    flags = (1 if tods else 0) | (2 if fromds else 0) | (0x40 if protected else 0)
    hdr = pack_mac_header(IEEE80211_FTYPE_DATA, 0, flags, target_mac, source_mac, bssid_mac, seq_num)
    if not protected:
        return hdr + llc_snap

    pn_hi = nonce_num >> 16
    ccmp_hdr = struct.pack("<HHI", nonce_num & 0xFFFF, 0x2000 | (key_id << 14), pn_hi)
    ccm_nonce = b"\x00" + source_mac + struct.pack(">Q", nonce_num)[2:]
    fc_aad = struct.pack(
        "<H",
        (IEEE80211_FTYPE_DATA << 2)
        | ((1 if tods else 0) << 8)
        | ((1 if fromds else 0) << 9)
        | (1 << 14),
    )
    aad = fc_aad + target_mac + source_mac + bssid_mac + b"\x00\x00"
    ct_tag = AESCCM(key, tag_length=8).encrypt(ccm_nonce, llc_snap, aad)
    return hdr + ccmp_hdr + ct_tag


def unpack_ccmp_data_frame(raw_frame: bytes, key: bytes | None) -> tuple[bytes, bytes, bytes, bool, bool, int, bytes] | None:
    """Parse an 802.11 Data frame -> (addr1, addr2, addr3, tods, fromds, eth_proto, eth_payload)."""
    if len(raw_frame) < 24:
        return None
    fc, _dur, addr1, addr2, addr3, _seq = struct.unpack_from("<HH6s6s6sH", raw_frame, 0)
    ftype = (fc >> 2) & 3
    subtype = (fc >> 4) & 0xF
    if ftype != IEEE80211_FTYPE_DATA or (subtype not in (0, 8)):  # Data or QoS Data
        return None
    hdr_len = 26 if subtype == 8 else 24
    if len(raw_frame) < hdr_len + 8:
        return None
    tods = bool(fc & 0x0100)
    fromds = bool(fc & 0x0200)
    protected = bool(fc & 0x4000)
    body = raw_frame[hdr_len:]

    if body[:3] == b"\xAA\xAA\x03":
        protected = False
    elif protected and len(body) >= 16 and body[8:11] == b"\xAA\xAA\x03":
        # Some mac80211/Realtek drivers decrypt in-place but leave the 8-byte CCMP IV header.
        protected = False
        body = body[8:]
        if len(body) >= 16:
            body = body[:-8]

    if protected:
        if key is None or len(body) < 16:
            return None
        pn0, ext_iv, pn_hi = struct.unpack_from("<HHI", body, 0)
        if not (ext_iv & 0x2000):
            return None
        pn = pn0 | (pn_hi << 16)
        prio = (struct.unpack_from("<H", raw_frame, 24)[0] & 0x0F) if subtype == 8 else 0
        ccm_nonce = bytes([prio]) + addr2 + struct.pack(">Q", pn)[2:]
        fc_aad = struct.pack(
            "<H",
            (IEEE80211_FTYPE_DATA << 2)
            | (0x80 if subtype == 8 else 0)
            | ((1 if tods else 0) << 8)
            | ((1 if fromds else 0) << 9)
            | (1 << 14),
        )
        aad = fc_aad + addr1 + addr2 + addr3 + b"\x00\x00"
        if subtype == 8:
            aad += struct.pack("<H", prio)
        ct_mic = body[8:]
        decrypted: bytes | None = None
        for cand in (ct_mic, ct_mic[:-4]) if len(ct_mic) >= 12 else (ct_mic,):
            try:
                decrypted = AESCCM(key, tag_length=8).decrypt(ccm_nonce, cand, aad)
                break
            except Exception:
                continue
        if decrypted is None:
            return None
        body = decrypted

    if len(body) < 8 or body[:3] != b"\xAA\xAA\x03":
        return None
    (eth_proto,) = struct.unpack_from(">H", body, 6)
    return addr1, addr2, addr3, tods, fromds, eth_proto, body[8:]


def strip_radiotap(pkt: bytes) -> tuple[bytes, int | None, int]:
    if len(pkt) < 8 or pkt[0] != 0:
        return b"", None, 0
    (rt_len,) = struct.unpack_from("<H", pkt, 2)
    if rt_len < 8 or rt_len > len(pkt):
        return b"", None, 0
    (present,) = struct.unpack_from("<I", pkt, 4)
    freq: int | None = None
    rt_flags = 0
    off = 8
    p = present
    while p & 0x80000000 and off + 4 <= rt_len:
        (p,) = struct.unpack_from("<I", pkt, off)
        off += 4
    if present & 0x01:  # TSFT (8B, align 8)
        off = (off + 7) & ~7
        off += 8
    if present & 0x02:  # Flags (1B)
        if off + 1 <= rt_len:
            rt_flags = pkt[off]
        off += 1
    if present & 0x04:  # Rate (1B)
        off += 1
    if present & 0x08:  # Channel (2B freq + 2B flags, align 2)
        off = (off + 1) & ~1
        if off + 4 <= rt_len:
            (freq, _flags) = struct.unpack_from("<HH", pkt, off)
    payload = pkt[rt_len:]
    if (rt_flags & 0x10) and len(payload) > 4:  # IEEE80211_RADIOTAP_F_FCS
        payload = payload[:-4]
    return payload, freq, rt_flags


def wrap_radiotap_tx(frame_80211: bytes) -> bytes:
    return b"\x00\x00\x08\x00\x00\x00\x00\x00" + frame_80211


def build_arp_reply_eth(src_mac: bytes, src_ip: str, dst_mac: bytes, dst_ip: str) -> bytes:
    """Build a 42-byte Ethernet unicast ARP Reply packet."""
    eth = struct.pack(">6s6sH", dst_mac, src_mac, ETH_P_ARP)
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, 2,
        src_mac, socket.inet_aton(src_ip),
        dst_mac, socket.inet_aton(dst_ip),
    )
    return eth + arp


def parse_arp_request(payload: bytes) -> tuple[bytes, str, str] | None:
    """If payload is an Ethernet IPv4 ARP Request, return (sender_mac, sender_ip, target_ip)."""
    if len(payload) < 28:
        return None
    htype, ptype, hlen, plen, oper = struct.unpack_from("!HHBBH", payload, 0)
    if (htype, ptype, hlen, plen, oper) != (1, 0x0800, 6, 4, 1):
        return None
    sha = payload[8:14]
    spa = socket.inet_ntoa(payload[14:18])
    tpa = socket.inet_ntoa(payload[24:28])
    return sha, spa, tpa


# ---------------------------------------------------------------------------
# LDN Crypto & Frames (Protocol 1 / NX, Version 4)
# ---------------------------------------------------------------------------
class LdnKeyDerivation:
    """Derives LDN advertisement and WLAN CCMP data keys from Switch 1 sources."""

    def __init__(self, secrets_obj: Nx1Secrets) -> None:
        self.master_key_00 = secrets_obj.master_key_00
        self.aes_kek_source = secrets_obj.aes_kek_generation_source
        self.aes_key_source = secrets_obj.aes_key_generation_source
        self.adv_source = secrets_obj.ldn_advertise_source
        self.data_source = secrets_obj.ldn_data_source
        self.challenge_key = secrets_obj.ldn_challenge_key

    @staticmethod
    def _ecb_decrypt(key: bytes, data: bytes) -> bytes:
        dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return dec.update(data) + dec.finalize()

    def _derive_key(self, data: bytes, source: bytes) -> bytes:
        k = self._ecb_decrypt(self.master_key_00, self.aes_kek_source)
        k = self._ecb_decrypt(k, source)
        k = self._ecb_decrypt(k, self.aes_key_source)
        seed = hashlib.sha256(data).digest()[:16]
        return self._ecb_decrypt(k, seed)

    def derive_advertise_key(self, network_id_be: bytes) -> bytes:
        return self._derive_key(network_id_be, self.adv_source)

    def derive_data_key(self, server_random: bytes, passphrase: bytes) -> bytes:
        if len(passphrase) > 64:
            raise ValueError("LDN passphrase exceeds 64 bytes")
        return self._derive_key(server_random + passphrase, self.data_source)


@dataclass
class ParticipantInfo:
    ip_address: str = "0.0.0.0"
    mac_address: bytes = b"\x00" * 6
    connected: bool = False
    name: bytes = b""
    app_version: int = 0
    platform: int = PLATFORM_NX


def encode_network_id(local_comm_id: int, scene_id: int, ssid: bytes, endian: str = ">") -> bytes:
    return struct.pack(f"{endian}Q2xH4x16s", local_comm_id, scene_id, ssid)


def decode_network_id(raw: bytes, endian: str = ">") -> tuple[int, int, bytes]:
    return struct.unpack(f"{endian}Q2xH4x16s", raw)


def encode_advertisement_info_v1(
    server_random: bytes,
    security_mode: int,
    accept_policy: int,
    band: int,
    channel: int,
    max_participants: int,
    num_participants: int,
    participants: list[ParticipantInfo],
    application_data: bytes,
    challenge: int,
) -> bytes:
    if len(application_data) > 384:
        raise ValueError(f"application_data exceeds 384 bytes: {len(application_data)}")
    out = bytearray()
    out.extend(server_random)
    out.extend(struct.pack(">HBBHBB", security_mode, accept_policy, 0, (band << 10) | channel, max_participants, num_participants))
    for i in range(8):
        p = participants[i] if i < len(participants) else ParticipantInfo()
        name = p.name[:32].ljust(32, b"\x00")
        out.extend(socket.inet_aton(p.ip_address))
        out.extend(p.mac_address)
        out.append(1 if p.connected else 0)
        out.append(p.platform)
        out.extend(name)
        out.extend(struct.pack(">H10x", p.app_version))
    out.extend(struct.pack(">HH", 0, len(application_data)))
    out.extend(application_data.ljust(384, b"\x00"))
    out.extend(b"\x00" * 412)
    out.extend(struct.pack(">Q", challenge))
    assert len(out) == 0x500
    return bytes(out)


def encode_advertisement_action(
    kd: LdnKeyDerivation,
    local_comm_id: int,
    scene_id: int,
    ssid: bytes,
    version: int,
    nonce4: bytes,
    plaintext_0x500: bytes,
    plain_mode: bool = False,
) -> bytes:
    assert len(ssid) == 16 and len(nonce4) == 4 and len(plaintext_0x500) == 0x500
    net_id_be = encode_network_id(local_comm_id, scene_id, ssid, ">")
    fmt = ADVERTISE_FORMAT_PLAIN if plain_mode else ADVERTISE_FORMAT_AES_CTR
    sub_hdr = net_id_be + struct.pack(">BBH4s", version, fmt, len(plaintext_0x500), nonce4)
    digest = hashlib.sha256(sub_hdr + (b"\x00" * 32) + plaintext_0x500).digest()
    body = digest + plaintext_0x500
    if not plain_mode:
        adv_key = kd.derive_advertise_key(net_id_be)
        enc = Cipher(algorithms.AES(adv_key), modes.CTR(nonce4 + b"\x00" * 12)).encryptor()
        body = enc.update(body) + enc.finalize()
    return b"\x7F\x00\x22\xAA\x04\x00\x01\x01\x00\x00\x00\x00" + sub_hdr + body


def decode_advertisement_action(
    kd: LdnKeyDerivation, action_bytes: bytes
) -> tuple[int, int, bytes, int, bytes]:
    """Decode & verify an LDN v1/CTR Action payload -> (local_comm_id, scene_id, ssid, version, plaintext)."""
    if len(action_bytes) < 12 + 40 + 32 + 0x500:
        raise ValueError("Advertisement action frame too short")
    if action_bytes[:8] != b"\x7F\x00\x22\xAA\x04\x00\x01\x01":
        raise ValueError("Not an LDN advertisement action frame")
    sub_hdr = action_bytes[12 : 12 + 40]
    net_id_be = sub_hdr[:32]
    local_comm_id, scene_id, ssid = decode_network_id(net_id_be, ">")
    version, fmt, size, nonce4 = struct.unpack_from(">BBH4s", sub_hdr, 32)
    if size != 0x500 or fmt not in (ADVERTISE_FORMAT_PLAIN, ADVERTISE_FORMAT_AES_CTR):
        raise ValueError(f"Unsupported advertisement format={fmt} size={size}")
    enc_body = action_bytes[12 + 40 : 12 + 40 + 32 + size]
    if fmt == ADVERTISE_FORMAT_AES_CTR:
        adv_key = kd.derive_advertise_key(net_id_be)
        dec = Cipher(algorithms.AES(adv_key), modes.CTR(nonce4 + b"\x00" * 12)).decryptor()
        body = dec.update(enc_body) + dec.finalize()
    else:
        body = enc_body
    sha, plaintext = body[:32], body[32:]
    if hashlib.sha256(sub_hdr + b"\x00" * 32 + plaintext).digest() != sha:
        raise ValueError("Advertisement SHA-256 verification failed")
    return local_comm_id, scene_id, ssid, version, plaintext


@dataclass
class DecodedChallengeReq:
    flags: int
    token: int
    nonce: int
    device_id: int
    unk: bytes


def decode_challenge_request(data: bytes, challenge_key: bytes) -> DecodedChallengeReq:
    if len(data) != 0x300:
        raise ValueError(f"ChallengeRequest wrong size {len(data)}")
    mac = data[4:36]
    body = data[48 : 48 + 0x2D0]
    if not hmac.compare_digest(mac, hmac.digest(challenge_key, body, "sha256")):
        raise ValueError("ChallengeRequest HMAC mismatch")
    flags = body[4]
    token, nonce, device_id, unk = struct.unpack_from("<QQQ16s", body, 8)
    return DecodedChallengeReq(flags=flags, token=token, nonce=nonce, device_id=device_id, unk=unk)


def encode_challenge_response(
    challenge_key: bytes,
    nonce: int,
    device_id_client: int,
    device_id_host: int,
    unk_client: bytes,
    flags: int = 2,
) -> bytes:
    body = bytearray(0xD0)
    struct.pack_into("<IQQQ16s16s", body, 4, flags, nonce, device_id_client, device_id_host, unk_client, b"\x00" * 16)
    mac = hmac.digest(challenge_key, bytes(body), "sha256")
    return struct.pack("<I32s12x", 0, mac) + bytes(body)


@dataclass
class DecodedAuthFrame:
    version: int
    status_code: int
    is_response: bool
    local_comm_id: int
    scene_id: int
    ssid: bytes
    server_random: bytes
    client_random: bytes
    username: bytes
    app_version: int
    platform: int
    challenge: bytes


def decode_auth_frame(data: bytes) -> DecodedAuthFrame:
    if len(data) < 6 + 0x48:
        raise ValueError("AuthenticationFrame too short")
    if data[:5] != b"\x00\x22\xAA\x01\x02":
        raise ValueError("Not an LDN authentication frame")
    version, size_lo, status_code, is_resp, size_hi, fmt = struct.unpack_from(">BBBBBB", data, 6)
    if fmt != AUTH_FORMAT_PLAIN:
        raise ValueError(f"Unsupported auth format {fmt} (expected plain for protocol 1)")
    local_comm_id, scene_id, ssid = decode_network_id(data[14:46], "<")
    server_random = data[46:62]
    client_random = data[62:78]
    size = (size_hi << 8) | size_lo
    payload = data[78 : 78 + size]
    if len(payload) != size:
        raise ValueError("Truncated auth payload")
    if is_resp:
        platform = payload[0] if version >= 3 and len(payload) >= 1 else 0
        chal = payload[0x84:0x184] if version >= 3 and len(payload) >= 0x184 else b""
        username = b""
        app_version = 0
    else:
        username = payload[:32].rstrip(b"\x00")
        app_version, platform = struct.unpack_from(">HB", payload, 32)
        chal = payload[64 + 0x24 : 64 + 0x24 + 0x300] if version >= 3 and len(payload) >= 64 + 0x24 + 0x300 else b""
    return DecodedAuthFrame(
        version=version,
        status_code=status_code,
        is_response=bool(is_resp),
        local_comm_id=local_comm_id,
        scene_id=scene_id,
        ssid=ssid,
        server_random=server_random,
        client_random=client_random,
        username=username,
        app_version=app_version,
        platform=platform,
        challenge=chal,
    )


def encode_auth_response(
    version: int,
    status_code: int,
    local_comm_id: int,
    scene_id: int,
    ssid: bytes,
    server_random: bytes,
    client_random: bytes,
    platform: int = PLATFORM_OUNCE,
    challenge_resp: bytes = b"",
) -> bytes:
    payload = bytearray()
    if version >= 3:
        payload.append(platform)
        payload.extend(b"\x00" * 0x83)
        payload.extend(challenge_resp)
    hdr = struct.pack(
        ">BBBBBB2x",
        version,
        len(payload) & 0xFF,
        status_code,
        1,
        (len(payload) >> 8) & 0xFF,
        AUTH_FORMAT_PLAIN,
    )
    net_id_le = encode_network_id(local_comm_id, scene_id, ssid, "<")
    return b"\x00\x22\xAA\x01\x02\x00" + hdr + net_id_le + server_random + client_random + bytes(payload)


def encode_disconnect_frame(reason: int = DISCONNECT_NETWORK_DESTROYED) -> bytes:
    return b"\x00\x22\xAA\x01\x03\x00" + bytes([reason]) + b"\x00" * 31


# ---------------------------------------------------------------------------
# Linux AP / Monitor-TAP Host Engine
# ---------------------------------------------------------------------------
def _run_cmd(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(args), check=check, capture_output=True, text=True)


def _sysfs_phy_index(ifname: str) -> tuple[int, str]:
    p = f"/sys/class/net/{ifname}/phy80211/index"
    with open(p, encoding="utf-8") as f:
        idx = int(f.read().strip())
    np = f"/sys/class/net/{ifname}/phy80211/name"
    with open(np, encoding="utf-8") as f:
        pname = f.read().strip()
    return idx, pname


class LdnAccessPoint:
    """Hosts an encrypted LDN Protocol-1/v4 network using nl80211 AP mode (+ optional monitor/TAP)."""

    def __init__(
        self,
        ifname: str,
        channel: int,
        secrets_obj: Nx1Secrets,
        application_data: bytes,
        host_name: str = "LcsHost",
        mode: str = "ap",
        sniff_diag: bool = False,
        on_station_authenticated: Callable[[str, bytes, str], None] | None = None,
        on_station_left: Callable[[bytes], None] | None = None,
    ) -> None:
        if channel not in (1, 6, 11, 36, 40, 44, 48):
            raise ValueError(f"Unsupported LDN channel: {channel}")
        if mode not in ("ap", "ap-tap"):
            raise ValueError(f"Unsupported mode: {mode}")

        self.ifname = ifname
        self.channel = channel
        self.freq = CHANNELS[channel]
        self.band = CHANNEL_BANDS[channel]
        self.mode = mode
        self.sniff_diag = sniff_diag
        self.secrets = secrets_obj
        self.kd = LdnKeyDerivation(secrets_obj)
        self.on_station_authenticated = on_station_authenticated
        self.on_station_left = on_station_left

        self.ssid_bytes = secrets.token_bytes(16)
        self.ssid_hex = self.ssid_bytes.hex()
        self.server_random = secrets.token_bytes(16)
        self.data_key = self.kd.derive_data_key(self.server_random, secrets_obj.lcs_passphrase)
        # qlaunch (0x0100000000001000) is a system title without application ticket challenge.
        self.challenge_token = 0
        self.host_device_id = random.randint(1, 0xFFFFFFFFFFFFFFFF)
        self.network_id = random.randint(2, 127)
        self.host_ip = f"169.254.{self.network_id}.1"
        self.advert_nonce = random.randint(0, 0xFFFFFFFF)

        self.application_data = application_data
        self.accept_policy = ACCEPT_ALL
        self.participants: list[ParticipantInfo] = [ParticipantInfo() for _ in range(8)]
        self.stations_by_mac: dict[bytes, int] = {}  # mac -> aid (slot 1..7)
        self.authed_macs: set[bytes] = set()

        self._seq_id = 0
        self._data_nonce = 100
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._nl: Nl80211Socket | None = None
        self._ifindex = 0
        self._phy_index = 0
        self._phy_name = ""
        self._ap_mac = b"\x00" * 6
        self._mon_ifname = "ldn_mon"
        self._mon_ifindex: int | None = None
        self._mon_sock: socket.socket | None = None
        self._ap_raw_sock: socket.socket | None = None
        self._tap_ifname = "ldn-tap"
        self._tap_fd: int | None = None
        self._threads: list[threading.Thread] = []
        self._action_via_monitor = False
        self._diag_seen = 0

    def _next_seq_id(self) -> int:
        with self._lock:
            self._seq_id = (self._seq_id + 1) & 0xFFF
            return self._seq_id

    def set_application_data(self, data: bytes) -> None:
        with self._lock:
            self.application_data = data
            self.advert_nonce = (self.advert_nonce + 1) & 0xFFFFFFFF
        self._send_advertisement()

    def set_accept_policy(self, policy: int) -> None:
        with self._lock:
            self.accept_policy = policy
            self.advert_nonce = (self.advert_nonce + 1) & 0xFFFFFFFF
        self._send_advertisement()

    def _build_current_advertisement(self) -> bytes:
        with self._lock:
            num_part = sum(1 for p in self.participants if p.connected)
            nonce4 = struct.pack(">I", self.advert_nonce)
            info = encode_advertisement_info_v1(
                server_random=self.server_random,
                security_mode=SECURITY_MODE_PROD,
                accept_policy=self.accept_policy,
                band=self.band,
                channel=self.channel,
                max_participants=8,
                num_participants=num_part,
                participants=self.participants,
                application_data=self.application_data,
                challenge=self.challenge_token,
            )
            return encode_advertisement_action(
                self.kd,
                local_comm_id=QLAUNCH_LOCAL_COMM_ID,
                scene_id=LCS_SCENE_ID,
                ssid=self.ssid_bytes,
                version=4,
                nonce4=nonce4,
                plaintext_0x500=info,
            )

    def _register_mgmt_frames(self) -> None:
        assert self._nl is not None
        for stype in (
            IEEE80211_STYPE_ASSOC_REQ,
            IEEE80211_STYPE_PROBE_REQ,
            IEEE80211_STYPE_DISASSOC,
            IEEE80211_STYPE_AUTH,
            IEEE80211_STYPE_DEAUTH,
        ):
            ftype = (stype << 4) | (IEEE80211_FTYPE_MGMT << 2)
            attrs = (
                nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex)
                + nla_pack_u16(NL80211_ATTR_FRAME_TYPE, ftype)
                + nla_pack(NL80211_ATTR_FRAME_MATCH, b"")
            )
            self._nl.request(NL80211_CMD_REGISTER_FRAME, attrs)

    def _send_mgmt_frame(self, raw_frame: bytes, no_wait_ack: bool = False) -> None:
        assert self._nl is not None
        attrs = nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex) + nla_pack(NL80211_ATTR_FRAME, raw_frame)
        if no_wait_ack:
            attrs += nla_pack_flag(NL80211_ATTR_DONT_WAIT_FOR_ACK, True)
        self._nl.request(NL80211_CMD_FRAME, attrs)

    def _send_control_port_frame(self, mac: bytes, payload: bytes) -> None:
        assert self._nl is not None
        attrs = (
            nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex)
            + nla_pack(NL80211_ATTR_FRAME, payload)
            + nla_pack(NL80211_ATTR_MAC, mac)
            + nla_pack_u16(NL80211_ATTR_CONTROL_PORT_ETHERTYPE, ETH_P_OUI)
        )
        self._nl.request(NL80211_CMD_CONTROL_PORT_FRAME, attrs)

    def _send_advertisement(self) -> None:
        action_body = self._build_current_advertisement()
        raw_80211 = build_action_frame(self._ap_mac, action_body, self._next_seq_id())
        if self._action_via_monitor and self._mon_sock is not None:
            self._mon_sock.send(wrap_radiotap_tx(raw_80211))
            return
        try:
            self._send_mgmt_frame(raw_80211, no_wait_ack=True)
        except OSError as exc:
            LOG.warning("NL80211_CMD_FRAME Action TX failed (%s) -> switching Action TX to passive %s", exc, self._mon_ifname)
            self._ensure_passive_monitor()
            self._action_via_monitor = True
            if self._mon_sock is not None:
                self._mon_sock.send(wrap_radiotap_tx(raw_80211))

    def _ensure_passive_monitor(self) -> None:
        if self._mon_sock is not None:
            return
        assert self._nl is not None
        # Delete stale interface if left over from an unclean crash
        _run_cmd("ip", "link", "del", self._mon_ifname, check=False)
        mntr_flags = nla_pack_nested(NL80211_ATTR_MNTR_FLAGS, nla_pack_flag(NL80211_MNTR_FLAG_OTHER_BSS, True))
        attrs = (
            nla_pack_u32(NL80211_ATTR_WIPHY, self._phy_index)
            + nla_pack_str(NL80211_ATTR_IFNAME, self._mon_ifname)
            + nla_pack_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_MONITOR)
            + mntr_flags
        )
        msgs = self._nl.request(NL80211_CMD_NEW_INTERFACE, attrs)
        if msgs and NL80211_ATTR_IFINDEX in msgs[0].attrs:
            (self._mon_ifindex,) = struct.unpack("<I", msgs[0].attrs[NL80211_ATTR_IFINDEX])
        else:
            self._mon_ifindex = socket.if_nametoindex(self._mon_ifname)
        _run_cmd("ip", "link", "set", self._mon_ifname, "up")
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        s.settimeout(0.25)
        s.bind((self._mon_ifname, 0))
        self._mon_sock = s
        LOG.info("Created passive monitor VIF %s (ifindex=%s)", self._mon_ifname, self._mon_ifindex)

    def _setup_tap(self) -> None:
        _run_cmd("ip", "link", "del", self._tap_ifname, check=False)
        fd = os.open("/dev/net/tun", os.O_RDWR)
        req = struct.pack("16sH", self._tap_ifname.encode("ascii"), IFF_TAP | IFF_NO_PI)
        fcntl.ioctl(fd, TUNSETIFF, req)
        self._tap_fd = fd
        mac_str = fmt_mac(self._ap_mac)
        _run_cmd("ip", "link", "set", "dev", self._tap_ifname, "address", mac_str, "mtu", "1400")
        try:
            with open(f"/proc/sys/net/ipv6/conf/{self._tap_ifname}/disable_ipv6", "w", encoding="utf-8") as f:
                f.write("1")
        except OSError:
            pass
        _run_cmd("ip", "link", "set", self._tap_ifname, "up")
        _run_cmd("ip", "addr", "replace", f"{self.host_ip}/24", "broadcast", f"169.254.{self.network_id}.255", "dev", self._tap_ifname)
        LOG.info("TAP interface %s UP at %s/24 (MAC %s)", self._tap_ifname, self.host_ip, mac_str)

    def start(self) -> None:
        self._phy_index, self._phy_name = _sysfs_phy_index(self.ifname)
        self._ifindex = socket.if_nametoindex(self.ifname)

        # Reset & switch interface into nl80211 AP mode
        _run_cmd("ip", "link", "del", self._mon_ifname, check=False)
        _run_cmd("ip", "link", "del", self._tap_ifname, check=False)
        _run_cmd("ip", "link", "set", self.ifname, "down")
        self._nl = Nl80211Socket()
        self._nl.request(
            NL80211_CMD_SET_INTERFACE,
            nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex)
            + nla_pack_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_AP),
        )
        _run_cmd("ip", "link", "set", self.ifname, "up")
        try:
            with open(f"/proc/sys/net/ipv6/conf/{self.ifname}/disable_ipv6", "w", encoding="utf-8") as f:
                f.write("1")
        except OSError:
            pass

        with open(f"/sys/class/net/{self.ifname}/address", encoding="utf-8") as f:
            self._ap_mac = parse_mac(f.read().strip())

        self.participants[0] = ParticipantInfo(
            ip_address=self.host_ip,
            mac_address=self._ap_mac,
            connected=True,
            name=b"LcsHost",
            app_version=1,
            platform=PLATFORM_OUNCE,
        )

        head, tail = build_beacon_head_tail(self._ap_mac, self.channel, encrypted=True)
        ap_attrs = (
            nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex)
            + nla_pack(NL80211_ATTR_SSID, self.ssid_hex.encode("ascii"))
            + nla_pack(NL80211_ATTR_MAC, self._ap_mac)
            + nla_pack_u32(NL80211_ATTR_WIPHY_FREQ, self.freq)
            + nla_pack_u32(NL80211_ATTR_CHANNEL_WIDTH, NL80211_CHAN_WIDTH_20)
            + nla_pack_u32(NL80211_ATTR_CENTER_FREQ1, self.freq)
            + nla_pack(NL80211_ATTR_BEACON_HEAD, head)
            + nla_pack(NL80211_ATTR_BEACON_TAIL, tail)
            + nla_pack_u32(NL80211_ATTR_BEACON_INTERVAL, 100)
            + nla_pack_u32(NL80211_ATTR_DTIM_PERIOD, 3)
            + nla_pack_u32(NL80211_ATTR_HIDDEN_SSID, NL80211_HIDDEN_SSID_ZERO_CONTENTS)
            + nla_pack_flag(NL80211_ATTR_CONTROL_PORT, True)
            + nla_pack_u16(NL80211_ATTR_CONTROL_PORT_ETHERTYPE, ETH_P_OUI)
            + nla_pack_flag(NL80211_ATTR_CONTROL_PORT_OVER_NL80211, True)
            + nla_pack_flag(NL80211_ATTR_SOCKET_OWNER, True)
        )
        self._nl.request(NL80211_CMD_START_AP, ap_attrs)

        key_nested = nla_pack_nested(
            NL80211_ATTR_KEY,
            nla_pack_u8(NL80211_KEY_IDX, 1)
            + nla_pack(NL80211_KEY_DATA, self.data_key)
            + nla_pack_u32(NL80211_KEY_CIPHER, WLAN_CIPHER_SUITE_CCMP),
        )
        self._nl.request(NL80211_CMD_NEW_KEY, nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex) + key_nested)

        key_def_nested = nla_pack_nested(
            NL80211_ATTR_KEY,
            nla_pack_u8(NL80211_KEY_IDX, 1)
            + nla_pack_flag(NL80211_KEY_DEFAULT, True)
            + nla_pack_nested(NL80211_ATTR_KEY_DEFAULT_TYPES_COMPAT(), nla_pack_flag(NL80211_KEY_DEFAULT_TYPE_MULTICAST, True)),
        )
        self._nl.request(NL80211_CMD_SET_KEY, nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex) + key_def_nested)

        self._register_mgmt_frames()

        if self.mode == "ap-tap":
            _run_cmd("ip", "addr", "flush", "dev", self.ifname, check=False)
            self._ensure_passive_monitor()
            self._setup_tap()
            self._action_via_monitor = True
        else:
            _run_cmd(
                "ip", "addr", "replace",
                f"{self.host_ip}/24", "broadcast", f"169.254.{self.network_id}.255",
                "dev", self.ifname,
            )
            # Keep passive ldn_mon active in ap mode to proxy ToDS=0 ARP broadcasts.
            self._ensure_passive_monitor()
            raw_s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            raw_s.bind((self.ifname, 0))
            self._ap_raw_sock = raw_s

        LOG.info(
            "LDN AP LIVE! iface=%s (%s, mode=%s) MAC=%s ch=%d (%dMHz) ssid=%.12s... host_ip=%s",
            self.ifname, self._phy_name, self.mode, fmt_mac(self._ap_mac),
            self.channel, self.freq, self.ssid_hex, self.host_ip,
        )

        self._threads = [
            threading.Thread(target=self._advert_loop, name="ldn-adv", daemon=True),
            threading.Thread(target=self._event_loop, name="ldn-events", daemon=True),
        ]
        if self.mode == "ap-tap":
            self._threads.append(threading.Thread(target=self._mon_rx_tap_loop, name="ldn-mon-rx", daemon=True))
            self._threads.append(threading.Thread(target=self._tap_tx_mon_loop, name="ldn-tap-tx", daemon=True))
        else:
            self._threads.append(threading.Thread(target=self._ap_mon_helper_loop, name="ldn-ap-mon", daemon=True))

        for t in self._threads:
            t.start()

    def stop(self) -> None:
        self._stop.set()
        if self._nl is not None:
            for mac in list(self.authed_macs):
                try:
                    self._send_control_port_frame(mac, encode_disconnect_frame(DISCONNECT_NETWORK_DESTROYED))
                except OSError:
                    pass
        for t in self._threads:
            if t.is_alive():
                t.join(timeout=1.5)
        if self._ap_raw_sock is not None:
            try:
                self._ap_raw_sock.close()
            except OSError:
                pass
            self._ap_raw_sock = None
        if self._mon_sock is not None:
            try:
                self._mon_sock.close()
            except OSError:
                pass
            self._mon_sock = None
        if self._tap_fd is not None:
            try:
                os.close(self._tap_fd)
            except OSError:
                pass
            self._tap_fd = None
        if self._nl is not None:
            try:
                self._nl.request(NL80211_CMD_STOP_AP, nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex))
            except OSError:
                pass
            if self._mon_ifindex is not None:
                try:
                    self._nl.request(NL80211_CMD_DEL_INTERFACE, nla_pack_u32(NL80211_ATTR_IFINDEX, self._mon_ifindex))
                except OSError:
                    _run_cmd("ip", "link", "del", self._mon_ifname, check=False)
            _run_cmd("ip", "addr", "flush", "dev", self.ifname, check=False)
            _run_cmd("ip", "link", "set", self.ifname, "down", check=False)
            try:
                self._nl.request(
                    NL80211_CMD_SET_INTERFACE,
                    nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex)
                    + nla_pack_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_STATION),
                )
            except OSError:
                pass
            self._nl.close()
            self._nl = None

    def _advert_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._send_advertisement()
            except Exception as exc:
                LOG.debug("Advertisement TX error: %s", exc)
            self._stop.wait(0.1)

    def _event_loop(self) -> None:
        assert self._nl is not None
        while not self._stop.is_set():
            msg = self._nl.pop_event(timeout=0.15)
            if msg is None:
                continue
            try:
                if msg.cmd == NL80211_CMD_FRAME and NL80211_ATTR_FRAME in msg.attrs:
                    self._handle_mgmt_rx(msg.attrs[NL80211_ATTR_FRAME])
                elif msg.cmd == NL80211_CMD_CONTROL_PORT_FRAME and NL80211_ATTR_FRAME in msg.attrs:
                    src = msg.attrs.get(NL80211_ATTR_MAC, b"\x00" * 6)
                    self._handle_control_port_rx(src, msg.attrs[NL80211_ATTR_FRAME])
                elif msg.cmd == NL80211_CMD_DEL_STATION and NL80211_ATTR_MAC in msg.attrs:
                    self._remove_station(msg.attrs[NL80211_ATTR_MAC], send_nl_del=False)
            except Exception as exc:
                LOG.warning("Event handler error (cmd=%d): %s", msg.cmd, exc)

    def _handle_mgmt_rx(self, frame: bytes) -> None:
        if len(frame) < 24:
            return
        fc, _dur, _a1, addr2, addr3, _seq = struct.unpack_from("<HH6s6s6sH", frame, 0)
        ftype = (fc >> 2) & 3
        subtype = (fc >> 4) & 0xF
        if ftype != IEEE80211_FTYPE_MGMT:
            return
        body = frame[24:]

        if subtype == IEEE80211_STYPE_PROBE_REQ:
            ies = decode_ies(body)
            if ies.get(WLAN_EID_SSID) == self.ssid_hex.encode("ascii"):
                LOG.info("802.11 ProbeReq matched SSID from %s -> ProbeResp", fmt_mac(addr2))
                resp = build_probe_response(self._ap_mac, addr2, self.ssid_hex, self.channel, self._next_seq_id(), True)
                self._send_mgmt_frame(resp)

        elif subtype == IEEE80211_STYPE_AUTH and addr3 == self._ap_mac and len(body) >= 6:
            alg, seq_num, _status = struct.unpack_from("<HHH", body, 0)
            if alg == WLAN_AUTH_OPEN and seq_num == 1:
                LOG.info("802.11 Open Auth seq=1 from %s -> Auth seq=2 OK", fmt_mac(addr2))
                self._send_mgmt_frame(build_auth_response(self._ap_mac, addr2, self._next_seq_id()))

        elif subtype == IEEE80211_STYPE_ASSOC_REQ and len(body) >= 4:
            cap, listen_int = struct.unpack_from("<HH", body, 0)
            ies = decode_ies(body[4:])
            if ies.get(WLAN_EID_SSID) == self.ssid_hex.encode("ascii"):
                resp = self._handle_assoc_req(addr2, cap, listen_int, ies)
                self._send_mgmt_frame(resp)

        elif subtype in (IEEE80211_STYPE_DISASSOC, IEEE80211_STYPE_DEAUTH):
            LOG.info("802.11 Disassoc/Deauth from %s", fmt_mac(addr2))
            self._remove_station(addr2, send_nl_del=True)

    def _handle_assoc_req(self, mac: bytes, cap: int, listen_int: int, ies: dict[int, bytes]) -> bytes:
        assert self._nl is not None
        if WLAN_EID_SUPP_RATES not in ies:
            return build_assoc_response(self._ap_mac, mac, 0, self._next_seq_id(), WLAN_STATUS_ASSOC_DENIED_UNSPEC)

        with self._lock:
            if mac in self.stations_by_mac:
                aid = self.stations_by_mac[mac]
                return build_assoc_response(self._ap_mac, mac, aid, self._next_seq_id(), WLAN_STATUS_SUCCESS)
            used = set(self.stations_by_mac.values())
            aid = next((i for i in range(1, 8) if i not in used), None)
            if aid is None:
                return build_assoc_response(self._ap_mac, mac, 0, self._next_seq_id(), WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA)
            self.stations_by_mac[mac] = aid

        sta_attrs = (
            nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex)
            + nla_pack(NL80211_ATTR_MAC, mac)
            + nla_pack_u16(NL80211_ATTR_STA_LISTEN_INTERVAL, listen_int)
            + nla_pack(NL80211_ATTR_STA_SUPPORTED_RATES, ies[WLAN_EID_SUPP_RATES])
            + nla_pack_u16(NL80211_ATTR_STA_CAPABILITY, cap)
            + nla_pack_u16(NL80211_ATTR_STA_AID, aid)
        )
        if WLAN_EID_EXT_CAPABILITY in ies:
            sta_attrs += nla_pack(NL80211_ATTR_STA_EXT_CAPABILITY, ies[WLAN_EID_EXT_CAPABILITY])
        if WLAN_EID_HT_CAPABILITY in ies:
            sta_attrs += nla_pack(NL80211_ATTR_HT_CAPABILITY, ies[WLAN_EID_HT_CAPABILITY])
        if WLAN_EID_SUPPORTED_CHANNELS in ies:
            sta_attrs += nla_pack(NL80211_ATTR_STA_SUPPORTED_CHANNELS, ies[WLAN_EID_SUPPORTED_CHANNELS])
        self._nl.request(NL80211_CMD_NEW_STATION, sta_attrs)

        key_nested = nla_pack_nested(
            NL80211_ATTR_KEY,
            nla_pack_u8(NL80211_KEY_IDX, 0)
            + nla_pack(NL80211_KEY_DATA, self.data_key)
            + nla_pack_u32(NL80211_KEY_CIPHER, WLAN_CIPHER_SUITE_CCMP),
        )
        self._nl.request(
            NL80211_CMD_NEW_KEY,
            nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex) + nla_pack(NL80211_ATTR_MAC, mac) + key_nested,
        )
        LOG.info("802.11 AssocReq OK from %s -> AID=%d (CCMP key installed)", fmt_mac(mac), aid)
        return build_assoc_response(self._ap_mac, mac, aid, self._next_seq_id(), WLAN_STATUS_SUCCESS)

    def _handle_control_port_rx(self, src_mac: bytes, data: bytes) -> None:
        if len(data) < 6 or data[:3] != b"\x00\x22\xAA":
            return
        if data[3:6] == b"\x01\x03\x00":
            LOG.info("LDN DisconnectFrame from %s (reason=%d)", fmt_mac(src_mac), data[6] if len(data) > 6 else 0)
            self._remove_station(src_mac, send_nl_del=True)
            return
        if data[3:5] != b"\x01\x02":
            return

        req = decode_auth_frame(data)
        if req.is_response:
            return
        LOG.info(
            "LDN AuthRequest from %s: ver=%d user=%r plat=%d app_ver=%d chal=%dB",
            fmt_mac(src_mac), req.version, req.username, req.platform, req.app_version, len(req.challenge),
        )

        status = AUTH_SUCCESS
        chal_resp = b""
        if req.version not in (2, 3, 4):
            status = AUTH_INVALID_VERSION
        elif (
            req.local_comm_id != QLAUNCH_LOCAL_COMM_ID
            or req.scene_id != LCS_SCENE_ID
            or req.ssid != self.ssid_bytes
            or req.server_random != self.server_random
        ):
            status = AUTH_MALFORMED_REQUEST
        elif req.version >= 3 and (self.challenge_token != 0 or req.challenge):
            if not req.challenge:
                status = AUTH_CHALLENGE_FAILURE
            else:
                try:
                    creq = decode_challenge_request(req.challenge, self.kd.challenge_key)
                    if creq.token != self.challenge_token:
                        LOG.warning("Challenge token mismatch from %s", fmt_mac(src_mac))
                        status = AUTH_CHALLENGE_FAILURE
                    else:
                        chal_resp = encode_challenge_response(
                            self.kd.challenge_key,
                            nonce=creq.nonce,
                            device_id_client=creq.device_id,
                            device_id_host=self.host_device_id,
                            unk_client=creq.unk,
                        )
                except Exception as exc:
                    LOG.warning("Challenge validation failed from %s: %s", fmt_mac(src_mac), exc)
                    status = AUTH_CHALLENGE_FAILURE

        resp_bytes = encode_auth_response(
            version=req.version,
            status_code=status,
            local_comm_id=QLAUNCH_LOCAL_COMM_ID,
            scene_id=LCS_SCENE_ID,
            ssid=self.ssid_bytes,
            server_random=self.server_random,
            client_random=req.client_random,
            platform=PLATFORM_OUNCE,
            challenge_resp=chal_resp,
        )
        self._send_control_port_frame(src_mac, resp_bytes)

        if status != AUTH_SUCCESS:
            LOG.warning("Rejected LDN station %s (status=%d)", fmt_mac(src_mac), status)
            return

        self._authorize_station(src_mac, req)

    def _authorize_station(self, src_mac: bytes, req: DecodedAuthFrame) -> None:
        """Complete authorization after the shared LDN challenge exchange."""
        assert self._nl is not None
        aid = self.stations_by_mac.get(src_mac)
        if aid is None:
            return
        peer_ip = f"169.254.{self.network_id}.{aid + 1}"

        # Authorize 802.1X port so kernel permits IPv4/TCP traffic on netdev
        flag_mask = 1 << NL80211_STA_FLAG_AUTHORIZED
        self._nl.request(
            NL80211_CMD_SET_STATION,
            nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex)
            + nla_pack(NL80211_ATTR_MAC, src_mac)
            + nla_pack(NL80211_ATTR_STA_FLAGS2, struct.pack("<II", flag_mask, flag_mask)),
        )
        l3_dev = self._tap_ifname if self.mode == "ap-tap" else self.ifname
        _run_cmd("ip", "neigh", "replace", peer_ip, "lladdr", fmt_mac(src_mac), "dev", l3_dev, "nud", "permanent", check=False)

        with self._lock:
            self.authed_macs.add(src_mac)
            self.participants[aid] = ParticipantInfo(
                ip_address=peer_ip,
                mac_address=src_mac,
                connected=True,
                name=req.username[:32],
                app_version=req.app_version,
                platform=req.platform,
            )
            self.advert_nonce = (self.advert_nonce + 1) & 0xFFFFFFFF
        self._send_advertisement()
        if self.mode == "ap" and self._ap_raw_sock is not None:
            def _send_arp_now() -> None:
                if self._stop.is_set() or self._ap_raw_sock is None or src_mac not in self.authed_macs:
                    return
                try:
                    self._ap_raw_sock.send(build_arp_reply_eth(self._ap_mac, self.host_ip, src_mac, peer_ip))
                except OSError as exc:
                    LOG.debug("Proactive ARP reply failed: %s", exc)
            _send_arp_now()
            t = threading.Timer(0.15, _send_arp_now)
            t.daemon = True
            t.start()
        LOG.info(
            "LDN Station AUTHORIZED: %s (%r, plat=%d) -> IP=%s on %s",
            fmt_mac(src_mac), req.username.decode("utf-8", errors="replace"), req.platform, peer_ip, l3_dev,
        )
        if self.on_station_authenticated is not None:
            self.on_station_authenticated(peer_ip, src_mac, req.username.decode("utf-8", errors="replace"))

    def _remove_station(self, mac: bytes, send_nl_del: bool) -> None:
        aid: int | None = None
        peer_ip: str | None = None
        with self._lock:
            if mac in self.stations_by_mac:
                aid = self.stations_by_mac.pop(mac)
                peer_ip = self.participants[aid].ip_address
                self.participants[aid] = ParticipantInfo()
                self.authed_macs.discard(mac)
                self.advert_nonce = (self.advert_nonce + 1) & 0xFFFFFFFF
        if aid is None:
            return
        if peer_ip:
            l3_dev = self._tap_ifname if self.mode == "ap-tap" else self.ifname
            _run_cmd("ip", "neigh", "del", peer_ip, "dev", l3_dev, check=False)
        if send_nl_del and self._nl is not None:
            try:
                self._nl.request(
                    NL80211_CMD_DEL_STATION,
                    nla_pack_u32(NL80211_ATTR_IFINDEX, self._ifindex)
                    + nla_pack(NL80211_ATTR_MAC, mac)
                    + nla_pack_u16(NL80211_ATTR_REASON_CODE, WLAN_REASON_UNSPECIFIED),
                )
            except OSError:
                pass
        self._send_advertisement()
        LOG.info("LDN Station removed: %s (slot=%d)", fmt_mac(mac), aid)
        if self.on_station_left is not None:
            self.on_station_left(mac)

    def _ap_mon_helper_loop(self) -> None:
        """Monitor ToDS=0 Data frames in AP mode to proxy ARP Requests targeting host_ip."""
        assert self._mon_sock is not None
        while not self._stop.is_set():
            try:
                pkt = self._mon_sock.recv(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            raw, _freq, rt_flags = strip_radiotap(pkt)
            parsed = unpack_ccmp_data_frame(raw, self.data_key)
            if parsed is None:
                if self.sniff_diag and self._diag_seen < 20 and len(raw) >= 24:
                    fc, _d, a1, a2, _a3, _s = struct.unpack_from("<HH6s6s6sH", raw, 0)
                    ftype = (fc >> 2) & 3
                    subtype = (fc >> 4) & 0xF
                    if ftype == IEEE80211_FTYPE_DATA and (a2 in self.stations_by_mac or a1 in self.stations_by_mac):
                        self._diag_seen += 1
                        hdr_len = 26 if subtype == 8 else 24
                        LOG.info(
                            "[DIAG RAW-FAIL#%d] rt_flags=0x%02x sub=%d ToDS=%d FromDS=%d prot=%d len=%d a1=%s body[:20]=%s",
                            self._diag_seen, rt_flags, subtype, bool(fc & 0x0100), bool(fc & 0x0200),
                            bool(fc & 0x4000), len(raw), fmt_mac(a1), raw[hdr_len:hdr_len + 20].hex(),
                        )
                continue
            a1, a2, _a3, tods, fromds, eth_proto, payload = parsed
            if a2 not in self.authed_macs and a1 not in self.authed_macs:
                continue
            if self.sniff_diag and self._diag_seen < 20:
                self._diag_seen += 1
                LOG.info(
                    "[DIAG DATA#%d] ToDS=%d FromDS=%d proto=0x%04x len=%d a1=%s a2=%s",
                    self._diag_seen, tods, fromds, eth_proto, len(payload), fmt_mac(a1), fmt_mac(a2),
                )
            if eth_proto == ETH_P_ARP and a2 in self.authed_macs and self._ap_raw_sock is not None:
                arp_req = parse_arp_request(payload)
                if arp_req is not None:
                    sha, spa, tpa = arp_req
                    if tpa == self.host_ip:
                        try:
                            self._ap_raw_sock.send(build_arp_reply_eth(self._ap_mac, self.host_ip, sha, spa))
                            LOG.info("[AP ARP-PROXY] Replied %s is-at %s to %s (%s)", tpa, fmt_mac(self._ap_mac), spa, fmt_mac(sha))
                        except OSError as exc:
                            LOG.warning("[AP ARP-PROXY] Reply failed: %s", exc)

    def _mon_rx_tap_loop(self) -> None:
        assert self._mon_sock is not None and self._tap_fd is not None
        while not self._stop.is_set():
            try:
                pkt = self._mon_sock.recv(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            raw, _freq, _rt_flags = strip_radiotap(pkt)
            parsed = unpack_ccmp_data_frame(raw, self.data_key)
            if parsed is None:
                continue
            a1, a2, _a3, tods, fromds, eth_proto, payload = parsed
            if a2 not in self.authed_macs:
                continue
            if a1 not in (self._ap_mac, b"\xff" * 6):
                continue
            if self._diag_seen < 8:
                self._diag_seen += 1
                LOG.info(
                    "[AP-TAP RX#%d] ToDS=%d FromDS=%d proto=0x%04x len=%d from %s",
                    self._diag_seen, tods, fromds, eth_proto, len(payload), fmt_mac(a2),
                )
            if eth_proto == ETH_P_OUI:
                continue
            eth_frame = a1 + a2 + struct.pack(">H", eth_proto) + payload
            try:
                os.write(self._tap_fd, eth_frame)
            except OSError:
                pass

    def _tap_tx_mon_loop(self) -> None:
        assert self._mon_sock is not None and self._tap_fd is not None
        while not self._stop.is_set():
            try:
                rdy, _, _ = select.select([self._tap_fd], [], [], 0.25)
            except OSError:
                break
            if not rdy:
                continue
            try:
                eth_frame = os.read(self._tap_fd, 4096)
            except OSError:
                break
            if len(eth_frame) < 14:
                continue
            dst, src, eth_proto = struct.unpack_from(">6s6sH", eth_frame, 0)
            payload = eth_frame[14:]
            with self._lock:
                self._data_nonce += 1
                nonce_num = self._data_nonce
            raw_80211 = pack_ccmp_data_frame(
                target_mac=dst,
                source_mac=self._ap_mac,
                bssid_mac=self._ap_mac,
                eth_proto=eth_proto,
                payload=payload,
                key=self.data_key,
                nonce_num=nonce_num,
                seq_num=self._next_seq_id(),
                fromds=True,
                tods=False,
            )
            try:
                self._mon_sock.send(wrap_radiotap_tx(raw_80211))
            except OSError:
                pass


def NL80211_ATTR_KEY_DEFAULT_TYPES_COMPAT() -> int:
    return NL80211_KEY_DEFAULT_TYPES

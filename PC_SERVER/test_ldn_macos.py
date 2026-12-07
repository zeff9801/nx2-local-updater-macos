"""Synthetic on-air frame exercise for the experimental Mac radio backend."""

from __future__ import annotations

import importlib.util
import socket
import struct
import threading
import unittest
from types import SimpleNamespace

from ldn_macos import MacLdnRadio
from ldn_nl80211 import (
    ETH_P_IP, ETH_P_OUI, IEEE80211_FTYPE_MGMT, IEEE80211_STYPE_ASSOC_REQ,
    IEEE80211_STYPE_AUTH, IEEE80211_STYPE_PROBE_REQ, LCS_SCENE_ID,
    QLAUNCH_LOCAL_COMM_ID, SUPPORTED_RATES, WLAN_EID_SSID, WLAN_EID_SUPP_RATES,
    encode_ies, encode_network_id, pack_ccmp_data_frame, pack_mac_header,
    unpack_ccmp_data_frame,
)
from nx1_keys import Nx1Secrets


class FakeUtun:
    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.incoming: list[bytes] = []

    def send_ipv4(self, packet: bytes) -> None:
        self.sent.append(packet)

    def recv_ipv4(self) -> bytes | None:
        return self.incoming.pop(0) if self.incoming else None


def _ipv4(src: str, dest: str) -> bytes:
    packet = bytearray(20)
    packet[0] = 0x45
    packet[2:4] = struct.pack("!H", 20)
    packet[12:16] = socket.inet_aton(src)
    packet[16:20] = socket.inet_aton(dest)
    return bytes(packet)


class MacRadioFramesTest(unittest.TestCase):
    @staticmethod
    def secrets() -> Nx1Secrets:
        return Nx1Secrets(
            ns_hmac_key=bytes(32), lcs_passphrase=bytes(16),
            ldn_advertise_source=bytes(range(16)), ldn_data_source=bytes(range(16)),
            ldn_challenge_key=bytes(32), master_key_00=bytes(range(16)),
            aes_kek_generation_source=bytes(range(16)),
            aes_key_generation_source=bytes(range(16)),
        )

    def test_discovery_authorization_and_ipv4_bridge(self) -> None:
        radio = MacLdnRadio("fake", 1, self.secrets(), bytes(256))
        ap = b"\x02\x00\x00\x00\x00\x01"
        sta = b"\x02\x00\x00\x00\x00\x02"
        broadcast = b"\xff" * 6
        radio._ap_mac = ap
        radio._beacon_zero = 1.0
        sent: list[bytes] = []
        radio._queue_frame = lambda frame, reliable=False, control=False: sent.append(frame)
        utun = FakeUtun()
        radio._utun = utun

        def receive(frame: bytes) -> None:
            radio._on_rx(SimpleNamespace(raw=frame))

        receive(pack_mac_header(IEEE80211_FTYPE_MGMT, IEEE80211_STYPE_PROBE_REQ,
                                0, broadcast, sta, broadcast)
                + encode_ies([(WLAN_EID_SSID, radio.ssid_hex.encode())]))
        self.assertEqual((sent[-1][0] >> 4) & 15, 5)  # Probe Response

        receive(pack_mac_header(IEEE80211_FTYPE_MGMT, IEEE80211_STYPE_AUTH,
                                0, ap, sta, ap) + struct.pack("<HHH", 0, 1, 0))
        self.assertEqual((sent[-1][0] >> 4) & 15, IEEE80211_STYPE_AUTH)

        receive(pack_mac_header(IEEE80211_FTYPE_MGMT, IEEE80211_STYPE_ASSOC_REQ,
                                0, ap, sta, ap) + struct.pack("<HH", 0x411, 1)
                + encode_ies([(WLAN_EID_SSID, radio.ssid_hex.encode()),
                              (WLAN_EID_SUPP_RATES, SUPPORTED_RATES)]))
        self.assertEqual(radio.stations_by_mac[sta], 1)

        user = b"Switch2".ljust(32, b"\0") + struct.pack(">HB", 1, 1) + bytes(29)
        request = (b"\x00\x22\xaa\x01\x02\x00"
                   + struct.pack(">BBBBBB2x", 4, len(user), 0, 0, 0, 0)
                   + encode_network_id(QLAUNCH_LOCAL_COMM_ID, LCS_SCENE_ID, radio.ssid_bytes, "<")
                   + radio.server_random + bytes(16) + user)
        receive(pack_ccmp_data_frame(ap, sta, ap, ETH_P_OUI, request,
                                     key=None, nonce_num=0, fromds=False, tods=True))
        self.assertIn(sta, radio.authed_macs)
        self.assertTrue(any(unpack_ccmp_data_frame(f, None) is not None
                            and unpack_ccmp_data_frame(f, None)[5] == ETH_P_OUI for f in sent))

        inbound = _ipv4(radio.peer_ip, radio.host_ip)
        receive(pack_ccmp_data_frame(ap, sta, ap, ETH_P_IP, inbound,
                                     key=radio.data_key, nonce_num=9, fromds=False, tods=True))
        self.assertEqual(utun.sent, [inbound])

        outbound = _ipv4(radio.host_ip, radio.peer_ip)
        utun.incoming.append(outbound)
        radio._on_utun_readable()
        decoded = unpack_ccmp_data_frame(sent[-1], radio.data_key)
        self.assertIsNotNone(decoded)
        self.assertEqual((decoded[5], decoded[6]), (ETH_P_IP, outbound))

    @unittest.skipUnless(importlib.util.find_spec("wifit3"), "optional wifit3 is not installed")
    def test_radio_lifecycle_with_usb_api_double(self) -> None:
        from wifit3.chips.driver import FakeMacSupport

        class FakeIface:
            description = "Synthetic RTL8192EU"
            vid = 0x2357
            pid = 0x0109
            driver = SimpleNamespace(FAKE_MAC=FakeMacSupport.SPOOFABLE)
            mac_address = "02:00:00:00:00:01"
            supported_channels = (1, 6, 11)

            def __init__(self) -> None:
                self.tx = threading.Event()
                self.closed = False
                self.rx_callback = None

            async def connect(self) -> bool:
                return True

            async def set_channel(self, channel: int) -> None:
                self.channel = channel

            async def set_fake_mac(self, mac: str, bssid: str) -> str:
                return mac

            async def enable_rx_acks(self) -> None:
                pass

            def register_rx_callback(self, callback) -> None:
                self.rx_callback = callback

            def unregister_rx_callback(self, callback) -> None:
                if self.rx_callback == callback:
                    self.rx_callback = None

            async def send_no_wait(self, frame: bytes) -> None:
                self.tx.set()

            async def send_until_ack(self, frame: bytes, max_retries: int = 0) -> bool:
                self.tx.set()
                return True

            async def clear_fake_mac(self) -> None:
                pass

            async def close(self) -> None:
                self.closed = True

        class FakeTunnel:
            def __init__(self) -> None:
                self.sock, self.writer = socket.socketpair()

            def open(self, host_ip: str, peer_ip: str) -> str:
                return "utun-test"

            def fileno(self) -> int:
                return self.sock.fileno()

            def recv_ipv4(self) -> None:
                return None

            def close(self) -> None:
                self.sock.close()
                self.writer.close()

        iface = FakeIface()
        radio = MacLdnRadio("2357:0109", 1, self.secrets(), bytes(256),
                            iface_factory=lambda: [iface], utun_factory=FakeTunnel)
        try:
            radio.start()
            self.assertTrue(iface.tx.wait(2), "beacon or advertisement was not transmitted")
            self.assertEqual(iface.channel, 1)
            self.assertIsNotNone(iface.rx_callback)
        finally:
            radio.stop()
        self.assertTrue(iface.closed)
        self.assertIsNone(iface.rx_callback)

    @unittest.skipUnless(importlib.util.find_spec("wifit3"), "optional wifit3 is not installed")
    def test_wifit3_parser_accepts_transmitted_frames(self) -> None:
        from wifit3.dot11.parser import WlanFrameParser

        radio = MacLdnRadio("fake", 1, self.secrets(), bytes(256))
        radio._ap_mac = b"\x02\x00\x00\x00\x00\x01"
        radio._beacon_zero = 1.0
        sent: list[bytes] = []
        radio._queue_frame = lambda frame, reliable=False, control=False: sent.append(frame)
        radio._send_advertisement()
        encrypted = pack_ccmp_data_frame(
            b"\x02\x00\x00\x00\x00\x02", radio._ap_mac, radio._ap_mac,
            ETH_P_IP, _ipv4(radio.host_ip, radio.peer_ip), radio.data_key, 101,
        )
        for frame in (radio._beacon(), sent[0], encrypted):
            self.assertIsNotNone(WlanFrameParser.parse_80211_frame(frame, -50))


if __name__ == "__main__":
    unittest.main()

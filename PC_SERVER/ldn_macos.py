"""Experimental native macOS LDN AP over a wifit3 USB radio.

The upstream LDN protocol implementation is reused; this class replaces its
Linux nl80211 radio, software CCMP data path, and TAP with a userspace USB
radio and a macOS utun. Physical Switch 2 interoperability is not yet proven.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import socket
import struct
import threading
import time

from ldn_nl80211 import (
    ETH_P_ARP,
    ETH_P_IP,
    ETH_P_OUI,
    IEEE80211_FTYPE_DATA,
    IEEE80211_FTYPE_MGMT,
    PLATFORM_OUNCE,
    WLAN_EID_SUPP_RATES,
    WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA,
    WLAN_STATUS_ASSOC_DENIED_UNSPEC,
    WLAN_STATUS_SUCCESS,
    DecodedAuthFrame,
    LdnAccessPoint,
    ParticipantInfo,
    build_arp_reply_eth,
    build_assoc_response,
    build_beacon_head_tail,
    fmt_mac,
    pack_ccmp_data_frame,
    parse_arp_request,
    parse_mac,
    unpack_ccmp_data_frame,
)
from macos_utun import MacUtun
from nx1_keys import Nx1Secrets

LOG = logging.getLogger("ldn_macos")
_BROADCAST = b"\xff" * 6


class MacLdnRadio(LdnAccessPoint):
    """One-console LDN host using a raw-frame USB adapter on macOS.

    Only one client is accepted because its IP is the utun point-to-point peer.
    The user-visible update must remain experimental until observed on air.
    """

    def __init__(
        self,
        adapter: str,
        channel: int,
        secrets_obj: Nx1Secrets,
        application_data: bytes,
        iface_factory=None,
        utun_factory=MacUtun,
    ) -> None:
        super().__init__(
            ifname="wifit3-usb", channel=channel, secrets_obj=secrets_obj,
            application_data=application_data, mode="ap-tap",
        )
        self.adapter = adapter.lower()
        self.peer_ip = f"169.254.{self.network_id}.2"
        self._iface_factory = iface_factory
        self._utun_factory = utun_factory
        self._iface = None
        self._utun = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_thread: threading.Thread | None = None
        self._tx_control: asyncio.Queue[tuple[bytes, bool]] | None = None
        self._tx_data: asyncio.Queue[tuple[bytes, bool]] | None = None
        self._tx_ready: asyncio.Event | None = None
        self._tasks: list[asyncio.Task] = []
        self._beacon_zero = 0.0
        self._tx_dropped = 0

    def start(self) -> None:
        if self._loop_thread is not None:
            raise RuntimeError("radio already started")
        self._stop.clear()
        self._loop = asyncio.new_event_loop()
        self._loop_thread = threading.Thread(target=self._run_loop, name="mac-ldn-radio", daemon=True)
        self._loop_thread.start()
        try:
            asyncio.run_coroutine_threadsafe(self._start_async(), self._loop).result(timeout=60)
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        self._stop.set()
        loop, thread = self._loop, self._loop_thread
        if loop is None or thread is None:
            return
        if loop.is_running():
            try:
                asyncio.run_coroutine_threadsafe(self._stop_async(), loop).result(timeout=12)
            except Exception:
                LOG.exception("USB radio cleanup failed")
            finally:
                loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=5)
        if thread.is_alive():
            LOG.error("USB radio event loop did not stop")
        self._loop = None
        self._loop_thread = None

    def _run_loop(self) -> None:
        assert self._loop is not None
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_forever()
        finally:
            pending = asyncio.all_tasks(self._loop)
            for task in pending:
                task.cancel()
            if pending:
                self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            self._loop.close()

    async def _start_async(self) -> None:
        from wifit3.chips.driver import FakeMacSupport
        from wifit3.device.manager import wlan_ifaces

        radios = self._iface_factory() if self._iface_factory is not None else wlan_ifaces()
        def usb_id(radio) -> str:
            return (f"{radio.vid:04x}:{radio.pid:04x}"
                    if radio.vid is not None and radio.pid is not None else "unknown")

        matches = [radio for radio in radios if self.adapter in radio.description.lower()
                   or self.adapter == usb_id(radio)]
        if len(matches) != 1:
            names = ", ".join(f"{r.description} ({usb_id(r)})" for r in radios) or "none"
            raise RuntimeError(f"Select one wifit3 USB adapter with --adapter; found: {names}")
        iface = matches[0]
        self._iface = iface
        if not await iface.connect():
            raise RuntimeError(f"Could not initialize {iface.description}")
        support = iface.driver.FAKE_MAC
        if support in (FakeMacSupport.NONE, FakeMacSupport.UNIMPLEMENTED):
            raise RuntimeError(f"{iface.description} cannot ACK frames as an AP ({support.value})")
        if self.channel not in iface.supported_channels:
            raise RuntimeError(f"{iface.description} does not support channel {self.channel}")
        await iface.set_channel(self.channel)
        chosen = (iface.mac_address if support is FakeMacSupport.FIXED_MAC
                  else fmt_mac(bytes([0x02]) + secrets.token_bytes(5)))
        if not chosen:
            raise RuntimeError("adapter did not report a usable MAC address")
        active_mac = await iface.set_fake_mac(chosen, chosen)
        if active_mac is None:
            raise RuntimeError("could not enter active monitor mode")
        self._ap_mac = parse_mac(active_mac)
        try:
            await iface.enable_rx_acks()
        except (NotImplementedError, AttributeError):
            LOG.info("USB radio does not expose ACK monitoring; TCP will handle loss")

        self.participants[0] = ParticipantInfo(
            ip_address=self.host_ip, mac_address=self._ap_mac, connected=True,
            name=b"LcsHost", app_version=1, platform=PLATFORM_OUNCE,
        )
        utun = self._utun_factory()
        self._utun = utun
        name = utun.open(self.host_ip, self.peer_ip)
        self._tx_control = asyncio.Queue(maxsize=128)
        self._tx_data = asyncio.Queue(maxsize=512)
        self._tx_ready = asyncio.Event()
        assert self._loop is not None
        self._loop.add_reader(utun.fileno(), self._on_utun_readable)
        iface.register_rx_callback(self._on_rx)
        self._beacon_zero = time.monotonic()
        self._tasks = [
            asyncio.create_task(self._tx_worker(), name="mac-ldn-tx"),
            asyncio.create_task(self._beacon_loop(), name="mac-ldn-beacon"),
            asyncio.create_task(self._advertise_loop(), name="mac-ldn-advertise"),
        ]
        LOG.info("LDN USB AP on %s, %s ch%d MAC=%s host=%s peer=%s utun=%s",
                 iface.description, support.value, self.channel, fmt_mac(self._ap_mac),
                 self.host_ip, self.peer_ip, name)

    async def _stop_async(self) -> None:
        if self._utun is not None and self._loop is not None and self._utun.sock is not None:
            self._loop.remove_reader(self._utun.fileno())
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        if self._iface is not None:
            self._iface.unregister_rx_callback(self._on_rx)
            try:
                await self._iface.clear_fake_mac()
            except Exception:
                LOG.exception("Could not clear USB radio fake MAC")
            from wifit3.device.manager import wlan_close
            await wlan_close([self._iface])
            self._iface = None
        if self._utun is not None:
            self._utun.close()
            self._utun = None

    def _queue_frame(self, frame: bytes, reliable: bool = False, control: bool = False) -> None:
        loop = self._loop
        if loop is None or not loop.is_running():
            return

        def enqueue() -> None:
            queue = self._tx_control if control or (frame[0] & 0x0C) == 0 else self._tx_data
            if queue is None or self._tx_ready is None:
                return
            try:
                queue.put_nowait((frame, reliable))
                self._tx_ready.set()
            except asyncio.QueueFull:
                self._tx_dropped += 1
                if self._tx_dropped <= 5 or self._tx_dropped % 100 == 0:
                    LOG.warning("USB TX queue full, dropped %d frames", self._tx_dropped)

        loop.call_soon_threadsafe(enqueue)

    async def _tx_worker(self) -> None:
        assert self._tx_control is not None and self._tx_data is not None
        assert self._tx_ready is not None and self._iface is not None
        while True:
            if self._tx_control.empty() and self._tx_data.empty():
                self._tx_ready.clear()
                await self._tx_ready.wait()
            queue = self._tx_control if not self._tx_control.empty() else self._tx_data
            frame, reliable = queue.get_nowait()
            try:
                if reliable:
                    await self._iface.send_until_ack(frame, max_retries=2)
                else:
                    await self._iface.send_no_wait(frame)
            except Exception:
                LOG.exception("USB radio frame transmission failed")
            finally:
                queue.task_done()

    def _beacon(self) -> bytes:
        head, tail = build_beacon_head_tail(self._ap_mac, self.channel, encrypted=True)
        frame = bytearray(head + tail)
        struct.pack_into("<H", frame, 22, self._next_seq_id() << 4)
        struct.pack_into("<Q", frame, 24, int((time.monotonic() - self._beacon_zero) * 1_000_000))
        return bytes(frame)

    async def _beacon_loop(self) -> None:
        while not self._stop.is_set():
            self._queue_frame(self._beacon())
            await asyncio.sleep(0.1024)

    async def _advertise_loop(self) -> None:
        while not self._stop.is_set():
            self._send_advertisement()
            # Discovery needs frequent actions; during a transfer they compete
            # with firmware data on the same slow userspace USB TX path.
            await asyncio.sleep(0.5 if self.authed_macs else 0.1)

    def _send_mgmt_frame(self, raw_frame: bytes, no_wait_ack: bool = False) -> None:
        self._queue_frame(raw_frame, reliable=not no_wait_ack and raw_frame[4:10] != _BROADCAST)

    def _send_advertisement(self) -> None:
        from ldn_nl80211 import build_action_frame
        self._send_mgmt_frame(build_action_frame(self._ap_mac, self._build_current_advertisement(),
                                                self._next_seq_id()), no_wait_ack=True)

    def _send_control_port_frame(self, mac: bytes, payload: bytes) -> None:
        self._queue_frame(pack_ccmp_data_frame(
            mac, self._ap_mac, self._ap_mac, ETH_P_OUI, payload,
            key=None, nonce_num=0, seq_num=self._next_seq_id(),
        ), reliable=True, control=True)

    def _handle_assoc_req(self, mac: bytes, cap: int, listen_int: int, ies: dict[int, bytes]) -> bytes:
        if WLAN_EID_SUPP_RATES not in ies:
            return build_assoc_response(self._ap_mac, mac, 0, self._next_seq_id(),
                                        WLAN_STATUS_ASSOC_DENIED_UNSPEC)
        with self._lock:
            if self.stations_by_mac and mac not in self.stations_by_mac:
                status = WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA
                aid = 0
            else:
                status = WLAN_STATUS_SUCCESS
                aid = self.stations_by_mac.setdefault(mac, 1)
        LOG.info("802.11 association from %s: status=%d aid=%d", fmt_mac(mac), status, aid)
        return build_assoc_response(self._ap_mac, mac, aid, self._next_seq_id(), status)

    def _authorize_station(self, src_mac: bytes, req: DecodedAuthFrame) -> None:
        aid = self.stations_by_mac.get(src_mac)
        if aid != 1:
            return
        with self._lock:
            self.authed_macs.add(src_mac)
            self.participants[1] = ParticipantInfo(
                ip_address=self.peer_ip, mac_address=src_mac, connected=True,
                name=req.username[:32], app_version=req.app_version, platform=req.platform,
            )
            self.advert_nonce = (self.advert_nonce + 1) & 0xFFFFFFFF
        self._send_advertisement()
        self._send_arp_reply(src_mac, self.peer_ip)
        LOG.info("LDN station authorized: %s -> %s", fmt_mac(src_mac), self.peer_ip)
        if self.on_station_authenticated is not None:
            self.on_station_authenticated(self.peer_ip, src_mac,
                                          req.username.decode("utf-8", errors="replace"))

    def _remove_station(self, mac: bytes, send_nl_del: bool) -> None:
        with self._lock:
            if self.stations_by_mac.pop(mac, None) is None:
                return
            self.authed_macs.discard(mac)
            self.participants[1] = ParticipantInfo()
            self.advert_nonce = (self.advert_nonce + 1) & 0xFFFFFFFF
        self._send_advertisement()
        if self.on_station_left is not None:
            self.on_station_left(mac)

    def _send_encrypted(self, mac: bytes, eth_proto: int, payload: bytes) -> None:
        with self._lock:
            self._data_nonce += 1
            nonce = self._data_nonce
        self._queue_frame(pack_ccmp_data_frame(
            mac, self._ap_mac, self._ap_mac, eth_proto, payload,
            key=self.data_key, nonce_num=nonce, seq_num=self._next_seq_id(),
        ), control=eth_proto == ETH_P_ARP)

    def _send_arp_reply(self, mac: bytes, ip: str) -> None:
        reply = build_arp_reply_eth(self._ap_mac, self.host_ip, mac, ip)
        self._send_encrypted(mac, ETH_P_ARP, reply[14:])

    def _on_rx(self, packet) -> None:
        raw = packet.raw
        if len(raw) < 24 or raw[10:16] == self._ap_mac:
            return
        frame_control = struct.unpack_from("<H", raw)[0]
        frame_type = (frame_control >> 2) & 3
        if frame_type == IEEE80211_FTYPE_MGMT:
            self._handle_mgmt_rx(raw)
            return
        if frame_type != IEEE80211_FTYPE_DATA:
            return
        parsed = unpack_ccmp_data_frame(raw, self.data_key)
        if parsed is None:
            return
        dest, sender, _l2_dest, to_ds, from_ds, eth_proto, payload = parsed
        if dest != self._ap_mac or not to_ds or from_ds or sender not in self.stations_by_mac:
            return
        if eth_proto == ETH_P_OUI:
            self._handle_control_port_rx(sender, payload)
        elif sender in self.authed_macs and eth_proto == ETH_P_ARP:
            request = parse_arp_request(payload)
            if request is not None and request[2] == self.host_ip:
                self._send_arp_reply(sender, request[1])
        elif sender in self.authed_macs and eth_proto == ETH_P_IP and self._utun is not None:
            if (len(payload) < 20 or payload[0] >> 4 != 4
                    or socket.inet_ntoa(payload[12:16]) != self.peer_ip):
                return
            try:
                self._utun.send_ipv4(payload)
            except (OSError, ValueError):
                LOG.exception("Could not pass console IPv4 packet to utun")

    def _on_utun_readable(self) -> None:
        if self._utun is None:
            return
        for _ in range(64):
            packet = self._utun.recv_ipv4()
            if packet is None:
                return
            if len(packet) < 20 or socket.inet_ntoa(packet[16:20]) != self.peer_ip:
                continue
            for mac in tuple(self.authed_macs):
                self._send_encrypted(mac, ETH_P_IP, packet)

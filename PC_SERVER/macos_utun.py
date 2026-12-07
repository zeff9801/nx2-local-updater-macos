"""Small macOS utun IPv4 endpoint for a userspace LDN access point.

This changes only the newly allocated point-to-point interface. It never
changes the Mac's default route or its built-in Wi-Fi settings.
"""

from __future__ import annotations

import ctypes
import fcntl
import os
import platform
import socket
import struct
import subprocess


_CTLIOCGINFO = 0xC0644E03  # _IOWR('N', 3, struct ctl_info), 100 bytes
_UTUN_OPT_IFNAME = 2
_AF_SYS_CONTROL = 2


class MacUtun:
    def __init__(self) -> None:
        self.sock: socket.socket | None = None
        self.name: str | None = None

    def open(self, host_ip: str | None = None, peer_ip: str | None = None) -> str:
        if platform.system() != "Darwin":
            raise OSError("utun is available only on macOS")
        if (host_ip is None) != (peer_ip is None):
            raise ValueError("host_ip and peer_ip must be supplied together")
        if self.sock is not None:
            raise RuntimeError("utun already open")

        sock = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
        try:
            info = bytearray(struct.pack("=I96s", 0, b"com.apple.net.utun_control"))
            fcntl.ioctl(sock.fileno(), _CTLIOCGINFO, info, True)
            (control_id,) = struct.unpack_from("=I", info)
            address = ctypes.create_string_buffer(struct.pack("=BBHII5I", 32, socket.AF_SYSTEM,
                                                               _AF_SYS_CONTROL, control_id, 0,
                                                               0, 0, 0, 0, 0))
            libc = ctypes.CDLL(None, use_errno=True)
            libc.connect.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
            libc.connect.restype = ctypes.c_int
            if libc.connect(sock.fileno(), address, 32) != 0:
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error))
            name = sock.getsockopt(socket.SYSPROTO_CONTROL, _UTUN_OPT_IFNAME, 32).split(b"\0", 1)[0].decode()
            if not name.startswith("utun"):
                raise OSError(f"unexpected tunnel interface name {name!r}")
            if host_ip is not None and peer_ip is not None:
                subprocess.run(["/sbin/ifconfig", name, "inet", host_ip, peer_ip,
                                "netmask", "255.255.255.255", "mtu", "1400", "up"],
                               check=True, timeout=10)
            sock.setblocking(False)
            self.sock = sock
            self.name = name
            return name
        except BaseException:
            sock.close()
            raise

    def fileno(self) -> int:
        if self.sock is None:
            raise RuntimeError("utun is closed")
        return self.sock.fileno()

    def recv_ipv4(self) -> bytes | None:
        if self.sock is None:
            raise RuntimeError("utun is closed")
        try:
            packet = self.sock.recv(65535)
        except BlockingIOError:
            return None
        if len(packet) < 4 or struct.unpack_from("!I", packet)[0] != socket.AF_INET:
            return None
        return packet[4:]

    def send_ipv4(self, packet: bytes) -> None:
        if self.sock is None:
            raise RuntimeError("utun is closed")
        if len(packet) < 20 or packet[0] >> 4 != 4:
            raise ValueError("expected an IPv4 packet")
        self.sock.send(struct.pack("!I", socket.AF_INET) + packet)

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None
            self.name = None

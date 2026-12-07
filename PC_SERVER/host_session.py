"""OS-neutral LCS and firmware-delivery services for an LDN radio host.

The radio host owns the local wireless network. This module owns only the two
TCP services and their LCS advertisement state. A macOS radio backend can
reuse it without Linux netlink or a Linux virtual machine.
"""

from __future__ import annotations

import logging
import random
import signal
import socket
import threading
from argparse import Namespace
from typing import Protocol

from lcs_host import LCS_CTRL_PORT, LcsHostServer, build_lcs_advertise_data
from nx2_pc_server import DELIVERY_PORT_DEFAULT, FirmwareCatalog, handle_nim_client

LOG = logging.getLogger("host_session")


class RadioHost(Protocol):
    host_ip: str

    def start(self) -> None: ...
    def stop(self) -> None: ...
    def set_application_data(self, data: bytes) -> None: ...


def run_nim_server(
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


def make_lcs_advertisement(args: Namespace, token: int, accept_join: bool, members: int, state: int) -> bytes:
    return build_lcs_advertise_data(
        nickname=args.nickname,
        session_token=token,
        accept_join=accept_join,
        current_members=members,
        max_members=8,
        lobby_state=state,
        carrier_title_id=args.carrier_tid,
        carrier_size=args.carrier_size,
        carrier_display_version=args.carrier_ver,
    )


def serve_update_session(
    args: Namespace,
    radio: RadioHost,
    catalog: FirmwareCatalog,
    delivery_info: bytes,
    token: int | None = None,
    stop_event: threading.Event | None = None,
    lcs_port: int = LCS_CTRL_PORT,
    delivery_port: int = DELIVERY_PORT_DEFAULT,
) -> None:
    """Run the shared protocol stack using a caller-supplied LDN radio.

    The radio must be capable of actually hosting Nintendo LDN. A normal
    Ethernet or virtual Wi-Fi interface does not satisfy this contract.
    """
    session_token = token if token is not None else random.randint(1, 0xFFFFFFFF)
    own_stop_event = stop_event is None
    if stop_event is None:
        stop_event = threading.Event()
    old_handlers: tuple[object, object] | None = None
    if own_stop_event:
        old_handlers = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
        signal.signal(signal.SIGINT, lambda *_: stop_event.set())
        signal.signal(signal.SIGTERM, lambda *_: stop_event.set())

    def update_advertisement(accept_join: bool, members: int, state: int) -> None:
        radio.set_application_data(make_lcs_advertisement(args, session_token, accept_join, members, state))

    t_lcs: threading.Thread | None = None
    t_nim: threading.Thread | None = None
    try:
        radio.start()
        lcs_srv = LcsHostServer(
            bind_ip=radio.host_ip,
            sender_ip=radio.host_ip,
            delivery_info=delivery_info,
            host_nickname=args.nickname,
            port=lcs_port,
            auto_start=not args.manual,
            on_client_joined=lambda _c: update_advertisement(True, 2, 0),
            on_transfer_started=lambda: update_advertisement(False, 2, 2),
            on_client_left=lambda: update_advertisement(True, 1, 0),
        )
        t_lcs = threading.Thread(target=lcs_srv.serve, kwargs={"once": False, "stop_event": stop_event}, name="lcs-host", daemon=True)
        t_nim = threading.Thread(
            target=run_nim_server,
            args=(radio.host_ip, delivery_port, catalog, args.dry_run, stop_event),
            name="nim-dlv",
            daemon=True,
        )
        t_lcs.start()
        t_nim.start()
        LOG.info(
            "Ready! On Switch 2 HOME: highlight carrier game (0x%016x) -> '+' -> Software Update -> Match Version with Local Users -> Join '%s'. Press Ctrl+C to stop.",
            args.carrier_tid, args.nickname,
        )
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        stop_event.set()
        try:
            for thread in (t_lcs, t_nim):
                if thread is not None and thread.is_alive():
                    thread.join(timeout=2.0)
            radio.stop()
        finally:
            if old_handlers is not None:
                signal.signal(signal.SIGINT, old_handlers[0])
                signal.signal(signal.SIGTERM, old_handlers[1])

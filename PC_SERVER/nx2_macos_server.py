#!/usr/bin/env python3
"""Experimental native Mac LDN server for a stock Switch 2.

Requires a supported USB radio and a real-console qualification before use
for firmware installation. No Nintendo keys or firmware are embedded.
"""

from __future__ import annotations

import argparse
import logging
import os
import platform
import random

from host_session import make_lcs_advertisement, serve_update_session
from ldn_macos import MacLdnRadio
from nx1_keys import extract_all_nx1_secrets
from nx2_ldn_server import _resolve_fw_dir, _resolve_nx1_fw, _resolve_prod_keys
from nx2_pc_server import RETAIL_OLD_SYSUP_ID, build_delivery_info, load_firmware_catalog

LOG = logging.getLogger("nx2_macos_server")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Experimental native macOS USB LDN host for stock Switch 2")
    p.add_argument("--adapter", required=True, help="Unique wifit3 USB adapter name fragment or vendor:product ID")
    p.add_argument("--fw-dir", required=True, help="Your target Switch 2 firmware directory")
    p.add_argument("--prod-keys", required=True, help="Your Switch 1 prod.keys")
    p.add_argument("--nx1-fw", required=True, help="Your Switch 1 firmware directory or zip")
    p.add_argument("--carrier-tid", required=True, type=lambda s: int(s, 0), help="Title ID of the inserted carrier game")
    p.add_argument("--carrier-ver", required=True, help="Installed carrier game display version")
    p.add_argument("--carrier-size", type=lambda s: int(s, 0), default=0)
    p.add_argument("--nickname", default="MacUpdater")
    p.add_argument("--channel", type=int, choices=(1, 6, 11, 36, 40, 44, 48), default=1)
    p.add_argument("--manual", action="store_true", help="Wait for Enter before triggering transfer")
    p.add_argument("--dry-run", action="store_true", help="Stop nim delivery after first content")
    p.add_argument("--no-hash-verify", action="store_true")
    p.add_argument("--version", type=lambda s: int(s, 0))
    p.add_argument("--sysup-id", type=lambda s: int(s, 0))
    p.add_argument("--old-sysup-id", type=lambda s: int(s, 0), default=RETAIL_OLD_SYSUP_ID)
    p.add_argument("--variation-id", type=int, default=12)
    p.add_argument("--group-id", type=int, default=8)
    p.add_argument("--has-exfat", type=int, choices=(0, 1))
    p.add_argument("--experimental-radio", action="store_true", help="Acknowledge this radio path has no real-console validation")
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")
    if platform.system() != "Darwin":
        raise SystemExit("Native Mac server requires macOS")
    if os.geteuid() != 0:
        raise SystemExit("A root-owned utun interface is required; run the selected Python interpreter with sudo")
    if not args.experimental_radio:
        raise SystemExit("The USB LDN radio is unverified on a Switch 2. Add --experimental-radio to test it deliberately.")

    catalog = load_firmware_catalog(_resolve_fw_dir(args.fw_dir),
                                    verify_sha256=not args.no_hash_verify, exfat_only=False)
    if catalog.sysupdate_meta is None:
        raise ValueError("Firmware folder contains no SystemUpdate metadata")
    sec = extract_all_nx1_secrets(_resolve_prod_keys(args.prod_keys), _resolve_nx1_fw(args.nx1_fw))
    version = args.version if args.version is not None else catalog.sysupdate_meta.version
    system_update_id = args.sysup_id if args.sysup_id is not None else catalog.sysupdate_meta.title_id
    delivery_info = build_delivery_info(
        version=version, system_update_id=system_update_id,
        has_exfat=catalog.has_exfat if args.has_exfat is None else bool(args.has_exfat),
        hmac_key=sec.ns_hmac_key, old_system_update_id=args.old_sysup_id,
        variation_id=args.variation_id, firmware_group_id=args.group_id, platform=1,
    )
    token = random.randint(1, 0xFFFFFFFF)
    initial_advert = make_lcs_advertisement(args, token, True, 1, 0)
    radio = MacLdnRadio(args.adapter, args.channel, sec, initial_advert)
    LOG.info("Prepared %d content files; starting USB LDN host for 0x%016x version 0x%08x",
             len(catalog.files_by_id), system_update_id, version)
    serve_update_session(args, radio, catalog, delivery_info, token=token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

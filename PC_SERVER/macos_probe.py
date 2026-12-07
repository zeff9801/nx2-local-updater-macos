#!/usr/bin/env python3
"""Read-only inventory for the proposed native macOS USB radio backend.

This does not host LDN or update a console. It reports whether the Mac has
the built-in radio and whether wifit3 sees an external, raw-frame USB radio.
"""

from __future__ import annotations

import importlib.util
import platform
import subprocess


def _wifi_ports() -> list[str]:
    result = subprocess.run(
        ["networksetup", "-listallhardwareports"],
        capture_output=True, text=True, timeout=10, check=True,
    )
    ports: list[str] = []
    for block in result.stdout.split("\n\n"):
        if "Hardware Port: Wi-Fi" not in block:
            continue
        for line in block.splitlines():
            if line.startswith("Device: "):
                ports.append(line.removeprefix("Device: ").strip())
    return ports


def main() -> int:
    if platform.system() != "Darwin":
        print("This inventory is for macOS only.")
        return 2
    print(f"macOS {platform.mac_ver()[0]} ({platform.machine()})")
    try:
        ports = _wifi_ports()
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"Built-in Wi-Fi inventory failed: {exc}")
        ports = []
    print(f"macOS Wi-Fi interface(s): {', '.join(ports) if ports else 'none detected'}")
    print("The built-in Wi-Fi has no implemented LDN/raw-frame backend in this project.")

    if importlib.util.find_spec("wifit3") is None:
        print("wifit3 USB driver: not installed; external adapter compatibility not checked.")
        return 0
    try:
        from wifit3.device.manager import wlan_ifaces

        radios = wlan_ifaces()
    except Exception as exc:
        print(f"wifit3 USB scan failed: {type(exc).__name__}: {exc}")
        return 1
    if not radios:
        print("wifit3 raw-frame USB adapters: none detected.")
        return 0
    print("wifit3 raw-frame USB adapters:")
    for radio in radios:
        support = radio.driver.FAKE_MAC.value
        usb_id = (f"{radio.vid:04x}:{radio.pid:04x}"
                  if radio.vid is not None and radio.pid is not None else "unknown USB ID")
        print(f"  {radio.description} [{usb_id}] active monitor: {support}")
    print("Adapter detection is only a prerequisite; the LDN-specific AP and IP bridge remain to be ported.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

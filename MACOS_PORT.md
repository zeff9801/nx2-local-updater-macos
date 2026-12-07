# Native macOS port (experimental)

This is a separate project from `ap-services`. It retains the author's AIO
v1.0.1 Linux implementation (see [UPSTREAM.md](UPSTREAM.md)) and adds a native
Mac path. It has **not** completed a physical Switch 2 update. The Mac used for
development has only its built-in `en0` Wi-Fi and no supported USB radio.

## What has been implemented

- `PC_SERVER/host_session.py` runs the LCS lobby on TCP 55555, the nim content
  service on TCP 55556, and their shared advertisement state on macOS or Linux.
- `PC_SERVER/ldn_macos.py` hosts a one-console LDN BSS using a raw-frame USB
  adapter through [wifit3](https://github.com/derv82/wifit3). It reuses the AIO
  advertisement, challenge, authentication, and CCMP functions, and handles
  beacons, probe/auth/association, ARP, and IPv4 frames in userspace.
- `PC_SERVER/macos_utun.py` connects that IPv4 path to macOS TCP using a
  point-to-point `utun` interface. It configures only the new interface and
  does not alter the default route or built-in Wi-Fi.
- `PC_SERVER/nx2_macos_server.py` assembles the Mac radio, firmware catalog,
  key derivation, LCS, and nim services without a Linux VM.
- `PC_SERVER/macos_probe.py` inventories compatible USB radios without
  changing the network.

The Python dependency install, synthetic LDN discovery/authentication/CCMP/IP
bridge, full localhost LCS and content transfer, and wifit3 parser acceptance
of generated beacon/action/data frames passed on Apple Silicon macOS 26.6.2.
Those tests establish the software interfaces, not on-air interoperability.

## Prerequisites and first run

You need a supported USB Wi-Fi radio that wifit3 can hardware-ACK as an AP.
Its [tested hardware matrix](https://github.com/derv82/wifit3/blob/master/docs/SUPPORTED-HARDWARE.md)
includes the RTL8192EU TP-Link TL-WN823N v2/v3 (`2357:0109`) and other models.
Check the exact revision and USB ID, since a retail product name may use a
different chipset. wifit3's AP test covers beacons and early association; it
does not validate this project's Nintendo LDN or sustained firmware transfer.

You also need your own Switch 1 `prod.keys`, a matching Switch 1 firmware dump
for RAM-only key extraction, the target Switch 2 firmware directory, and the
physical Switch 1 carrier game in the Switch 2. None are included here. The
stock Switch 2 and cartridge must already support the matching route; see the
upstream [HOWTO.md](HOWTO.md) for its constraints.

From the repository root, install the pinned GPL-2.0 wifit3 revision and
inspect attached adapters:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r PC_SERVER/requirements-macos.txt
.venv/bin/python PC_SERVER/macos_probe.py
```

An initial **lobby-only observation** can use `--manual`. It pauses after the
console joins the LCS lobby, before sending the SystemUpdate trigger. Stop the
program without pressing Enter after checking discovery and join. The example
carrier title ID below is listed by [Switchbrew](https://switchbrew.org/wiki/Shared_Database_services)
for Civilization VII on Switch 1; its version and ID must match the game
installed on your console. A sealed cartridge by itself does not prove its
software version.

```sh
sudo .venv/bin/python PC_SERVER/nx2_macos_server.py \
  --adapter 2357:0109 \
  --fw-dir /path/to/your/NX2_23_0_1 \
  --prod-keys /path/to/your/prod.keys \
  --nx1-fw /path/to/your/NX1_firmware \
  --carrier-tid 0x0100C3601518C000 \
  --carrier-ver 1.0.0 \
  --manual --experimental-radio
```

Use the adapter ID reported by `macos_probe.py`. The `sudo` is for the USB
radio and `utun` configuration; do not put keys or firmware in this Git repo.
The command is an **experimental test entry point**, not a verified update
procedure. For an actual update, the complete LDN connection, IP/TCP traffic,
all content transfers, hash verification, and post-reboot firmware version
still need to be observed on physical hardware. `--dry-run` stops delivery
after one content file; it is not a substitute for the lobby-only check.

## Research and limits

- [wifit3](https://github.com/derv82/wifit3), GPL-2.0-only, supplies the
  separately installed macOS USB raw-frame driver and FakeAP capability. This
  project pins commit `8cb6fc0cf068c4bf268af6cd0258d22963350071`.
- [kinnay/LDN](https://github.com/kinnay/LDN) demonstrates a Linux LDN AP and
  IP transport. It is GPL-3.0 and was used as a reference, with no code copied.
- [pokeldn](https://github.com/Decryptu/pokeldn) demonstrates an ESP32 board
  speaking LDN to retail consoles from macOS. It targets Pokémon protocols
  and is not a drop-in TCP firmware-delivery server. Its AGPL-3.0 code was not
  copied. A Raspberry Pi Pico 2 W is not its supported ESP32 board.
- [rtl8821au-macos](https://github.com/jacobyoby/rtl8821au-macos) demonstrates
  a user-space USB radio connected to macOS `utun` for a client network. It is
  not an LDN AP.

No verified raw-frame AP route was found for the Mac's built-in `en0` through
public macOS APIs. The **no-dongle path remains unimplemented**. This Mac has
no USB adapter attached, and the unprivileged `utun` open was denied, so the
native radio and tunnel lifecycle cannot be tested here. A real Switch 2
discovery/join/transfer test and throughput measurement are still required.

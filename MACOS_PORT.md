# Native macOS port status

This project is independent of `ap-services`. It imports the author's AIO
v1.0.1 archive (see [UPSTREAM.md](UPSTREAM.md)) and keeps its Linux path.

## What works now

- `PC_SERVER/host_session.py` owns the LCS TCP lobby on port 55555, the nim
  delivery service on port 55556, and updates to LCS advertisement data. The
  Linux `nx2_ldn_server.py` now invokes this shared session with its existing
  `LdnAccessPoint` radio backend.
- `PC_SERVER/test_host_session.py` runs a full localhost LCS join, update
  trigger, metadata lookup, and content transfer using synthetic bytes. It
  exercises the shared code on macOS without a VM, firmware dump, keys, or
  console.
- `PC_SERVER/macos_probe.py` inventories the built-in Wi-Fi interface and,
  when the optional `wifit3` package is installed, compatible raw-frame USB
  adapters. It is read-only and does not start an update.

From this directory:

```sh
python3 -m unittest discover -s PC_SERVER -p test_host_session.py -v
python3 PC_SERVER/macos_probe.py
```

## What is required for a real stock Switch 2 update

The upstream Linux radio module, `PC_SERVER/ldn_nl80211.py`, still creates a
hidden access point through Linux `nl80211`. It exchanges custom LDN action
and authentication frames, installs a derived CCMP key, and carries IPv4/TCP
between the console and the two services. macOS cannot run that Linux radio
module directly. Passing the Mac's built-in Wi-Fi through a Linux VM does not
provide the VM with `nl80211` access to the physical radio either.

A native `RadioHost` for macOS must provide all of these capabilities:

1. Send and receive raw 802.11 frames while hosting a BSS on an LDN channel.
2. Handle the upstream LDN advertisement, challenge, authentication, and
   station lifecycle using the existing protocol functions.
3. Encrypt and decrypt CCMP data frames using the derived per-session key.
4. Bridge ARP/IPv4 between the wireless station and the Mac's TCP stack,
   likely through a `utun` network interface.
5. Validate discovery, join, and the complete transfer against a real stock
   Switch 2 before any firmware installation is attempted.

The open-source [wifit3](https://github.com/derv82/wifit3) project is a
candidate USB radio driver for Apple Silicon macOS. Its own [hardware
matrix](https://github.com/derv82/wifit3/blob/master/docs/SUPPORTED-HARDWARE.md)
reports raw frame injection and access-point beacon/auth/association for
several USB chipsets. Its FakeAP path proves only the early AP exchange; it
does not supply this project's LDN challenge, CCMP data path, or IP bridge.
The revision examined here was `8cb6fc0cf068c4bf268af6cd0258d22963350071`
(2026-12-07). `wifit3` is not bundled into this repository.

The tested Mac reported `en0` as its built-in Wi-Fi and no `wifit3` USB radio
attached. No raw-frame AP backend for `en0` is implemented here, so the
**no-dongle path is unproven**. A USB adapter is the more plausible native
Mac path, but it also needs the integration and hardware test above. The
current project must not be used to update a console from macOS.

Do not commit console keys, Nintendo firmware, dumps, logs, or generated
delivery information. The repository excludes those paths in `.gitignore`.

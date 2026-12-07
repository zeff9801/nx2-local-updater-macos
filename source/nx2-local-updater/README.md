# nx2-local-updater

Standalone Nintendo Switch 1 homebrew (`.nro`, `libnx`) for updating a **stock Nintendo Switch 2** offline using native *Local Version Matching*, **without `match-version-unlocker`, `ldn_debug_logger`, `system_settings.ini`, or Mario Kart on Switch 1**. Also includes an integrated **LAN server mode (`[X]`)** to pair directly with Switch 2 (`kaiHEN`) `nx2-exfat-installer.nro` for offline exFAT activation or LAN updates.

## Status

**Validated end-to-end on a 100% stock Nintendo Switch 2** with **zero sysmodules and zero IPS patches**: all 3 protocol layers — LDN AP (`LdnProtocol_NX`), `nn::lcs` lobby control (`TCP 55555`), and `nim` Contents Delivery (`TCP 55556`, `cmd 1` + `cmd 2` NCA streaming) — plus full offline stock Switch 2 firmware flash have been confirmed working end-to-end.

## Modes

1. **`[A]` Stock Switch 2 Update (LDN / Local Version Matching — offline):**
   - Must be launched from **Album (Applet Mode)** on Switch 1 so `ldn` (`0x45460` → `arp:r` `0x880f0`) skips the `control.nacp` check without any IPS patch (launching via Title Override returns `0xc2cb`).
   - Opens an `ldn:s` (`LdnProtocol_NX = 1`) AP as `local_communication_id = 0x0100000000001000`, `scene_id = 1`, `LcsHost`, advertises `LcsAdvertiseData[256]`, runs `nn::lcs` on TCP `55555`, and streams verified NCAs on TCP `55556`.
2. **`[X]` LAN exFAT / Firmware Server (isolated local Wi-Fi):**
   - Listens on UDP/TCP `55555` (`NX2EXFAT_DISC` → `NX2E` / `RDY0`) and streams raw NCAs on `nim` TCP `55556` (standard BSD sockets) for `nx2-exfat-installer.nro` (`[X]`) on Switch 2 (`kaiHEN`).

## SD Card Setup (Single Self-Contained Folder)

No keys or Nintendo firmware files are included in this repository. Everything lives cleanly inside **one folder** on your Switch 1 microSD card (`sdmc:/switch/nx2-local-updater/`, automatically discovered by Homebrew Menu):

```text
sdmc:/switch/nx2-local-updater/
  nx2-local-updater.nro
  prod.keys                     (your Switch 1 Lockpick_RCM keys)
  config.ini                    (optional)
  firmwares/
    NX2_23_0_1/                 (direct copy/paste of your firmware folder: .cnmt + .cnmt.nca + .nca)
```

- `prod.keys` is read directly in RAM from `<app_dir>/prod.keys` to extract the HMAC key (`ns`) and LCS passphrase (`qlaunch`) and verify the HMAC key against `nsGetSystemDeliveryInfo()`. *(Generic ARM64 extraction verified across Switch 1 HOS `16.0.0` → `23.5.0`; classic `Lockpick_RCM` stops at HOS `19.0.0` / gen `12` — use `Lockpick_RCM_PRO` on Switch 1 HOS `20.0.0+` for gen `13`–`16`.)*
- Any subdirectory inside `<app_dir>/firmwares/` containing `.cnmt` files is auto-detected (if 1 is found it loads automatically; if multiple exist a selection menu lets you choose with Up/Down + `[A]`).
- At startup, `nx2-local-updater` verifies all `SystemUpdate` sub-metas, file sizes, and full 32-byte SHA-256 digests. Log file: `<app_dir>/nx2_local_updater.log`.

Optional `<app_dir>/config.ini` (only needed to customize carrier title / nickname / folder):
```ini
carrier_title_id=0x0100152000022000
carrier_version=0x40000
carrier_display_version=4.0.1
nickname=NX2Updater
#fw_dir=firmwares/NX2_23_0_1
variation_id=12
group_id=8
auto_start=0
```

> **Note:** If the target Switch 2 already has the same firmware version and matching `has_exfat` state installed, Switch 2's `ns::CheckCanReceive` exits with `0x6f010` (mapped to `2211-0525` in `qlaunch`) before opening TCP `55556`.

## Build

```bash
export DEVKITPRO=/opt/devkitpro
make -C nx2-local-updater
```

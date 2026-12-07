# NX2 Local Updater AIO (v1.0.1) — Complete User Guide

> [!CAUTION]
> **DISCLAIMER / NO WARRANTY:** This software is provided **"AS IS"**, without warranty of any kind. Firmware updates and homebrew carry inherent risk: **the authors are NOT responsible for any brick, data loss, ban, or hardware damage to your Nintendo Switch or Switch 2.** You are solely responsible for what you do with your hardware — use at your own risk.

> [!NOTE]
> **Confirmed Working in Production:**
> - **PC Linux LDN (`PC_SERVER`):** Brand-new **100% stock Switch 2** updated offline **`22.5.0 → 23.0.1`** on a Linux mini PC (**zero Switch 1 console**, Civilization VII v1.0.0 Switch 1 carrier cartridge).
> - **Switch 1 Standalone (`SWITCH1_SERVER`):** **100% stock Switch 2** updated offline **`21.0.1 → 23.0.1`** & **`22.5.0 → 23.0.1`** with zero sysmodules and zero IPS patches.
> - **Switch 2 `kaiHEN` Standalone SD Loopback (`SWITCH2_INSTALLER`):** Validated **100% offline in Airplane Mode** via embedded `127.0.0.1:55556` `nim` server (`[A]`, on-device RAM extraction from `prod.keys` + `nx1_fw/`, zero PC / zero Switch 1).
> - **Switch 2 `kaiHEN` LAN (`SWITCH2_INSTALLER`):** Offline exFAT activation (`~5.04 MB` delta) and LAN updates validated live over isolated LAN.

---

## 1. Before You Start (All Methods)

### Air-Gap Safety on Stock Switch 2
Before turning **Airplane Mode OFF** on Switch 2 (required for *Match Version with Local Users* wireless communication):
1. Open **System Settings → Internet → Internet Settings** on Switch 2.
2. **Clear/delete ALL saved Wi-Fi networks** so the Switch 2 can never connect to Nintendo servers.
3. If Switch 2 ever started or aborted an earlier system update and now shows `2211-0525`, clear the pending task by booting Switch 2 into **Maintenance Mode** (**Vol+ & Vol−** while powering on), then simply power off **without resetting or wiping anything**.

### User-Supplied Files (NOT Included)
1. **Target Switch 2 firmware folder** (e.g. `NX2_23_0_1/` containing `.cnmt`, `.cnmt.nca`, and `.nca` files, ~771.5 MB).
2. **Switch 1 `prod.keys`** (from your Switch 1):
   - *Note:* Classic `Lockpick_RCM` stops at HOS `19.0.0` / key generation `12`. If your Switch 1 console or Switch 1 firmware dump is on **HOS `20.0.0+`**, dump keys with **`Lockpick_RCM_PRO`** (or `Lockpick_RCM 1.9.20+`) so key generations `13`–`16` are present.
3. **For `PC_SERVER` only:** a **Switch 1 firmware dump** (`17.0.0` – `23.5.0`, extracted folder or `Firmware.*.zip`) matching your `prod.keys`, used in RAM only to extract the Nintendo `ns` / `qlaunch` / `ldn` / `es` protocol secrets.

---

## 2. Method 1 — PC Linux Wi-Fi LDN Server (Stock Switch 2, NO Switch 1 Needed)

Turns a Linux PC with a compatible Wi-Fi adapter into a native Nintendo *Local Version Matching* host (`ldn` + `nn::lcs` `55555` + `nim` `55556`).

### Requirements
- **Linux PC** (native Linux, Ubuntu Live USB, or Linux VM with USB Wi-Fi passthrough), kernel with `nl80211`/`mac80211`.
- **Python 3.10+** and **`cryptography`**:
  ```bash
  pip install -r PC_SERVER/requirements.txt
  # or on Ubuntu / Debian:
  sudo apt install python3-cryptography iw iproute2
  ```
- **Compatible Wi-Fi adapter** supporting `AP` + passive `monitor` + `CONTROL_PORT_OVER_NL80211`:
  - **Confirmed working:** Realtek `RTL8192EU` (`rtl8xxxu`, e.g. TP-Link `TL-WN823N v2/v3`).
  - Also good candidates: MediaTek `mt76`/`mt7921u`, Atheros `ath9k_htc`.
  - *Avoid internal Intel `iwlwifi` cards*, which typically drop Switch LDN AP/Action frames.
- **Carrier game on Switch 2 HOME:** any Switch 1 cartridge/game supporting *Match version with local users* (default: **Mario Kart 8 Deluxe** `0x0100152000022000`).

### Folder Layout (`PC_SERVER/`)
Drop your files inside `PC_SERVER/` for zero-argument auto-detection:
```text
PC_SERVER/
  serve_ldn_matching.sh
  prod.keys                 ← your Switch 1 prod.keys
  NX1_FW/                   ← (or NX1_FW.zip / Firmware.*.zip) Switch 1 firmware 17.0.0-23.5.0
  firmwares/
    NX2_23_0_1/             ← Switch 2 firmware folder (.cnmt + .cnmt.nca + .nca)
```
*(Or keep files elsewhere and pass `--prod-keys`, `--nx1-fw`, `--fw-dir` explicitly.)*

### Step-by-Step
1. Check detected Wi-Fi adapters (without `sudo`):
   ```bash
   cd PC_SERVER
   ./serve_ldn_matching.sh --list-ifaces
   ```
   Look for **`RECOMMENDED *AUTO*`** (e.g. `wlxd03745916001`, driver `rtl8xxxu`). `serve_ldn_matching.sh` automatically pauses NetworkManager only on that adapter and restores it cleanly on `Ctrl+C`.
2. Start the LDN server (default carrier: Mario Kart 8 Deluxe `0x0100152000022000` `3.0.4`, or pass `--carrier-tid` / `--carrier-ver`):
   ```bash
   ./serve_ldn_matching.sh
   ```
   *(If updating with another game, e.g. Civilization VII Switch 1 v1.0.0, pass its `--carrier-tid` and `--carrier-ver 1.0.0`.)*
3. On **Switch 2 HOME Menu** (saved Wi-Fi deleted, Airplane Mode OFF):
   Highlight the carrier game → press **`+`** → **Software Update** → **Match Version with Local Users** → **Join** `PCUpdater`.
4. Confirm the update popup on Switch 2:
   - **Phase 1 (~65–70 s):** registers ~150 `.cnmt.nca` files (bar stays at **0%** — do not cancel!).
   - **Phase 2 (~4–6 min):** streams ~771.5 MB firmware natively over hardware 802.11g CCMP, then Switch 2 reboots updated.

### Useful Flags & Safe Dry-Run
- Safe non-destructive test on an **already-updated** Switch 2 (`0` NAND writes — triggers popup, streams 1st `.cnmt.nca`, aborts cleanly with `2211-0525`):
  ```bash
  ./serve_ldn_matching.sh --sniff-diag --dry-run --version 0x5c01753d
  ```
- `--iface <wlanX>` — Force specific adapter.
- `--channel 1|6|11` — Change 2.4 GHz channel (default `1`).
- `--mode ap-tap` — Software monitor + TAP AES-CCM fallback if your Wi-Fi driver drops `ToDS` packets.
- `--manual` — Pause in lobby until you press **Enter** before triggering update.

Verified common carrier presets:
| Game | `--carrier-tid` | `--carrier-ver` |
|---|---|---|
| Mario Kart 8 Deluxe *(default)* | `0x0100152000022000` | `3.0.4` |
| Super Mario Odyssey | `0x0100000000010000` | `1.3.0` |
| Super Smash Bros. Ultimate | `0x01006A800016E000` | `13.0.3` |
| Animal Crossing: New Horizons | `0x01006F8002326000` | `2.0.6` |

*(Windows users: run Ubuntu with USB passthrough or boot Ubuntu Live USB. macOS users of this fork can also try the experimental native USB radio path in [MACOS_PORT.md](MACOS_PORT.md); it has not been validated on a real Switch 2.)*

---

## 3. Method 2 — Switch 1 Standalone Server (Stock Switch 2, NO PC Needed)

Uses `SWITCH1_SERVER/SD_CARD/switch/nx2-local-updater/nx2-local-updater.nro` directly on a CFW Switch 1 — **no Atmosphère sysmodules, no ExeFS IPS patches, and no game needed on Switch 1**.

### SD Card Setup (Switch 1)
```text
sdmc:/switch/nx2-local-updater/
  nx2-local-updater.nro     ← from SWITCH1_SERVER/SD_CARD/switch/nx2-local-updater/
  prod.keys                 ← your Switch 1 prod.keys
  config.ini                ← optional (copy from config.ini.example)
  firmwares/
    NX2_23_0_1/             ← Switch 2 firmware folder (.cnmt + .cnmt.nca + .nca)
```
*(Requires ~800 MB free on the Switch 1 microSD card. Multiple firmware subfolders inside `firmwares/` show a selection menu at startup.)*

### Step-by-Step
> [!IMPORTANT]
> **Launch from ALBUM (Applet Mode), NOT Title Override (`R + Game`)!**
> Under Title Override, Switch 1 `ldnCreateNetwork` checks the foreground game's NACP and fails with `0xc2cb`. Opening Homebrew Menu from **Album** skips that check natively (`rc = 0x0`).

1. Make sure saved Wi-Fi networks are cleared on Switch 2 and Airplane Mode is OFF.
2. On **Switch 1**, open **Album → Homebrew Menu → NX2 Local Updater** (`AppletType: 2`).
3. Wait ~15 s for `Firmware VALIDATED: ... SHA-256 OK!` and press **`[A]`** (*Stock Switch 2 Update*).
4. On **Switch 2**: highlight the carrier game (default **Mario Kart 8 Deluxe**, customizable via `config.ini` `carrier_title_id` / `carrier_version` / `carrier_display_version`) → **`+`** → *Software Update* → *Match Version with Local Users* → **Join** `NX2Updater`.
5. Wait until Switch 1 logs `lcs: Lobby ready! Press [A] to trigger Switch 2 update`, then press **`[A]`** on Switch 1.
6. Confirm the popup on Switch 2 and wait until reboot (~1 min Phase 1 at 0%, then ~4–6 min Phase 2).

---

## 4. Method 3 — Switch 2 `kaiHEN` Offline exFAT Activation / Firmware Update

If your Switch 2 (`kaiHEN`) is on FAT32 without exFAT (`0x040000000000081b`) or needs a firmware update, copy **`SWITCH2_INSTALLER/SD_CARD/switch/nx2-exfat-installer.nro`** onto Switch 2 (`sdmc:/switch/nx2-exfat-installer/nx2-exfat-installer.nro` or `sdmc:/switch/nx2-exfat-installer.nro`).

### Option A — 100% Standalone SD Card Mode (`[A]`, Airplane Mode, NO PC / NO Switch 1)
Validated **100% offline in Airplane Mode** using an embedded `127.0.0.1:55556` `nim` server inside `nx2-exfat-installer.nro`:
1. Place your Switch 2 firmware (or `SystemUpdate` + `BootImagePackageExFat` `.cnmt` / `.cnmt.nca` / `.nca` files, ~5.04 MB) along with your Switch 1 `prod.keys` + unpacked Switch 1 firmware (`nx1_fw/`) on Switch 2's microSD card:
   ```text
   sdmc:/switch/nx2-exfat-installer/
     nx2-exfat-installer.nro
     prod.keys                  ← your Switch 1 Lockpick_RCM / Lockpick_RCM_PRO keys
     nx1_fw/                    ← unpacked Switch 1 firmware folder (16.0.0–23.5.0, for RAM HMAC key extraction)
     firmwares/
       NX2_23_0_1/              ← or place Switch 2 files directly in exfat/
   ```
   *(Alternatively, instead of `prod.keys` + `nx1_fw/`, you can provide a pre-signed 256-byte `delivery_info.bin` or `hmac_key.bin` / `hmac_key.txt`.)*
2. Launch `nx2-exfat-installer.nro` on **Switch 2 (`kaiHEN`)** (works even in **Airplane Mode**) and press **`[A]`** (*Install exFAT / Firmware from SD*). Same-version runs use fast exFAT-only SHA-256 verification (~5.04 MB); newer SD firmware runs a full update.
3. If `127.0.0.1` were ever blocked, `nx2-exfat-installer` automatically offers a Wi-Fi self-IP fallback prompt. Once `Transfer OK!` appears, press **`[A]`** to apply (`nssuControlApplyReceivedUpdate`) and reboot Switch 2.

### Option B — PC LAN Server (`PC_SERVER/serve_exfat_lan.sh`)
1. Connect Switch 2 (`kaiHEN`) and your PC to an **isolated local Wi-Fi LAN** (no Internet / no Nintendo access) and allow **UDP/TCP `55555`** and **TCP `55556`** in your firewall.
2. Place `prod.keys`, `NX1_FW`, and `firmwares/NX2_.../` inside `PC_SERVER/`, and run:
   ```bash
   cd PC_SERVER
   ./serve_exfat_lan.sh          # fast ~5.04 MB exFAT delta sync
   ./serve_exfat_lan.sh --full   # full firmware update
   ```
   *(On Windows/macOS, run `python3 nx2_pc_server.py --fw-dir ... --exfat-only --prod-keys ... --nx1-fw ...` directly.)*
3. On **Switch 2 (`kaiHEN`)**: launch `nx2-exfat-installer.nro`, press **`[X]`** (*Install exFAT via LAN*), and once `Transfer OK!` appears press **`[A]`** to apply.

### Option C — Switch 1 LAN Server (`nx2-local-updater.nro`)
1. Connect Switch 1 and Switch 2 (`kaiHEN`) to the same **isolated local Wi-Fi LAN**.
2. On **Switch 1**: launch `nx2-local-updater.nro` and press **`[X]`** (*LAN exFAT / Firmware Server*).
3. On **Switch 2 (`kaiHEN`)**: launch `nx2-exfat-installer.nro`, press **`[X]`** (*Install exFAT via LAN*), and press **`[A]`** once `Transfer OK!` appears. Reboot with your exFAT microSD card inserted.

---

## 5. Troubleshooting

| Symptom | Cause / Fix |
|---|---|
| `ldnCreateNetwork` fails with **`0xc2cb`** (Switch 1) | Launched via Title Override (`R + Game`). Launch `nx2-local-updater.nro` from **Album (Applet Mode)**. |
| `No compatible Wi-Fi adapter found` / `iwlwifi` fails (PC) | Internal Intel `iwlwifi` often drops AP/LDN frames. Use a Linux USB dongle (`RTL8192EU`/`rtl8xxxu`, `mt76`, `ath9k_htc`). |
| **`2211-0033`** on Switch 2 during LDN join | LDN `AuthRequest` / `Challenge` failure. Check that PC `prod.keys` matches `NX1_FW` (`lcs_pass=16B`, `ldn_src=16B/16B`, `es_chal=32B`). |
| **Switch 2 hangs** after `LDN Station AUTHORIZED` (no `LCS TCP`) | Run `./serve_ldn_matching.sh --sniff-diag`: if `[AP ARP-PROXY]` is missing or TCP arrives as `ToDS=0`, retry with **`--mode ap-tap`**. Verify firewall allows TCP `55555:55556`. |
| **`2211-0525`** ~1 s after Switch 2 update popup (no `nim` transfer) | Either Switch 2 already has the same version+exFAT (`0x6f010`), or a stale `SystemUpdateTask` exists in save `0x70` → boot Switch 2 into **Maintenance Mode** and power off without resetting. |
| Group not visible in Switch 2 scan | Verify Switch 2 Airplane Mode is OFF, carrier Title ID matches the highlighted game on Switch 2 HOME, or try `--channel 6` / `11`. |
| `Missing key_area_key_*` | Re-dump `prod.keys` on Switch 1 with `Lockpick_RCM_PRO` / `1.9.20+` (for HOS `20.0.0+`), or point `--nx1-fw` to a HOS `17.0.0`–`19.0.0` dump. |
| `Incomplete / CORRUPTED firmware NCA` | A `.cnmt` or `.nca` inside `firmwares/` is missing or corrupted — re-copy that file. |

---

## 6. Building Homebrews from Source

- **Switch 1 (`nx2-local-updater.nro`):** `export DEVKITPRO=/opt/devkitpro && make -C source/nx2-local-updater` (`libnx`)
- **Switch 2 (`nx2-exfat-installer.nro`):** `export DEVKITPRO=/opt/devkitpro && make -C source/nx2-exfat-installer` (`libounce`)
- **PC integration self-test:**
  ```bash
  cd PC_SERVER
  python3 nx2_ldn_server.py --self-test
  python3 lcs_host.py --self-test
  python3 test_nim_client.py
  ```

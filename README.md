# NX2 Local Updater AIO (v1.0.1)

> **macOS port status (this fork):** An experimental native USB radio backend,
> CCMP/IPv4 bridge, `utun` tunnel, and Mac launcher are implemented. Synthetic
> LDN and full localhost content-transfer tests pass without a VM. **No physical
> Switch 2 connection or update has been verified on macOS.** The Mac's built-in
> Wi-Fi has no working backend here, and a supported USB adapter is required for
> the current experimental path. See
> [MACOS_PORT.md](MACOS_PORT.md) and [UPSTREAM.md](UPSTREAM.md).

**All-In-One release package** unifying all tools to update a **Nintendo Switch 2 offline** (without connecting to Nintendo servers):

1. **`PC_SERVER/`** — Pure-Python **Linux PC Wi-Fi LDN Server** (update a **100% stock Switch 2** with **NO Switch 1 console needed at runtime**) + **Cross-platform LAN Server** (`Linux` / `Windows` / `macOS`).
2. **`SWITCH1_SERVER/`** — **100% standalone Switch 1 homebrew (`nx2-local-updater.nro`)** (update a **100% stock Switch 2** from a CFW Switch 1 with zero sysmodules and zero ExeFS IPS patches, plus built-in LAN server).
3. **`SWITCH2_INSTALLER/`** — **Switch 2 (`kaiHEN`) standalone installer (`nx2-exfat-installer.nro`)** for **100% offline SD-card installation (`[A]` in Airplane Mode, NO PC / NO Switch 1)** as well as LAN exFAT / firmware installation (`[X]`).
4. **`source/`** — Complete C source trees for both Switch homebrews (`nx2-local-updater` and `nx2-exfat-installer`), alongside full source Python servers in `PC_SERVER/`.

> [!CAUTION]
> **DISCLAIMER / NO WARRANTY:** This software is provided **"AS IS"**, without warranty of any kind. Firmware updates and homebrew carry inherent risk: **the authors are NOT responsible for any brick, data loss, ban, or hardware damage to your Nintendo Switch or Switch 2.** Use strictly at your own risk.

> [!IMPORTANT]
> **NO KEYS & NO FIRMWARE INCLUDED:** This archive contains **ZERO** Nintendo keys (`prod.keys`), HMAC secrets, passphrases, or firmware files. You must supply your own Switch 1 `prod.keys`, Switch 1 firmware dump (for PC RAM key extraction), and target Switch 2 firmware dump.

---

## Real-World Validations

| Path | Setup Tested | Confirmed Result |
|---|---|---|
| **PC Linux Wi-Fi LDN** (`PC_SERVER/serve_ldn_matching.sh`) | Linux mini PC (`RTL8192EU` / `rtl8xxxu`) + Civilization VII (Switch 1 v1.0.0 cartridge) | **Confirmed end-to-end on a brand-new 100% stock Switch 2 (`22.5.0 → 23.0.1`)**, completely offline, **no Switch 1 console needed**, rebooted and verified `23.0.1` in System Settings. |
| **Native macOS USB LDN** (`PC_SERVER/nx2_macos_server.py`) | Apple Silicon Mac, synthetic adapter and tunnel only | **Software tests pass; no physical Switch 2 or USB radio validation yet.** |
| **Switch 1 Standalone** (`SWITCH1_SERVER/.../nx2-local-updater.nro`) | Switch 1 sysNAND (Album / Applet Mode, 0 sysmodules, 0 IPS patches) + MK8D carrier | **Confirmed end-to-end on 100% stock Switch 2** (`21.0.1 → 23.0.1` & `22.5.0 → 23.0.1`) offline. |
| **Switch 2 `kaiHEN` Standalone SD (`[A]`)** (`SWITCH2_INSTALLER/.../nx2-exfat-installer.nro`) | Switch 2 `kaiHEN` (`ns:su`) in **100% offline Airplane Mode** (NO PC, NO Switch 1) | **Validated 100% offline in Airplane Mode** via embedded `127.0.0.1:55556` loopback `nim` server streaming directly from Switch 2 SD (RAM HMAC extraction from Switch 1 `prod.keys` + `nx1_fw/`, or `delivery_info.bin` / `hmac_key.bin`; `~5.04 MB` exFAT-only or full firmware). |
| **Switch 2 `kaiHEN` LAN / exFAT** (`SWITCH2_INSTALLER/.../nx2-exfat-installer.nro`) | Switch 2 `kaiHEN` (`ns:su`) paired with `nx2-local-updater [X]` or `PC_SERVER/serve_exfat_lan.sh` | Validated offline LAN exFAT delta sync (`~5.04 MB`, `nssuNotifyExFatDriverDownloadedForDebug`) & full `SystemUpdate` streaming (`TCP 55556`). |

---

## Which Method Should I Use?

| Your Hardware | Recommended Folder & Launcher |
|---|---|
| **Stock Switch 2 + Linux PC** (compatible USB Wi-Fi dongle, **no Switch 1**) | [`PC_SERVER/serve_ldn_matching.sh`](PC_SERVER/serve_ldn_matching.sh) |
| **Stock Switch 2 + macOS + compatible USB radio** (experimental; physical update unverified) | [`MACOS_PORT.md`](MACOS_PORT.md) |
| **Stock Switch 2 + Modded Switch 1** (CFW, any HOS) | [`SWITCH1_SERVER/SD_CARD/switch/nx2-local-updater/`](SWITCH1_SERVER/SD_CARD/switch/nx2-local-updater/) |
| **Switch 2 on `kaiHEN` only (NO PC, NO Switch 1, Airplane Mode)** | [`SWITCH2_INSTALLER/SD_CARD/switch/nx2-exfat-installer.nro`](SWITCH2_INSTALLER/SD_CARD/switch/nx2-exfat-installer.nro) (`[A]`) |
| **Switch 2 on `kaiHEN` + PC (Linux / Windows / macOS)** | [`PC_SERVER/serve_exfat_lan.sh`](PC_SERVER/serve_exfat_lan.sh) (or `nx2_pc_server.py`) + [`SWITCH2_INSTALLER/SD_CARD/switch/nx2-exfat-installer.nro`](SWITCH2_INSTALLER/SD_CARD/switch/nx2-exfat-installer.nro) |
| **Switch 2 on `kaiHEN` + Modded Switch 1** | [`nx2-local-updater.nro`](SWITCH1_SERVER/SD_CARD/switch/nx2-local-updater/nx2-local-updater.nro) (`[X]`) + [`nx2-exfat-installer.nro`](SWITCH2_INSTALLER/SD_CARD/switch/nx2-exfat-installer.nro) (`[X]`) |

---

## Package Layout

```text
AIO_nx2-local-updater_1.0.1/
├── README.md                 ← Overview & method selector
├── HOWTO.md                  ← Complete user guide (all 3 setups)
├── HOWTO.bbcode              ← Forum-ready BBCode guide
├── TECHNICAL_WRITEUP.md      ← Deep-dive into LDN/nl80211/nn::lcs/nim/RAM keys
├── LICENSE
├── SHA256SUMS
├── SWITCH1_SERVER/
│   └── SD_CARD/switch/nx2-local-updater/
│       ├── nx2-local-updater.nro
│       ├── config.ini.example
│       └── firmwares/README.txt
├── PC_SERVER/
│   ├── serve_ldn_matching.sh ← Linux Wi-Fi LDN launcher (Stock S2, no S1)
│   ├── serve_exfat_lan.sh    ← Cross-platform LAN / exFAT launcher (kaiHEN S2)
│   ├── nx2_ldn_server.py     ← PC LDN + nn::lcs + nim orchestrator
│   ├── ldn_nl80211.py        ← Pure-Python nl80211 AP + passive monitor ARP proxy
│   ├── lcs_host.py           ← nn::lcs TCP 55555 lobby & SystemUpdate trigger
│   ├── nx2_pc_server.py      ← NCA indexer, HMAC signer & nim TCP 55556 server
│   ├── nx1_keys.py           ← RAM-only Switch 1 key extractor (HOS 16.0.0-23.5.0)
│   ├── test_nim_client.py    ← Offline localhost integration test
│   ├── requirements.txt
│   ├── LCS_PROTOCOL.md
│   └── firmwares/README.txt
├── SWITCH2_INSTALLER/
│   └── SD_CARD/switch/nx2-exfat-installer.nro
└── source/
    ├── nx2-local-updater/    ← Switch 1 NRO C source (libnx)
    └── nx2-exfat-installer/  ← Switch 2 NRO C source (libounce)
```

Read **[`HOWTO.md`](HOWTO.md)** for full step-by-step setup and troubleshooting instructions.

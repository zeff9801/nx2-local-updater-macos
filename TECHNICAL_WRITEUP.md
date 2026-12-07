# NX2 Local Updater AIO (v1.0.1) — Technical Write-Up

The `AIO_nx2-local-updater_1.0.1` suite implements Nintendo's Switch *Local Version Matching* protocol stack across both **a Linux PC host (`PC_SERVER/`)** and **a standalone Switch 1 homebrew (`SWITCH1_SERVER/`)**, alongside a **Switch 2 (`kaiHEN`) `ns:su` LAN & standalone SD loopback client (`SWITCH2_INSTALLER/`)**.

All three protocol layers (`ldn`, `nn::lcs` TCP `55555`, and `nim` Contents Delivery TCP `55556`) were reverse-engineered from HOS 23.0.1 system binaries (`ldn`, `qlaunch`, `ns`, `nim`) and **validated end-to-end against retail 100% stock Nintendo Switch 2 consoles**.

---

## 1. Security Boundary & Zero-Key Packaging

During *Local Version Matching*, a receiving Switch 2 enforces cryptographic verification on every single artifact:
- Every NCA's filename `<ContentId>` must match the first 16 bytes of its SHA-256 hash (`NcmPackagedContentInfo` 56 bytes: `SHA-256[32] + ContentId[16] + Size[6] + ContentType[1] + IdOffset[1]`).
- Switch 2 validates RSA/HMAC signatures inside `.cnmt.nca` / content `.nca` files directly on-device.
- `NsSystemDeliveryInfo` (`256` bytes) carries a `0xE0`-byte descriptor authenticated by a 32-byte RFC 2104 **HMAC-SHA256** tag (`0xE0..0xFF`).

Accordingly, none of the servers patch or modify NCAs, and **zero Nintendo keys, passphrases, or firmware files are bundled**. Both `nx2-local-updater.nro` (`key_extractor.c`) and `PC_SERVER/` (`nx1_keys.py`) extract the necessary protocol secrets strictly **in RAM** from user-supplied `prod.keys` and Switch 1 system NCAs, using version-independent ARM64 code/rodata scanners across Switch 1 HOS **`16.0.0` → `23.5.0`**:

1. **`ns` (`0x010000000000001F`) → 32B `NsSystemDeliveryInfo` HMAC-SHA256 key:** matches `Result 0x74610` (`mov wR, #0x4610; movk wR, #7, lsl #16`) + preceding PC-relative `.rodata` load (`ADR` on HOS 17/19 or `ADRP+ADD`). Validated `17/17` (`16.0.0–23.5.0`).
2. **`qlaunch` (`0x0100000000001000`) → 16B LCS LDN passphrase:** matches `LdnSecurityConfig` (`mov wR, #1; movk wR, #0x10, lsl #16`), filtering adjacent ASCII strings (`"LcsHost"`, `"LcsClient"`). Validated `17/17`.
3. **`ldn` (`0x0100000000000018`) → 16B `advertise_key_source` & `data_key_source`:** matches `mov w1, #0x40` + `mov w2, #0x10` `.rodata` load (`14/14` HOS `20.1.1–23.5.0`) with `ldp xN, x8, [x8]` fallback for `17.0.0–19.0.0`.
4. **`es` (`0x0100000000000033`) → 32B retail LDN Challenge HMAC key:** matches `mov w3, #0xd0` (`ChallengeResponse` HMAC body length) + `mov w5, #0x20`. Validated `17/17`.

---

## 2. Protocol Stack (`LcsAdvertiseData`, `nn::lcs`, `nim`)

### Layer 1 — `LcsAdvertiseData[256]`
`qlaunch` encodes a 256-byte application payload inside the LDN network advertisement (`local_communication_id = 0x0100000000001000`, `scene_id = 1`, `LdnProtocol_NX`):
- `0x00`: version tag `0x13` | `0x01`: `accept_join` (`1` → `0`) | `0x02..0x03`: `current_members` / `max_members` (`8`)
- `0x04`: `has_carrier` (`1`) | `0x06`: `lobby_state` (`0` = Lobby, `2` = Communication started)
- `0x10..0x13`: random `session_token` | `0x17..0x96`: UTF-8 host nickname
- `0xD8..0xDF`: `entry_count = 4` (`0xDC..0xDF = 0`)
- `0xE0..0xE7`: big-endian `carrier_title_id` | `0xE8..0xEF`: big-endian `carrier_size` | `0xF0..0xFF`: ASCII display version

### Layer 2 — `nn::lcs` (`LcsHost`, TCP `55555` / `0xD903`)
8-byte framing header: `[0]=0x10, [1]=msg_id, [2..3]=0, [4..7]=be32(payload_len)`:
1. Client → Host **`0x05 JOIN`** (`0x188 + app_block`): client nickname, Switch 2 `NsSystemDeliveryInfo` (`old_id=0x0100000000000816`, `var=12`, `grp=8`, `plat=1`), and carrier App Block.
2. Host → Client **`0x07 JOIN ACK`** (`be32(2)`) + **`0x09 LOBBY STATE`** (`app_count=1` + echoed App Block + `2 × 0x8C` member entries).
3. Host → Client **`0x0A START_COMM`** → sets Switch 2 `LcsState = 4` → Client replies **`0x18 RESYNC JOIN`**.
4. Host → Client **`0x0C PHASE`** (`phase = 2`) → Client replies **`0x0D`**.
5. Host → Client **`0x10 ASSIGN_RECV`** (`0x110` bytes carrying `be32(sender_ip)` and signed `NsSystemDeliveryInfo[256]`) → Client replies **`0x11`** (`status = 2`) and triggers `ns:su::SetupToReceiveSystemUpdate` + `RequestReceiveSystemUpdate`.

*Note on Switch 2 `ns` check (`2211-0525`):* `ns::CheckCanReceive` (`0xd6018`) verifies `NsSystemDeliveryInfo` HMAC (`0x74610` = `2016-0931` on mismatch) and checks `peer_ver >= local_ver` or missing exFAT BIP (`0x6f010` = `2016-0888` → `2211-0525` if no update is required or a stale `SystemUpdateTask` exists in save `0x70`).

### Layer 3 — `nim` Contents Delivery (TCP `55556` / `0xD904`)
16-byte header `<IBBHq` (`LDRq = 0x7152444C`, `LDRs = 0x7352444C`):
- `cmd 1`: `ContentMetaKey[16]` → returns `56`-byte `NcmPackagedContentInfo`
- `cmd 2`: `ContentId[16] + flag + pad[7]` → streams `.cnmt.nca` (Phase 1) or content `.nca` (Phase 2) bytes
- `cmd 4`: `s64 total_size` progress notification
- `cmd 0`: clean disconnect (`Exit`)

---

## 3. PC Linux `nl80211` AP & ARP Proxy (`PC_SERVER/ldn_nl80211.py`)

Earlier Linux LDN implementations (such as `kinnay/LDN`) relied entirely on two monitor interfaces requiring `NL80211_MNTR_FLAG_ACTIVE` and software AES-CCM TUN/TAP framing (~`20 KB/s`, ~10 hours per update, rejected `-EOPNOTSUPP` by drivers such as `rtl8xxxu`).

`ldn_nl80211.py` solves this using **native kernel AP mode + a companion passive `ldn_mon` VIF (`--mode ap`)**:
1. **Zero-SSID `START_AP` + `CONTROL_PORT_OVER_NL80211`:** AP advertises a hidden 32-byte zeroed SSID, RSN `CCMP-128`, and accepts `EtherType 0x88B7` auth frames over netlink. Because drivers such as `rtl8xxxu` reject broadcast Action TX via `NL80211_CMD_FRAME` (`EINVAL`), the signed/AES-CTR `0x500`-byte `AdvertisementFrame` (`protocol=1`, `ver=4`, `PLATFORM_OUNCE`) is injected via passive `ldn_mon` every `100 ms`.
2. **Pre-installed static CCMP keys & `qlaunch` `challenge_token = 0`:** Upon `AssocReq`, `NEW_KEY(idx=0)` is installed immediately from `derive_data_key(server_random, lcs_passphrase)` (zero 4-way EAPOL). Because `qlaunch` (`0x0100000000001000`) is a system title without an application ticket, Switch 2 `LcsClient` sends `chal=0B` in `0x88B7 AuthRequest`, which the AP validates cleanly when `challenge_token == 0`.
3. **Passive `ldn_mon` ARP Proxy (`[AP ARP-PROXY]`):** Live captures proved Switch 2 sends its ARP broadcast (`who-has 169.254.x.1`, `ff:ff:ff:ff:ff:ff`) as `ToDS=0, FromDS=0`, which Linux `mac80211` AP drops. `ldn_mon` captures `ToDS=0` frames (handling `RADIOTAP_F_FCS` stripping and driver in-place CCMP decryption), decrypts ARP Requests in Python, and replies via hardware AP `AF_PACKET` (`FromDS=1`).
4. **Native Hardware `ToDS=1` TCP Data Plane:** Once ARP resolves, Switch 2 transmits **all unicast IPv4/TCP traffic (`55555` / `55556`) with `ToDS=1, FromDS=0`**, running natively in kernel `mac80211` + hardware CCMP (~`4–6 min` for `771.5 MB` vs ~10 hours; `--mode ap-tap` remains available for `ToDS=0` unicast drivers).

---

## 4. Switch 1 Applet Mode Discovery & Switch 2 `kaiHEN` (`[X]` LAN / `[A]` Standalone SD Loopback)

- **Switch 1 Album (`0xc2cb`) root cause:** Disassembly of Switch 1 `ldn` (`0x45460 → arp:r 0x880f0`) shows `ldnCreateNetwork` only enforces `control.nacp` `LocalCommunicationId` checks when `arp:r` resolves the caller as a registered Application (Title Override). Launched from **Album (`AppletType_LibraryApplet`)**, `arp:r` fails and `ldn` skips the NACP check natively (`rc = 0x0`) without needing `match-version-unlocker` or ExeFS IPS patches. (TCP sockets over LDN require `setsockopt(..., SO_VENDOR + 0x1, u64(1))`.)
- **Switch 2 `kaiHEN` LAN (`nx2-exfat-installer.nro [X]`):** Uses UDP `55555` subnet broadcast (`"NX2EXFAT_DISC"` → `"NX2E"` + `server_ip_be` + `NsSystemDeliveryInfo[256]`) and TCP `55555` (`"RDY0"`) before calling `nssuRequestReceiveSystemUpdate` on TCP `55556`. Enabling the local exFAT flag goes strictly through the official IPC `nssuNotifyExFatDriverDownloadedForDebug()` (`ns:su` cmd `6`), keeping `AsyncResult` open until **after** `nssuControlApplyReceivedUpdate()` returns `0x0` (avoiding `0xc810`).
- **Switch 2 `kaiHEN` Standalone SD Loopback (`[A]`):** Validated **100% offline in Airplane Mode** (`HOS 20.0.0` / `23.0.1`):
  - **Embedded `nim` Server (`nim_server.c`):** A worker `pthread` (`bsd:u`) binds `0.0.0.0:55556` and signals `listen_state` before the main thread calls `nssuControlRequestReceiveSystemUpdate(..., 0x7F000001, 55556, &info)`. `nim` (`bsd:s`) connects over `127.0.0.1` even with Wi-Fi disabled (with automatic Wi-Fi self-IP fallback prompt if ever needed).
  - **Fast `exfat_only` SD Verifier (`catalog.c`):** `CatalogPeekSysUpdate()` inspects `.cnmt` headers without hashing; at identical HOS version, `CatalogLoad(..., exfat_only=true)` reads 40-bit LE content sizes (`rec56[48..52]`), verifies `SystemUpdate.cnmt` sub-meta membership, and SHA-256 checks only `SystemUpdate` + `BootImagePackageExFat` (~5.04 MB), switching to full verification for newer firmware dumps.
  - **DeliveryInfo Auth (`key_extractor.c`):** Resolves `NsSystemDeliveryInfo` (`has_exfat=1`) in cascade from (1) a 256-byte `delivery_info.bin`, (2) `hmac_key.bin` / `hmac_key.txt`, or (3) on-device RAM extraction from Switch 1 `prod.keys` + unpacked `nx1_fw/` (scanning NCA3 XTS headers for `0x010000000000001F`, decrypting ExeFS PFS0, LZ4-decompressing `main`, running the `0x74610` ARM64 scan, self-verifying via `hmacSha256CalculateMac()` against `nsGetSystemDeliveryInfo()`, and wiping all key buffers).

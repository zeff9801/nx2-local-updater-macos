# Nintendo Switch / Switch 2 Local Version Matching — `nn::lcs` (`LcsHost`) Protocol

Reverse-engineered from HOS 23.0.1 `qlaunch` (`0100000000001000`, `qlaunch_main.elf`) and verified against Switch 1 ↔ Switch 2 `ldn_debug_logger` captures.

This completes the 3-layer stack needed for a Linux PC (with a `kinnay/LDN`-compatible Wi-Fi adapter such as `mt7921e`/`mt7921u` or Realtek) to update a **100% stock Switch 2** without a hacked Switch 1 or `kaiHEN`.

---

## Layer 1 — LDN Access Point (`kinnay/LDN`)

`qlaunch` opens an LDN AP with these `CreateNetwork` parameters:

| Field | Value | Notes |
|---|---|---|
| `local_communication_id` | `0x0100000000001000` | `qlaunch` Program ID |
| `scene_id` | `1` | |
| `protocol` | `1` | `NX` (`ldnSetProtocol(LdnProtocol_NX)` verified in real `qlaunch` captures) |
| `version` | `4` | HOS 20.0.0+ (`ChallengeRequest.unk`) |
| `platform` | `1` (`PLATFORM_OUNCE`) | Present natively in `kinnay/LDN` |
| `max_participants` | `8` | |
| `app_version` | `1` | |
| `name` | `b"LcsHost"` | Host IP `169.254.<net_id>.1` |
| `security_mode` | `1` (`SECURITY_MODE_PROD`) | Uses user-supplied 16-byte `qlaunch` LCS passphrase |

### 256-Byte `LcsAdvertiseData` Layout (`FUN_00421668` / `FUN_00421928`)

| Offset | Size | Type | Meaning |
|---|---|---|---|
| `0x00` | 1 | `u8` | Protocol version = `0x13` (`19`) |
| `0x01` | 1 | `u8` | `accept_join` (`1` = open in lobby, `0` = closed/transferring) |
| `0x02` | 1 | `u8` | `current_members` (`1..8`) |
| `0x03` | 1 | `u8` | `max_members` (`8`) |
| `0x04` | 1 | `u8` | `app_count` (`0` or `1`) |
| `0x05` | 1 | `u8` | Reserved (`0`) |
| `0x06` | 1 | `u8` | `lobby_state` (`0` = lobby, `1` = checking, `2` = transferring) |
| `0x10` | 4 | `u32` | Random session token |
| `0x17` | 128 | `char[128]` | Host nickname (UTF-8, NUL-terminated) |
| `0xD8` | 40 | `AppEntry` | Carrier game entry (`0xD8: u8=4`, `0xDC: be32=0`, `0xE0: be64 app_tid`, `0xE8: be64 content_size`, `0xF0..0xFF`: `char[16]` display version e.g. `"4.0.1"`) |

> Validator checks in `FUN_00421928`: `app_count < 2`, `0x01 <= max_members <= 8`, and `0x01 <= current_members <= max_members`.

---

## Layer 2 — `LcsHost` Lobby Control Protocol (`TCP 55555` / `0xD903`)

`qlaunch` (`FUN_004207a8`) connects to the AP host IP (`169.254.x.1`) on TCP port **`55555` (`0xD903`)**.

### Common 8-Byte Framing (`FUN_00422ea8` / `FUN_00422ef8`)

| Offset | Size | Endian | Field |
|---|---|---|---|
| `0x00` | 1 | — | Protocol tag = `0x10` |
| `0x01` | 1 | — | `msg_id` |
| `0x02` | 2 | — | Padding (`0x0000`) |
| `0x04` | 4 | **BE** | `payload_len` (`u32`) |

### Message Types

| `msg_id` | Direction | Payload len | Encoder/Handler | Meaning & Layout |
|---|---|---|---|---|
| **`0x05`** | Client → Host | `0x188 + apps` | `FUN_004231d8` | **Initial JOIN:** `[0]=flag`, `[1]=app_count`, `[2]=0`, `[3..0x83]=nickname(0x81)`, `[0x84..0x87]=pad`, `[0x88..0x187]=256B NsSystemDeliveryInfo`, followed by `app_count` × (`0x88` hdr + `n*0x100` entries). |
| **`0x06`** | Client → Host | `4` | `FUN_00423478` | **Status / Leave:** `u32 status`. |
| **`0x07`** | Host → Client | `4` | `FUN_00423558` / `0x422bf8` | **JOIN ACK:** `be32(assigned_member_id)` (`4B` payload = `12B` total on wire including 8B header). Required before client starts its main recv loop (`FUN_0040fe08`). |
| **`0x08`** | Host → Client | `4` | `FUN_00423638` | **Error / Reject:** `u32 error_index (1..10)`. |
| **`0x09`** | Host → Client | `8 + 0x88 + sub*0x100 + N*0x8C` | `FUN_004222e8` / `0x413898` | **Lobby State Broadcast:** `8B` header (`[0]=app_count=1`, `[1]=member_count`, `[2..7]=0`), 1 App Block (`0x88 + sub_cnt*0x100`, unconditionally read by client `0x413a8c`, echo client's `0x05` app block), then `member_count` × `0x8C`-byte entries (`[0..3]=be32(member_id)`, `[4..10]=0`, `[11..139]=0x81B nickname`). |
| **`0x0a`** | Host → Client | `0` | `0x423ac8` / `0x413d28` | **Start Communication:** empty payload (`payload_len = 0`), transitions client into **`LcsState = 4`** (`0x414050`) and prompts client to send `0x18` Resync JOIN (`0x41400c`). Must be sent before `0x0c` / `0x10`! |
| **`0x0c`** | Host → Client | `4` | `FUN_00423c88` / `0x4141d8` | **Phase Notification:** `[0]=phase` (**`2`** = preserve `LcsState=4` for delivery; `1` moves client to State 6/done). Client responds with `0x0d` (`260B`) before `0x10` is sent. |
| **`0x0d`** | Client → Host | `260` | `0x422518` | **Phase ACK:** sent after processing `0x0c (phase=1)`. |
| **`0x0e`** | Host → Client | `0x110` | `FUN_004225d8` | **Assign Sender Role** (`0x110` bytes, role=1, empty 256B info). |
| **`0x10`** | Host → Client | `0x110` | `FUN_00422718` | **Assign SystemUpdate Receiver** (`FUN_00423d68` + `FUN_00412dd8`): triggers `ns:su::RequestReceiveSystemUpdate(sender_ip, 55556, delivery_info)` on Switch 2! Payload: `[0]=role(2)`, `[1]=0x14`, `[2]=flag(0)` (`0x41a1dc`), `[3]=0`, `[4..7]=4B IPv4 (sender_ip BE)`, `[8..11]=be32(sender_member_id)`, `[12..15]=0`, `[16..271]=256B signed NsSystemDeliveryInfo`. Client ACKs with `0x11` (`260B`) and connects to TCP `55556`. |
| **`0x11`** | Client → Host | `260` | `0x4226b8` | **Assign ACK:** sent upon receiving `0x10`. |
| **`0x15`/`0x16`** | Host → Client | variable | `FUN_004229e8` / `0x422a98` | Application (title patch) delivery negotiation. |
| **`0x18`** | Client → Host | `0x188 + apps` | `FUN_00423348` | **Post-Update Re-Sync JOIN** (same base header as `0x05` with `[2]=param_6`). |
| **`0x1a`** | Client → Host | `0` | `FUN_00424378` | **Transfer Done / Ready ACK** (`payload_len = 0`). |

---

## Layer 3 — `nim` Contents Delivery (`TCP 55556` / `0xD904`)

Once Switch 2 receives `msg 0x10` over TCP `55555`, `qlaunch` (`FUN_00412dd8`) invokes `ns:su::RequestReceiveSystemUpdate` targeting `sender_ip:55556`. Switch 2 `nim` connects directly to [`nx2_pc_server.py`](nx2_pc_server.py) (`--nim-only --nim-port 55556`), verifies all metadata and NCA SHA-256 digests natively, commits the update, and reboots.

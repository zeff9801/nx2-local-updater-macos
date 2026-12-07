#include "lcs_server.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#define LCS_PROTO_TAG             0x10
#define LCS_MSG_CLIENT_JOIN       0x05
#define LCS_MSG_CLIENT_LEAVE      0x06
#define LCS_MSG_HOST_JOIN_ACK     0x07
#define LCS_MSG_HOST_LOBBY_STATE  0x09
#define LCS_MSG_HOST_START_COMM   0x0A
#define LCS_MSG_HOST_PHASE        0x0C
#define LCS_MSG_CLIENT_PHASE_ACK  0x0D
#define LCS_MSG_HOST_ASSIGN_RECV  0x10
#define LCS_MSG_CLIENT_ASSIGN_ACK 0x11
#define LCS_MSG_CLIENT_RESYNC     0x18
#define LCS_MSG_CLIENT_READY_ACK  0x1A

static pthread_t g_lcs_thread;
static bool g_lcs_started = false;

static void WriteBe32(u8 *dst, u32 v) {
    dst[0] = (u8)((v >> 24) & 0xffu);
    dst[1] = (u8)((v >> 16) & 0xffu);
    dst[2] = (u8)((v >> 8) & 0xffu);
    dst[3] = (u8)(v & 0xffu);
}

static void WriteBe64(u8 *dst, u64 v) {
    for (int i = 0; i < 8; i++) {
        dst[i] = (u8)((v >> ((7 - i) * 8)) & 0xffu);
    }
}

static u32 ReadBe32(const u8 *src) {
    return ((u32)src[0] << 24) | ((u32)src[1] << 16) | ((u32)src[2] << 8) | (u32)src[3];
}

void BuildLcsAdvertiseData(u8 out[256],
                           const char *nickname,
                           u32 session_token,
                           bool accept_join,
                           u8 current_members,
                           u8 max_members,
                           u8 lobby_state,
                           bool has_carrier,
                           u64 carrier_title_id,
                           u64 carrier_size,
                           const char *carrier_display_version) {
    memset(out, 0, 256);
    out[0x00] = 0x13;
    out[0x01] = accept_join ? 1 : 0;
    out[0x02] = current_members;
    out[0x03] = max_members;
    out[0x04] = has_carrier ? 1 : 0;
    out[0x06] = lobby_state;
    memcpy(out + 0x10, &session_token, 4);

    if (nickname && nickname[0] != '\0') {
        size_t n = strlen(nickname);
        if (n > 0x7F) n = 0x7F;
        memcpy(out + 0x17, nickname, n);
    }

    if (has_carrier) {
        out[0xD8] = 4;
        /* 0xDC..0xDF stays 0 (matches qlaunch FUN_00421668) */
        WriteBe64(out + 0xE0, carrier_title_id);
        WriteBe64(out + 0xE8, carrier_size);
        if (carrier_display_version && carrier_display_version[0] != '\0') {
            size_t vlen = strlen(carrier_display_version);
            if (vlen > 15) vlen = 15;
            memcpy(out + 0xF0, carrier_display_version, vlen);
        }
    }
}

static void ConfigureLdnSocket(int fd) {
    u64 one = 1;
    setsockopt(fd, SOL_SOCKET, SO_VENDOR + 0x1, &one, sizeof(one));
}

static bool SendAll(int fd, const void *buf, size_t len) {
    const u8 *p = (const u8 *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static int RecvExact(int fd, void *buf, size_t len) {
    u8 *p = (u8 *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n == 0) return (got == 0) ? 0 : -1;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)n;
    }
    return 1;
}

static bool SendLcsMessage(int fd, u8 msg_id, const void *payload, u32 payload_len) {
    u8 hdr[8] = {0};
    hdr[0] = LCS_PROTO_TAG;
    hdr[1] = msg_id;
    WriteBe32(hdr + 4, payload_len);
    if (!SendAll(fd, hdr, sizeof(hdr))) return false;
    if (payload_len > 0 && !SendAll(fd, payload, payload_len)) return false;
    return true;
}

static bool RecvLcsMessage(int fd, u8 *out_id, u8 *payload_buf, u32 max_len, u32 *out_len) {
    u8 hdr[8];
    int r = RecvExact(fd, hdr, sizeof(hdr));
    if (r <= 0) return false;
    if (hdr[0] != LCS_PROTO_TAG) {
        LogMsg(ANSI_RED "lcs: bad proto tag 0x%02x\n" ANSI_RESET, hdr[0]);
        return false;
    }
    u32 len = ReadBe32(hdr + 4);
    if (len > max_len) {
        LogMsg(ANSI_RED "lcs: payload too large (%u > %u)\n" ANSI_RESET, len, max_len);
        return false;
    }
    if (len > 0 && RecvExact(fd, payload_buf, len) <= 0) {
        return false;
    }
    *out_id = hdr[1];
    *out_len = len;
    return true;
}

static void LogClientDeliveryInfo(const char *tag, const NsSystemDeliveryInfo *info) {
    LogMsg("lcs: %s DeliveryInfo: sys_proto=%u app_proto=%u has_exfat=%u ver=0x%08x\n",
           tag,
           info->data.system_delivery_protocol_version,
           info->data.application_delivery_protocol_version,
           info->data.has_exfat,
           info->data.system_update_version);
    LogMsg("lcs:   old_id=0x%016llx var=%u grp=%u reg=%u plat=%u id_flag=%u sysup_id=0x%016llx\n",
           (unsigned long long)info->data.old_system_update_id,
           info->data.firmware_variation_id,
           info->data.updatable_firmware_group_id,
           info->data.platform_region,
           info->data.system_delivery_info_platform,
           info->data.system_update_id_flag,
           (unsigned long long)info->data.system_update_id);
}

static bool WaitForLcsMessage(LcsServerState *st, int cli, u8 expected_id,
                              u8 *rx_buf, u32 rx_cap, u32 *out_len,
                              int max_ticks_100ms, const char *wait_label) {
    for (int t = 0; !atomic_load(&st->stop_requested) && t < max_ticks_100ms; t++) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(cli, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 };
        if (select(cli + 1, &rfds, NULL, NULL, &tv) <= 0) continue;

        u32 alen = 0;
        u8 aid = 0;
        if (!RecvLcsMessage(cli, &aid, rx_buf, rx_cap, &alen)) {
            LogMsg(ANSI_YELLOW "lcs: socket closed waiting for %s\n" ANSI_RESET, wait_label);
            return false;
        }
        LogMsg("lcs: received msg 0x%02x (len=%u%s%u)\n",
               aid, alen, alen > 0 ? ", b0=" : "", alen > 0 ? rx_buf[0] : 0);
        if (aid == LCS_MSG_CLIENT_RESYNC && alen >= 0x188u) {
            NsSystemDeliveryInfo resync_info = {0};
            memcpy(&resync_info, rx_buf + 0x88, sizeof(resync_info));
            LogClientDeliveryInfo("0x18", &resync_info);
        }
        if (aid == LCS_MSG_CLIENT_LEAVE) {
            return false;
        }
        if (aid == expected_id) {
            if (out_len) *out_len = alen;
            return true;
        }
    }
    if (atomic_load(&st->stop_requested)) return false;
    LogMsg(ANSI_YELLOW "lcs: timed out waiting for %s\n" ANSI_RESET, wait_label);
    return true;
}

static void HandleLcsClient(LcsServerState *st, int cli, u32 peer_ip) {
    atomic_store(&st->trigger_now, false);
    atomic_store(&st->trigger_sent, false);
    atomic_store(&st->client_done, false);
    atomic_store(&st->client_joined, false);

    LogMsg(ANSI_GREEN "lcs: Switch 2 connected (%u.%u.%u.%u)\n" ANSI_RESET,
           (peer_ip >> 24) & 0xffu, (peer_ip >> 16) & 0xffu,
           (peer_ip >> 8) & 0xffu, peer_ip & 0xffu);

    static u8 join_buf[8192];
    u8 msg_id = 0;
    u32 plen = 0;
    if (!RecvLcsMessage(cli, &msg_id, join_buf, sizeof(join_buf), &plen)) {
        close(cli);
        return;
    }

    if ((msg_id != LCS_MSG_CLIENT_JOIN && msg_id != LCS_MSG_CLIENT_RESYNC) || plen < 0x188) {
        LogMsg(ANSI_RED "lcs: unexpected initial msg=0x%02x len=%u\n" ANSI_RESET, msg_id, plen);
        close(cli);
        return;
    }

    char client_nick[0x82] = {0};
    memcpy(client_nick, join_buf + 3, 0x80);
    if (client_nick[0] == '\0') strcpy(client_nick, "Switch2");

    NsSystemDeliveryInfo client_info = {0};
    memcpy(&client_info, join_buf + 0x88, sizeof(client_info));
    LogMsg("lcs: JOIN nick='%s' apps=%u | client ver=0x%08x plat=%u has_exfat=%u\n",
           client_nick, join_buf[1],
           client_info.data.system_update_version,
           client_info.data.system_delivery_info_platform,
           client_info.data.has_exfat);
    LogClientDeliveryInfo("0x05", &client_info);
    if (client_info.data.system_update_version > st->delivery_info.data.system_update_version ||
        (client_info.data.system_update_version == st->delivery_info.data.system_update_version &&
         (client_info.data.has_exfat & 1u) >= (st->delivery_info.data.has_exfat & 1u))) {
        LogMsg(ANSI_YELLOW "lcs: Note: client already has ver=0x%08x (has_exfat=%u) >= server ver=0x%08x (has_exfat=%u).\n" ANSI_RESET,
               client_info.data.system_update_version, client_info.data.has_exfat & 1u,
               st->delivery_info.data.system_update_version, st->delivery_info.data.has_exfat & 1u);
        LogMsg(ANSI_YELLOW "lcs: Switch 2 ns::CheckCanReceive will return 0x6f010 (2211-0525) before TCP 55556.\n" ANSI_RESET);
    }

    /* Send 0x07 JOIN ACK (4-byte payload = 12 bytes total on wire, matching FUN_00423558). */
    u8 ack_payload[4] = {0};
    WriteBe32(ack_payload, 2);
    if (!SendLcsMessage(cli, LCS_MSG_HOST_JOIN_ACK, ack_payload, sizeof(ack_payload))) {
        goto client_cleanup;
    }

    /* Echo client's 0x05 App Block (or send a zeroed 0x88B app block) because qlaunch 0x413a8c
     * unconditionally reads 1 App Block (0x88 + sub_cnt*0x100) before the 0x8C member entries. */
    static u8 lobby_buf[8192];
    u8 app_block_zero[0x88] = {0};
    const u8 *app_block_ptr = app_block_zero;
    u32 app_block_len = sizeof(app_block_zero);
    u8 sub_cnt = 0;
    if (join_buf[1] == 1 && plen >= 0x188u + 0x88u) {
        u8 sc = join_buf[0x188];
        u32 elen = 0x88u + (u32)sc * 0x100u;
        if (sc <= 16 && plen >= 0x188u + elen && (8u + elen + 2u * 0x8Cu) <= sizeof(lobby_buf)) {
            app_block_ptr = join_buf + 0x188;
            app_block_len = elen;
            sub_cnt = sc;
        }
    }

    u32 lobby_len = 8u + app_block_len + 2u * 0x8Cu;
    memset(lobby_buf, 0, lobby_len);
    lobby_buf[0] = 1; /* app_count = 1 (required by qlaunch 0x413a8c) */
    lobby_buf[1] = 2; /* member_count = 2 */
    memcpy(lobby_buf + 8, app_block_ptr, app_block_len);

    u8 *m1 = lobby_buf + 8 + app_block_len;
    WriteBe32(m1, 1);
    snprintf((char *)(m1 + 11), 0x81, "%s", st->host_nickname);

    u8 *m2 = m1 + 0x8C;
    WriteBe32(m2, 2);
    snprintf((char *)(m2 + 11), 0x81, "%s", client_nick);

    LogMsg("lcs: Sending 0x09 Lobby State (app_blk=%uB sub=%u total=%uB)\n",
           app_block_len, sub_cnt, lobby_len);
    if (!SendLcsMessage(cli, LCS_MSG_HOST_LOBBY_STATE, lobby_buf, lobby_len)) {
        goto client_cleanup;
    }

    atomic_store(&st->client_joined, true);
    LogMsg(ANSI_CYAN "lcs: Lobby ready! Press [A] to trigger Switch 2 update (or wait if auto).\n" ANSI_RESET);

    int auto_ticks = 0;
    while (!atomic_load(&st->stop_requested)) {
        if (atomic_load(&st->trigger_now)) {
            break;
        }
        if (atomic_load(&st->auto_start) && auto_ticks >= 15) {
            break;
        }
        /* Poll socket lightly in case client leaves early. */
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(cli, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 };
        if (select(cli + 1, &rfds, NULL, NULL, &tv) > 0) {
            u8 tmp[64];
            u32 tlen = 0;
            u8 tid = 0;
            bool ok = RecvLcsMessage(cli, &tid, tmp, sizeof(tmp), &tlen);
            if (!ok) {
                LogMsg(ANSI_YELLOW "lcs: Client socket closed in lobby\n" ANSI_RESET);
                goto client_cleanup;
            }
            if (tid == LCS_MSG_CLIENT_LEAVE) {
                LogMsg(ANSI_YELLOW "lcs: Client left lobby early (msg=0x%02x len=%u)\n" ANSI_RESET, tid, tlen);
                goto client_cleanup;
            }
            LogMsg("lcs: lobby msg=0x%02x len=%u\n", tid, tlen);
        }
        auto_ticks++;
    }

    if (atomic_load(&st->stop_requested)) {
        goto client_cleanup;
    }

    /* Exact qlaunch sequence:
     * 1. Host sends 0x0A (Start Communication, 0B) -> Client enters LcsState=4 and replies 0x18 (Resync JOIN).
     * 2. Host sends 0x0C (phase=2) -> Client keeps LcsState=4 and replies 0x0D (260B).
     * 3. Host sends 0x10 (Assign SystemUpdate Receiver) -> Client wakes state-4 worker -> RequestReceiveSystemUpdate -> TCP 55556.
     */
    static u8 rx_buf[8192];

    if (!SendLcsMessage(cli, LCS_MSG_HOST_START_COMM, NULL, 0)) {
        goto client_cleanup;
    }
    LogMsg("lcs: Sent msg 0x0a (StartComm -> LcsState=4), waiting for 0x18...\n");
    if (!WaitForLcsMessage(st, cli, LCS_MSG_CLIENT_RESYNC, rx_buf, sizeof(rx_buf), NULL, 50, "0x18")) {
        goto client_cleanup;
    }

    u8 phase_payload[4] = { 2, 0, 0, 0 };
    if (!SendLcsMessage(cli, LCS_MSG_HOST_PHASE, phase_payload, sizeof(phase_payload))) {
        goto client_cleanup;
    }
    LogMsg("lcs: Sent msg 0x0c (phase=2), waiting for 0x0d...\n");
    if (!WaitForLcsMessage(st, cli, LCS_MSG_CLIENT_PHASE_ACK, rx_buf, sizeof(rx_buf), NULL, 50, "0x0d")) {
        goto client_cleanup;
    }

    u8 recv_cmd[0x110] = {0};
    recv_cmd[0] = 2;    /* role = Receiver */
    recv_cmd[1] = 0x14; /* marker matching FUN_00423d68 */
    recv_cmd[2] = 0;    /* flag = 0 matching qlaunch Host 0x41a1dc */
    recv_cmd[3] = 0;
    WriteBe32(recv_cmd + 4, st->sender_ip_host); /* FUN_00423d68 writes htonl(ip) at +4 */
    WriteBe32(recv_cmd + 8, 1);                  /* sender_member_id = 1 */
    memcpy(recv_cmd + 16, &st->delivery_info, sizeof(st->delivery_info));

    if (!SendLcsMessage(cli, LCS_MSG_HOST_ASSIGN_RECV, recv_cmd, sizeof(recv_cmd))) {
        LogMsg(ANSI_RED "lcs: failed sending 0x10 trigger\n" ANSI_RESET);
        goto client_cleanup;
    }

    atomic_store(&st->trigger_sent, true);
    LogMsg(ANSI_GREEN "lcs: Sent msg 0x10 (SystemUpdate trigger -> %u.%u.%u.%u:55556)!\n" ANSI_RESET,
           (st->sender_ip_host >> 24) & 0xffu, (st->sender_ip_host >> 16) & 0xffu,
           (st->sender_ip_host >> 8) & 0xffu, st->sender_ip_host & 0xffu);

    while (!atomic_load(&st->stop_requested)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(cli, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 250000 };
        if (select(cli + 1, &rfds, NULL, NULL, &tv) > 0) {
            u32 rlen = 0;
            u8 rid = 0;
            if (!RecvLcsMessage(cli, &rid, rx_buf, sizeof(rx_buf), &rlen)) {
                LogMsg("lcs: control socket closed\n");
                break;
            }
            if (rid == LCS_MSG_CLIENT_ASSIGN_ACK) {
                LogMsg(ANSI_CYAN "lcs: Switch 2 ACKed msg 0x10 (0x11, len=%u, status=%u) -> expecting TCP 55556!\n" ANSI_RESET,
                       rlen, rlen > 0 ? rx_buf[0] : 0);
            } else {
                u32 dump_n = rlen < 4 ? rlen : 4;
                char hex[16] = {0};
                for (u32 i = 0; i < dump_n; i++) {
                    snprintf(hex + i * 3, sizeof(hex) - i * 3, "%02x ", rx_buf[i]);
                }
                LogMsg("lcs: client msg 0x%02x (len=%u, bytes=%s)\n",
                       rid, rlen, dump_n ? hex : "-");
            }
            if (rid == LCS_MSG_CLIENT_READY_ACK || rid == LCS_MSG_CLIENT_LEAVE) {
                atomic_store(&st->client_done, true);
                break;
            }
        }
    }

client_cleanup:
    close(cli);
    atomic_store(&st->client_joined, false);
    atomic_store(&st->trigger_sent, false);
}

static void *LcsServerThread(void *arg) {
    LcsServerState *st = (LcsServerState *)arg;

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        LogMsg(ANSI_RED "lcs: socket() failed errno=%d\n" ANSI_RESET, errno);
        return NULL;
    }

    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    ConfigureLdnSocket(lfd);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(LCS_CTRL_PORT);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(lfd, 2) < 0) {
        LogMsg(ANSI_RED "lcs: bind/listen %u failed errno=%d\n" ANSI_RESET, LCS_CTRL_PORT, errno);
        close(lfd);
        return NULL;
    }

    LogMsg("lcs: LcsHost TCP server listening on port %u\n", LCS_CTRL_PORT);

    while (!atomic_load(&st->stop_requested)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 250000 };
        if (select(lfd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;

        struct sockaddr_in peer = {0};
        socklen_t plen = sizeof(peer);
        int cli = accept(lfd, (struct sockaddr *)&peer, &plen);
        if (cli >= 0) {
            ConfigureLdnSocket(cli);
            HandleLcsClient(st, cli, ntohl(peer.sin_addr.s_addr));
        }
    }

    close(lfd);
    LogMsg("lcs: LcsHost TCP server stopped\n");
    return NULL;
}

bool LcsServerStart(LcsServerState *st,
                    u32 sender_ip_host,
                    const NsSystemDeliveryInfo *delivery_info,
                    const char *host_nickname,
                    bool auto_start) {
    memset(st, 0, sizeof(*st));
    st->sender_ip_host = sender_ip_host;
    st->delivery_info = *delivery_info;
    snprintf(st->host_nickname, sizeof(st->host_nickname), "%s",
             (host_nickname && host_nickname[0]) ? host_nickname : "NX2Updater");

    atomic_init(&st->stop_requested, false);
    atomic_init(&st->auto_start, auto_start);
    atomic_init(&st->trigger_now, false);
    atomic_init(&st->client_joined, false);
    atomic_init(&st->trigger_sent, false);
    atomic_init(&st->client_done, false);

    if (pthread_create(&g_lcs_thread, NULL, LcsServerThread, st) != 0) {
        LogMsg(ANSI_RED "lcs: pthread_create failed\n" ANSI_RESET);
        return false;
    }
    g_lcs_started = true;
    return true;
}

void LcsServerTriggerUpdate(LcsServerState *st) {
    atomic_store(&st->trigger_now, true);
}

void LcsServerStop(LcsServerState *st) {
    if (!g_lcs_started) return;
    atomic_store(&st->stop_requested, true);
    pthread_join(g_lcs_thread, NULL);
    g_lcs_started = false;
}

#include "catalog.h"
#include "key_extractor.h"
#include "lcs_server.h"
#include "log.h"
#include "nim_server.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEFAULT_APP_DIR   "sdmc:/switch/nx2-local-updater"

#define QLAUNCH_LOCAL_COMM_ID 0x0100000000001000LL
#define LCS_SCENE_ID          1
#define LCS_COMM_VERSION      1

#define LAN_CTRL_PORT     55555
#define LAN_DISC_REQ      "NX2EXFAT_DISC"

typedef struct __attribute__((packed)) {
    char magic[4]; /* "NX2E" */
    u32 version;   /* 1 */
    u32 server_ip_be;
    NsSystemDeliveryInfo info;
} LanDiscReply;

typedef struct __attribute__((packed)) {
    char magic[4]; /* "RDY0" */
    NsSystemDeliveryInfo info;
} LanReadyPacket;

typedef struct {
    u64 carrier_title_id;
    u32 carrier_version;
    u64 carrier_size;
    char carrier_display_version[16];
    char nickname[64];
    char app_dir[256];
    char fw_dir[512];
    bool fw_dir_explicit;
    int has_exfat_override;
    u8 variation_id;
    u8 group_id;
    bool auto_start;
    bool dry_run_tcp_test;
} AppConfig;

static void InitDefaultConfig(AppConfig *cfg, const char *app_dir) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->carrier_title_id = 0x0100152000022000ULL;
    cfg->carrier_version = 0x40000u;
    cfg->carrier_size = 0x0000000122189000ULL;
    snprintf(cfg->carrier_display_version, sizeof(cfg->carrier_display_version), "4.0.1");
    snprintf(cfg->nickname, sizeof(cfg->nickname), "NX2Updater");
    snprintf(cfg->app_dir, sizeof(cfg->app_dir), "%s",
             (app_dir && app_dir[0] != '\0') ? app_dir : DEFAULT_APP_DIR);
    cfg->fw_dir[0] = '\0';
    cfg->fw_dir_explicit = false;
    cfg->has_exfat_override = -1;
    cfg->variation_id = 12;
    cfg->group_id = 8;
    cfg->auto_start = false;
    cfg->dry_run_tcp_test = false;
}

static char *Trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static void ResolveAppDir(int argc, char *argv[], char *out, size_t out_sz) {
    snprintf(out, out_sz, "%s", DEFAULT_APP_DIR);
    if (argc <= 0 || !argv || !argv[0] || argv[0][0] == '\0') return;

    char tmp[256];
    if (strncmp(argv[0], "sdmc:/", 6) == 0) {
        if (strlen(argv[0]) >= sizeof(tmp)) return;
        snprintf(tmp, sizeof(tmp), "%s", argv[0]);
    } else if (argv[0][0] == '/') {
        if (5 + strlen(argv[0]) >= sizeof(tmp)) return;
        snprintf(tmp, sizeof(tmp), "sdmc:%s", argv[0]);
    } else {
        return;
    }

    char *slash = strrchr(tmp, '/');
    if (!slash) return;
    *slash = '\0';

    if (tmp[0] == '\0' || strcmp(tmp, "sdmc:") == 0 ||
        strcmp(tmp, "sdmc:/") == 0 || strcmp(tmp, "sdmc:/switch") == 0) {
        return;
    }
    if (out_sz > 0) {
        snprintf(out, out_sz, "%.*s", (int)(out_sz - 1), tmp);
    }
}

static bool DirContainsCnmt(const char *path) {
    DIR *d = opendir(path);
    if (!d) return false;
    bool has = false;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *n = ent->d_name;
        size_t len = strlen(n);
        if (len > 5 && strcmp(n + len - 5, ".cnmt") == 0) {
            has = true;
            break;
        }
    }
    closedir(d);
    return has;
}

static bool SelectFirmwareDir(AppConfig *cfg, PadState *pad) {
    if (cfg->fw_dir_explicit && cfg->fw_dir[0] != '\0') return true;

    char fw_root[320];
    snprintf(fw_root, sizeof(fw_root), "%.255s/firmwares", cfg->app_dir);

    char *names[32] = {0};
    char *paths[32] = {0};
    size_t count = 0;

    DIR *d = opendir(fw_root);
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL && count < 32) {
            const char *n = ent->d_name;
            if (n[0] == '.' || strlen(n) > 200) continue;
            char cand[540];
            snprintf(cand, sizeof(cand), "%s/%s", fw_root, n);
            struct stat st;
            if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode) && DirContainsCnmt(cand)) {
                names[count] = strdup(n);
                paths[count] = strdup(cand);
                if (names[count] && paths[count]) {
                    count++;
                } else {
                    free(names[count]);
                    free(paths[count]);
                }
            }
        }
        closedir(d);
    }

    if (count == 1) {
        snprintf(cfg->fw_dir, sizeof(cfg->fw_dir), "%s", paths[0]);
        LogMsg("Firmware dir: %s\n", cfg->fw_dir);
        free(names[0]);
        free(paths[0]);
        return true;
    }

    if (count > 1) {
        /* Sort candidate names alphabetically along with paths */
        for (size_t i = 0; i < count; i++) {
            for (size_t j = i + 1; j < count; j++) {
                if (strcmp(names[i], names[j]) > 0) {
                    char *tn = names[i]; names[i] = names[j]; names[j] = tn;
                    char *tp = paths[i]; paths[i] = paths[j]; paths[j] = tp;
                }
            }
        }

        size_t sel = 0;
        bool redraw = true;
        bool chosen = false;
        LogMsg("\n" ANSI_CYAN "Multiple firmwares found in %s:" ANSI_RESET "\n", fw_root);
        for (size_t i = 0; i < count; i++) {
            LogMsg("  [%zu] %s\n", i + 1, names[i]);
        }
        LogMsg("Use [Up/Down] to select, [A] to confirm, [+] to cancel.\n");

        while (appletMainLoop()) {
            if (redraw) {
                printf("\r" ANSI_CYAN "> Selected [%zu/%zu]: %-40s" ANSI_RESET,
                       sel + 1, count, names[sel]);
                consoleUpdate(NULL);
                redraw = false;
            }
            padUpdate(pad);
            u64 kDown = padGetButtonsDown(pad);
            if (kDown & HidNpadButton_Up) {
                sel = (sel == 0) ? (count - 1) : (sel - 1);
                redraw = true;
            } else if (kDown & HidNpadButton_Down) {
                sel = (sel + 1) % count;
                redraw = true;
            } else if (kDown & HidNpadButton_A) {
                chosen = true;
                break;
            } else if (kDown & (HidNpadButton_B | HidNpadButton_Plus)) {
                break;
            }
            svcSleepThread(50000000ULL);
        }
        printf("\n");
        if (chosen) {
            snprintf(cfg->fw_dir, sizeof(cfg->fw_dir), "%s", paths[sel]);
            LogMsg("Firmware dir: %s\n", cfg->fw_dir);
        } else {
            LogMsg(ANSI_YELLOW "Firmware selection cancelled.\n" ANSI_RESET);
        }
        for (size_t i = 0; i < count; i++) {
            free(names[i]);
            free(paths[i]);
        }
        return chosen;
    }

    LogMsg(ANSI_RED "No valid firmware folder found in %s.\n" ANSI_RESET, fw_root);
    LogMsg("Copy your Switch 2 firmware folder (.cnmt + .nca) into %s/<name>/.\n", fw_root);
    return false;
}

static void LoadConfig(AppConfig *cfg, const char *app_dir) {
    InitDefaultConfig(cfg, app_dir);

    char cfg_path[320];
    snprintf(cfg_path, sizeof(cfg_path), "%.255s/config.ini", cfg->app_dir);
    FILE *f = fopen(cfg_path, "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            char *p = Trim(line);
            if (*p == '\0' || *p == '#' || *p == ';' || *p == '[') continue;
            char *eq = strchr(p, '=');
            if (!eq) continue;
            *eq = '\0';
            char *k = Trim(p);
            char *v = Trim(eq + 1);
            if (strcmp(k, "carrier_title_id") == 0) {
                cfg->carrier_title_id = strtoull(v, NULL, 0);
            } else if (strcmp(k, "carrier_version") == 0) {
                cfg->carrier_version = (u32)strtoul(v, NULL, 0);
            } else if (strcmp(k, "carrier_size") == 0) {
                cfg->carrier_size = strtoull(v, NULL, 0);
            } else if (strcmp(k, "carrier_display_version") == 0) {
                snprintf(cfg->carrier_display_version, sizeof(cfg->carrier_display_version), "%s", v);
            } else if (strcmp(k, "nickname") == 0) {
                snprintf(cfg->nickname, sizeof(cfg->nickname), "%s", v);
            } else if (strcmp(k, "fw_dir") == 0) {
                if (v[0] != '\0') {
                    if (strncmp(v, "sdmc:", 5) == 0 || v[0] == '/') {
                        snprintf(cfg->fw_dir, sizeof(cfg->fw_dir), "%.500s", v);
                    } else {
                        snprintf(cfg->fw_dir, sizeof(cfg->fw_dir), "%.255s/%.240s", cfg->app_dir, v);
                    }
                    cfg->fw_dir_explicit = true;
                }
            } else if (strcmp(k, "has_exfat") == 0) {
                cfg->has_exfat_override = atoi(v) ? 1 : 0;
            } else if (strcmp(k, "variation_id") == 0) {
                cfg->variation_id = (u8)strtoul(v, NULL, 0);
            } else if (strcmp(k, "group_id") == 0) {
                cfg->group_id = (u8)strtoul(v, NULL, 0);
            } else if (strcmp(k, "auto_start") == 0) {
                cfg->auto_start = atoi(v) != 0;
            } else if (strcmp(k, "dry_run_tcp_test") == 0) {
                cfg->dry_run_tcp_test = atoi(v) != 0;
            }
        }
        fclose(f);
    }
}

static bool PrepareDeliveryInfo(const AppConfig *cfg,
                                const FirmwareCatalog *cat,
                                NsSystemDeliveryInfo *out) {
    memset(out, 0, sizeof(*out));

    u8 hmac_key[32] = {0};
    if (!KeyExtractorGetHmacKey(hmac_key, cfg->app_dir)) {
        LogMsg(ANSI_RED "Missing Switch 1 prod.keys (needed to extract HMAC key from ns)!\n" ANSI_RESET);
        LogMsg("Copy your Switch 1 prod.keys to %s/prod.keys.\n", cfg->app_dir);
        return false;
    }

    u8 use_exfat = (cfg->has_exfat_override >= 0) ? (u8)cfg->has_exfat_override
                                                  : (cat->has_exfat ? 1u : 0u);
    out->data.system_delivery_protocol_version = 1;
    out->data.application_delivery_protocol_version = 1;
    out->data.has_exfat = use_exfat;
    out->data.system_update_version = cat->sysupdate_version + (cfg->dry_run_tcp_test ? 1u : 0u);
    out->data.old_system_update_id = 0x0100000000000816ULL;
    out->data.firmware_variation_id = cfg->variation_id;
    out->data.updatable_firmware_group_id = cfg->group_id;
    out->data.platform_region = 0;
    out->data.system_delivery_info_platform = 1; /* Ounce / Switch 2 */
    out->data.system_update_id_flag = 1;
    out->data.system_update_id = cat->sysupdate_id;

    _Static_assert(sizeof(out->data) == 0xE0, "NsSystemDeliveryInfo::data must be 0xE0 bytes");
    hmacSha256CalculateMac(out->hmac, hmac_key, sizeof(hmac_key), &out->data, sizeof(out->data));
    memset(hmac_key, 0, sizeof(hmac_key));

    LogMsg("Built & signed DeliveryInfo: ver=0x%08x sysup=0x%016llx var=%u grp=%u plat=%u has_exfat=%u\n",
           out->data.system_update_version,
           (unsigned long long)out->data.system_update_id,
           out->data.firmware_variation_id,
           out->data.updatable_firmware_group_id,
           out->data.system_delivery_info_platform,
           out->data.has_exfat);
    if (cfg->dry_run_tcp_test) {
        LogMsg(ANSI_YELLOW "DRY-RUN TCP TEST ENABLED: advertising ver=0x%08x (real+1) to test TCP 55556 only (NO FLASH)!\n" ANSI_RESET,
               out->data.system_update_version);
    }
    return true;
}

static void PrintStartupBanner(const AppConfig *cfg) {
    LogMsg(ANSI_CYAN "=== NX2 Local Updater (Standalone Switch 1 Server) ===" ANSI_RESET "\n");
    LogMsg("App dir:      %s\n", cfg->app_dir);
    LogMsg("Carrier TID:  0x%016llx (v0x%08x) | Auto-start: %s\n",
           (unsigned long long)cfg->carrier_title_id,
           cfg->carrier_version,
           cfg->auto_start ? "ON" : "OFF");
}

static void WaitPlusToExit(PadState *pad) {
    LogMsg("\nPress [+] or [B] to exit.\n");
    while (appletMainLoop()) {
        padUpdate(pad);
        if (padGetButtonsDown(pad) & (HidNpadButton_Plus | HidNpadButton_B)) break;
        svcSleepThread(50000000ULL);
    }
}

static int SetNonBlocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static bool SendAllFd(int fd, const void *buf, size_t len) {
    const u8 *p = (const u8 *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                svcSleepThread(1000000ULL);
                continue;
            }
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

static void PrintMainMenu(void) {
    LogMsg("\n" ANSI_CYAN "Select server mode:" ANSI_RESET "\n");
    LogMsg("  [A] Stock Switch 2 Update (LDN / Local Version Matching - offline, Album mode)\n");
    LogMsg("  [X] LAN exFAT / Firmware Server (for Switch 2 kaiHEN nx2-exfat-installer [X])\n");
    LogMsg("  [+] Exit\n");
}

static void RunStockLdnMode(const AppConfig *cfg,
                            const FirmwareCatalog *catalog,
                            const NsSystemDeliveryInfo *delivery_info,
                            PadState *pad) {
    LogMsg("\n" ANSI_CYAN "--- Stock Switch 2 LDN Mode (100%% offline) ---" ANSI_RESET "\n");

    u8 lcs_passphrase[16] = {0};
    if (!KeyExtractorGetLcsPassphrase(lcs_passphrase, cfg->app_dir)) {
        LogMsg(ANSI_RED "Failed to extract lcs_passphrase from Switch 1 qlaunch NCA.\n" ANSI_RESET);
        LogMsg("Copy your Switch 1 prod.keys to %s/prod.keys.\n", cfg->app_dir);
        return;
    }

    Result rc_ldn = ldnInitialize(LdnServiceType_System);
    if (R_SUCCEEDED(rc_ldn)) {
        LogMsg("ldnInitialize(System): rc=0x0\n");
    } else {
        LogMsg(ANSI_YELLOW "ldnInitialize(System)=0x%x -> fallback User\n" ANSI_RESET, rc_ldn);
        rc_ldn = ldnInitialize(LdnServiceType_User);
        LogMsg("ldnInitialize(User): rc=0x%x\n", rc_ldn);
    }
    if (R_FAILED(rc_ldn)) {
        memset(lcs_passphrase, 0, sizeof(lcs_passphrase));
        LogMsg(ANSI_RED "LDN unavailable (0x%x).\n" ANSI_RESET, rc_ldn);
        return;
    }

    bool ap_open = false;
    bool net_created = false;
    Result prc = ldnSetProtocol(LdnProtocol_NX);
    LogMsg("ldnSetProtocol(1 / NX): rc=0x%x\n", prc);
    Result omrc = ldnSetOperationMode(LdnOperationMode_HighSpeed);
    LogMsg("ldnSetOperationMode(HighSpeed): rc=0x%x\n", omrc);

    Result rc = ldnOpenAccessPoint();
    LogMsg("ldnOpenAccessPoint: rc=0x%x\n", rc);
    if (R_FAILED(rc)) {
        memset(lcs_passphrase, 0, sizeof(lcs_passphrase));
        goto cleanup_ldn;
    }
    ap_open = true;

    u32 session_token = (u32)(armGetSystemTick() & 0xffffffffu);
    u8 adv_data[256];
    BuildLcsAdvertiseData(adv_data, cfg->nickname, session_token,
                          true, 1, 8, 0,
                          true, cfg->carrier_title_id, 0, cfg->carrier_display_version);
    rc = ldnSetAdvertiseData(adv_data, sizeof(adv_data));
    LogMsg("ldnSetAdvertiseData(pre-create 256B): rc=0x%x\n", rc);

    LdnSecurityConfig sec_cfg = {0};
    sec_cfg.security_mode = LdnSecurityMode_Product;
    sec_cfg.passphrase_size = sizeof(lcs_passphrase);
    memcpy(sec_cfg.passphrase, lcs_passphrase, sizeof(lcs_passphrase));
    memset(lcs_passphrase, 0, sizeof(lcs_passphrase));

    LdnUserConfig user_cfg = {0};
    snprintf(user_cfg.user_name, sizeof(user_cfg.user_name), "LcsHost");

    LdnNetworkConfig net_cfg = {0};
    net_cfg.intent_id.local_communication_id = QLAUNCH_LOCAL_COMM_ID;
    net_cfg.intent_id.scene_id = LCS_SCENE_ID;
    net_cfg.node_count_max = 8;
    net_cfg.local_communication_version = LCS_COMM_VERSION;

    rc = ldnCreateNetwork(&sec_cfg, &user_cfg, &net_cfg);
    LogMsg("ldnCreateNetwork(comm=0x%016llx, scene=%d): rc=0x%x\n",
           (unsigned long long)QLAUNCH_LOCAL_COMM_ID, LCS_SCENE_ID, rc);
    if (R_FAILED(rc)) {
        if (rc == 0xc2cb) {
            LogMsg(ANSI_YELLOW "Hint: 0xc2cb = NACP LocalCommunicationId mismatch (Title Override mode).\n" ANSI_RESET);
            LogMsg(ANSI_YELLOW "      Launch NX2 Local Updater from ALBUM (Applet Mode), NOT R+Game!\n" ANSI_RESET);
        }
        goto cleanup_ldn;
    }
    net_created = true;

    BuildLcsAdvertiseData(adv_data, cfg->nickname, session_token,
                          true, 1, 8, 0,
                          true, cfg->carrier_title_id, cfg->carrier_size, cfg->carrier_display_version);
    rc = ldnSetAdvertiseData(adv_data, sizeof(adv_data));
    LogMsg("ldnSetAdvertiseData(256B, carrier=0x%016llx, disp='%s'): rc=0x%x\n",
           (unsigned long long)cfg->carrier_title_id, cfg->carrier_display_version, rc);

    LdnNetworkInfo ni = {0};
    rc = ldnGetNetworkInfo(&ni);
    u32 host_ip = ni.nodes[0].ip_addr.addr;
    LogMsg(ANSI_GREEN "LDN AP LIVE! Host IP=%u.%u.%u.%u (platform=%u, ch=%d, ssid='%s')\n" ANSI_RESET,
           (host_ip >> 24) & 0xffu, (host_ip >> 16) & 0xffu,
           (host_ip >> 8) & 0xffu, host_ip & 0xffu,
           ni.nodes[0].platform, ni.common.channel, ni.common.ssid.str);

    NimServerState nim_st;
    LcsServerState lcs_st;
    if (!NimServerStart(&nim_st, catalog, cfg->dry_run_tcp_test, true)) {
        goto cleanup_ldn;
    }
    if (!LcsServerStart(&lcs_st, host_ip, delivery_info, cfg->nickname, cfg->auto_start)) {
        NimServerStop(&nim_st);
        goto cleanup_ldn;
    }

    LogMsg("\nControls: [A] Start Switch 2 Update (if joined) | [Y] Toggle Auto-Start | [B/+] Stop -> Menu\n");
    LogMsg("On stock Switch 2: highlight game 0x%016llx -> [+] -> Software Update -> Via local users -> Join.\n",
           (unsigned long long)cfg->carrier_title_id);

    bool adv_updated_join = false;
    bool adv_updated_xfer = false;
    unsigned long long last_bytes = 0;
    u8 last_node_count = ni.node_count ? ni.node_count : 1;
    u32 loop_ticks = 0;

    while (appletMainLoop()) {
        padUpdate(pad);
        u64 kDown = padGetButtonsDown(pad);
        if (kDown & (HidNpadButton_B | HidNpadButton_Plus)) {
            LogMsg(ANSI_YELLOW "\nStopping LDN server...\n" ANSI_RESET);
            break;
        }
        if (kDown & HidNpadButton_A) {
            LcsServerTriggerUpdate(&lcs_st);
        }
        if (kDown & HidNpadButton_Y) {
            bool cur = !atomic_load(&lcs_st.auto_start);
            atomic_store(&lcs_st.auto_start, cur);
            LogMsg("Auto-start: %s\n", cur ? "ON" : "OFF");
        }

        if ((loop_ticks % 5) == 0) {
            LdnNetworkInfo cur_ni = {0};
            if (R_SUCCEEDED(ldnGetNetworkInfo(&cur_ni)) && cur_ni.node_count != last_node_count) {
                LogMsg(ANSI_CYAN "LDN node_count changed: %u -> %u\n" ANSI_RESET,
                       last_node_count, cur_ni.node_count);
                for (u8 i = 0; i < cur_ni.node_count && i < 8; i++) {
                    u32 nip = cur_ni.nodes[i].ip_addr.addr;
                    LogMsg("  node[%u]: ip=%u.%u.%u.%u conn=%u platform=%u name='%s'\n",
                           i, (nip >> 24) & 0xffu, (nip >> 16) & 0xffu,
                           (nip >> 8) & 0xffu, nip & 0xffu,
                           cur_ni.nodes[i].is_connected,
                           cur_ni.nodes[i].platform,
                           cur_ni.nodes[i].user_name);
                }
                last_node_count = cur_ni.node_count;
            }
        }
        loop_ticks++;

        if (atomic_load(&lcs_st.client_joined) && !adv_updated_join) {
            adv_updated_join = true;
            BuildLcsAdvertiseData(adv_data, cfg->nickname, session_token,
                                  true, 2, 8, 0,
                                  true, cfg->carrier_title_id, cfg->carrier_size, cfg->carrier_display_version);
            ldnSetAdvertiseData(adv_data, sizeof(adv_data));
        }

        if (adv_updated_join && !atomic_load(&lcs_st.client_joined)) {
            adv_updated_join = false;
            adv_updated_xfer = false;
            BuildLcsAdvertiseData(adv_data, cfg->nickname, session_token,
                                  true, 1, 8, 0,
                                  true, cfg->carrier_title_id, cfg->carrier_size, cfg->carrier_display_version);
            ldnSetAdvertiseData(adv_data, sizeof(adv_data));
        }

        if (atomic_load(&lcs_st.trigger_sent) && !adv_updated_xfer) {
            adv_updated_xfer = true;
            BuildLcsAdvertiseData(adv_data, cfg->nickname, session_token,
                                  false, 2, 8, 2,
                                  true, cfg->carrier_title_id, cfg->carrier_size, cfg->carrier_display_version);
            ldnSetAdvertiseData(adv_data, sizeof(adv_data));
        }

        unsigned long long cur_b = atomic_load(&nim_st.bytes_streamed);
        unsigned long long tot_b = atomic_load(&nim_st.total_reported);
        if (cur_b != last_bytes && tot_b > 0 && (cur_b - last_bytes) >= (16 * 1024 * 1024)) {
            last_bytes = cur_b;
            LogMsg("Progress: %.1f / %.1f MB (%.1f%%)\n",
                   cur_b / (1024.0 * 1024.0), tot_b / (1024.0 * 1024.0),
                   (100.0 * (double)cur_b) / (double)tot_b);
        }

        svcSleepThread(50000000ULL);
    }

    LcsServerStop(&lcs_st);
    NimServerStop(&nim_st);

cleanup_ldn:
    if (net_created) ldnDestroyNetwork();
    if (ap_open) ldnCloseAccessPoint();
    ldnExit();
    LogMsg("LDN mode closed.\n");
}

static void RunLanExfatMode(const AppConfig *cfg,
                            const FirmwareCatalog *catalog,
                            const NsSystemDeliveryInfo *delivery_info,
                            PadState *pad) {
    LogMsg("\n" ANSI_CYAN "--- LAN exFAT / Firmware Server Mode (isolated Wi-Fi) ---" ANSI_RESET "\n");

    Result rc_nifm = nifmInitialize(NifmServiceType_User);
    if (R_FAILED(rc_nifm)) {
        LogMsg(ANSI_RED "nifmInitialize failed: rc=0x%x\n" ANSI_RESET, rc_nifm);
        return;
    }

    u32 my_ip_be = 0;
    Result rc = nifmGetCurrentIpAddress(&my_ip_be);
    if (R_FAILED(rc) || my_ip_be == 0) {
        LogMsg(ANSI_RED "No active Wi-Fi IP (nifmGetCurrentIpAddress rc=0x%x).\n" ANSI_RESET, rc);
        nifmExit();
        return;
    }

    u32 my_ip_host = ntohl(my_ip_be);
    LogMsg("Switch 1 local IP: " ANSI_GREEN "%u.%u.%u.%u" ANSI_RESET " (UDP/TCP %u, nim TCP %u)\n",
           (my_ip_host >> 24) & 0xffu, (my_ip_host >> 16) & 0xffu,
           (my_ip_host >> 8) & 0xffu, my_ip_host & 0xffu,
           LAN_CTRL_PORT, NIM_DELIVERY_PORT);

    NimServerState nim_st;
    if (!NimServerStart(&nim_st, catalog, cfg->dry_run_tcp_test, false)) {
        nifmExit();
        return;
    }

    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    int tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (udp_fd < 0 || tcp_fd < 0) {
        LogMsg(ANSI_RED "Socket creation error: errno=%d\n" ANSI_RESET, errno);
        if (udp_fd >= 0) close(udp_fd);
        if (tcp_fd >= 0) close(tcp_fd);
        NimServerStop(&nim_st);
        nifmExit();
        return;
    }

    int opt = 1;
    setsockopt(udp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    SetNonBlocking(udp_fd);
    SetNonBlocking(tcp_fd);

    struct sockaddr_in bind_addr = {0};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = htons(LAN_CTRL_PORT);

    if (bind(udp_fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0 ||
        bind(tcp_fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0 ||
        listen(tcp_fd, 4) < 0) {
        LogMsg(ANSI_RED "bind/listen error on port %u: errno=%d\n" ANSI_RESET, LAN_CTRL_PORT, errno);
        close(udp_fd);
        close(tcp_fd);
        NimServerStop(&nim_st);
        nifmExit();
        return;
    }

    LogMsg("Waiting for Switch 2 (nx2-exfat-installer [X]) on LAN... ([B/+] Stop -> Menu)\n");

    unsigned long long last_bytes = 0;
    unsigned int last_metas = 0;
    unsigned int last_contents = 0;

    while (appletMainLoop()) {
        padUpdate(pad);
        if (padGetButtonsDown(pad) & (HidNpadButton_B | HidNpadButton_Plus)) {
            LogMsg(ANSI_YELLOW "\nStopping LAN server...\n" ANSI_RESET);
            break;
        }

        char req_buf[64] = {0};
        struct sockaddr_in peer = {0};
        socklen_t peer_len = sizeof(peer);
        ssize_t n = recvfrom(udp_fd, req_buf, sizeof(req_buf) - 1, 0,
                             (struct sockaddr *)&peer, &peer_len);
        if (n >= (ssize_t)strlen(LAN_DISC_REQ) &&
            memcmp(req_buf, LAN_DISC_REQ, strlen(LAN_DISC_REQ)) == 0) {
            LanDiscReply reply = {0};
            memcpy(reply.magic, "NX2E", 4);
            reply.version = 1;
            reply.server_ip_be = my_ip_be;
            reply.info = *delivery_info;
            sendto(udp_fd, &reply, sizeof(reply), 0, (struct sockaddr *)&peer, peer_len);

            u32 pip = ntohl(peer.sin_addr.s_addr);
            LogMsg("lan: UDP discovery reply sent to %u.%u.%u.%u\n",
                   (pip >> 24) & 0xffu, (pip >> 16) & 0xffu, (pip >> 8) & 0xffu, pip & 0xffu);
        }

        struct sockaddr_in tcp_peer = {0};
        socklen_t tcp_len = sizeof(tcp_peer);
        int cli = accept(tcp_fd, (struct sockaddr *)&tcp_peer, &tcp_len);
        if (cli >= 0) {
            u32 cip = ntohl(tcp_peer.sin_addr.s_addr);
            LogMsg(ANSI_GREEN "lan: Switch 2 connected from %u.%u.%u.%u -> sending RDY0\n" ANSI_RESET,
                   (cip >> 24) & 0xffu, (cip >> 16) & 0xffu, (cip >> 8) & 0xffu, cip & 0xffu);

            LanReadyPacket rdy = {0};
            memcpy(rdy.magic, "RDY0", 4);
            rdy.info = *delivery_info;
            if (!SendAllFd(cli, &rdy, sizeof(rdy))) {
                LogMsg(ANSI_RED "lan: failed sending RDY0 packet\n" ANSI_RESET);
            }
            close(cli);
        }

        unsigned long long cur_b = atomic_load(&nim_st.bytes_streamed);
        unsigned long long tot_b = atomic_load(&nim_st.total_reported);
        unsigned int metas = atomic_load(&nim_st.meta_served);
        unsigned int contents = atomic_load(&nim_st.content_served);
        if (cur_b != last_bytes && tot_b > 0 &&
            (cur_b == tot_b || (cur_b - last_bytes) >= (1024 * 1024))) {
            last_bytes = cur_b;
            LogMsg("LAN Progress: %llu / %llu bytes (%.1f%%)\n",
                   cur_b, tot_b, (100.0 * (double)cur_b) / (double)tot_b);
        } else if (metas != last_metas || contents != last_contents) {
            last_metas = metas;
            last_contents = contents;
            LogMsg("LAN Activity: metas=%u files=%u bytes=%llu\n", metas, contents, cur_b);
        }

        svcSleepThread(50000000ULL);
    }

    close(udp_fd);
    close(tcp_fd);
    NimServerStop(&nim_st);
    nifmExit();
    LogMsg("LAN mode closed.\n");
}

int main(int argc, char *argv[]) {
    consoleInit(NULL);

    char app_dir[256];
    ResolveAppDir(argc, argv, app_dir, sizeof(app_dir));
    char log_path[320];
    snprintf(log_path, sizeof(log_path), "%.255s/nx2_local_updater.log", app_dir);
    LogOpen(log_path);

    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    AppConfig cfg;
    LoadConfig(&cfg, app_dir);
    PrintStartupBanner(&cfg);

    if (!SelectFirmwareDir(&cfg, &pad)) {
        WaitPlusToExit(&pad);
        LogClose();
        consoleExit(NULL);
        return 1;
    }

    AppletType atype = appletGetAppletType();
    const char *atype_name = "Other";
    switch (atype) {
        case AppletType_Application:       atype_name = "Application (Title Override)"; break;
        case AppletType_SystemApplication: atype_name = "SystemApplication"; break;
        case AppletType_LibraryApplet:     atype_name = "LibraryApplet (Album/Applet)"; break;
        case AppletType_SystemApplet:      atype_name = "SystemApplet"; break;
        case AppletType_OverlayApplet:     atype_name = "OverlayApplet"; break;
        default: break;
    }
    LogMsg("AppletType:   %d (%s)\n", (int)atype, atype_name);
    if (atype == AppletType_Application || atype == AppletType_SystemApplication) {
        LogMsg(ANSI_YELLOW "Note: Title Override mode detected. LDN mode [A] requires ALBUM (Applet Mode);\n" ANSI_RESET);
        LogMsg(ANSI_YELLOW "      LAN mode [X] works in either mode.\n" ANSI_RESET);
    }

    FirmwareCatalog catalog;
    CatalogInit(&catalog);
    if (!CatalogLoad(&catalog, cfg.fw_dir)) {
        LogMsg(ANSI_RED "Failed to load valid firmware catalog from %s.\n" ANSI_RESET, cfg.fw_dir);
        CatalogFree(&catalog);
        WaitPlusToExit(&pad);
        LogClose();
        consoleExit(NULL);
        return 1;
    }

    NsSystemDeliveryInfo delivery_info;
    if (!PrepareDeliveryInfo(&cfg, &catalog, &delivery_info)) {
        CatalogFree(&catalog);
        WaitPlusToExit(&pad);
        LogClose();
        consoleExit(NULL);
        return 1;
    }

    Result rc_sock = socketInitializeDefault();
    if (R_FAILED(rc_sock)) {
        LogMsg(ANSI_RED "socketInitializeDefault failed: 0x%x\n" ANSI_RESET, rc_sock);
        CatalogFree(&catalog);
        WaitPlusToExit(&pad);
        LogClose();
        consoleExit(NULL);
        return 1;
    }

    PrintMainMenu();

    while (appletMainLoop()) {
        padUpdate(&pad);
        u64 kDown = padGetButtonsDown(&pad);

        if (kDown & HidNpadButton_Plus) {
            break;
        } else if (kDown & HidNpadButton_A) {
            RunStockLdnMode(&cfg, &catalog, &delivery_info, &pad);
            PrintMainMenu();
        } else if (kDown & HidNpadButton_X) {
            RunLanExfatMode(&cfg, &catalog, &delivery_info, &pad);
            PrintMainMenu();
        }

        svcSleepThread(50000000ULL);
    }

    socketExit();
    CatalogFree(&catalog);
    LogClose();
    consoleExit(NULL);
    return 0;
}

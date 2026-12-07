#pragma once

#include <stdatomic.h>
#include <stdbool.h>
#include <switch.h>

#define LCS_CTRL_PORT 55555 /* 0xD903 */

typedef struct {
    u32 sender_ip_host;
    NsSystemDeliveryInfo delivery_info;
    char host_nickname[128];

    atomic_bool stop_requested;
    atomic_bool auto_start;
    atomic_bool trigger_now;
    atomic_bool client_joined;
    atomic_bool trigger_sent;
    atomic_bool client_done;
} LcsServerState;

/** Build the 256-byte LcsAdvertiseData buffer matching qlaunch FUN_00421668 / FUN_00421928. */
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
                           const char *carrier_display_version);

/** Start the TCP 55555 LcsHost lobby server thread. */
bool LcsServerStart(LcsServerState *st,
                    u32 sender_ip_host,
                    const NsSystemDeliveryInfo *delivery_info,
                    const char *host_nickname,
                    bool auto_start);

/** Trigger msg 0x10 SystemUpdate start if waiting in lobby. */
void LcsServerTriggerUpdate(LcsServerState *st);

/** Signal stop and join the LCS server thread. */
void LcsServerStop(LcsServerState *st);

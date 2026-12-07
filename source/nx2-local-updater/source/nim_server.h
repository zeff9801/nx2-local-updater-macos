#pragma once

#include "catalog.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <switch.h>

#define NIM_DELIVERY_PORT 55556

typedef struct {
    const FirmwareCatalog *catalog;
    bool dry_run_tcp_test;
    bool use_ldn_socket;
    atomic_bool stop_requested;
    atomic_bool client_connected;
    atomic_ullong bytes_streamed;
    atomic_ullong total_reported;
    atomic_uint meta_served;
    atomic_uint content_served;
} NimServerState;

/** Start the TCP 55556 Contents Delivery server thread (LDN or standard LAN socket). */
bool NimServerStart(NimServerState *st, const FirmwareCatalog *catalog, bool dry_run_tcp_test, bool use_ldn_socket);

/** Signal stop and join the server thread. */
void NimServerStop(NimServerState *st);

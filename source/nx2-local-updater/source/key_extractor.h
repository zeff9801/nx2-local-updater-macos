#pragma once

#include <stdbool.h>
#include <switch.h>

/**
 * Extract the 32-byte SystemDeliveryInfo HMAC-SHA256 key in RAM from Switch 1's
 * installed `ns` Program NCA using user-supplied prod.keys, and verify it
 * cryptographically via nsGetSystemDeliveryInfo().
 */
bool KeyExtractorGetHmacKey(u8 out_key[32], const char *app_dir);

/**
 * Extract the 16-byte qlaunch LCS LDN passphrase in RAM from Switch 1's
 * installed `qlaunch` Program NCA using user-supplied prod.keys.
 */
bool KeyExtractorGetLcsPassphrase(u8 out_passphrase[16], const char *app_dir);

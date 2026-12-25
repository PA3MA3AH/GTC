#pragma once
#include <stddef.h>
#include <stdint.h>

// Userspace WireGuard core (rust/gtcwg). IPv4 + TCP only.
typedef struct GtcTunnel GtcTunnel;

// preshared_key may be empty. Returns null on failure and fills `error`.
GtcTunnel* gtcwg_start(const char* private_key, const char* peer_public_key,
                       const char* preshared_key, const char* address,
                       const char* endpoint, char* error, size_t error_len);
// Returns a 127.0.0.1 port that forwards ONE connection to ip:port (0 on failure).
uint16_t gtcwg_open(const GtcTunnel* tunnel, const char* ip, uint16_t port);
int32_t gtcwg_handshake(const GtcTunnel* tunnel);
void gtcwg_stop(GtcTunnel* tunnel);

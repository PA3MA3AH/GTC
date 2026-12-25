#pragma once
#include <stddef.h>
#include <stdint.h>

// Userspace WireGuard core (rust/gtcwg). IPv4 TCP and UDP.
typedef struct GtcTunnel GtcTunnel;

// preshared_key may be empty. Returns null on failure and fills `error`.
GtcTunnel* gtcwg_start(const char* private_key, const char* peer_public_key,
                       const char* preshared_key, const char* address,
                       const char* endpoint, char* error, size_t error_len);
// Returns a 127.0.0.1 port that forwards ONE connection to ip:port (0 on failure).
uint16_t gtcwg_open(const GtcTunnel* tunnel, const char* ip, uint16_t port);

// One bound 127.0.0.1:client_port <-> one remote IPv4:port. Ports are host order.
// Returns the relay's 127.0.0.1 UDP port and writes a nonzero tunnel-local ID.
// Failure: returns 0 and clears *id. No handshake or peer reachability guarantee.
// idle_ms == 0 selects 60 seconds. UINT32_MAX disables expiry until close/stop.
// Traffic in either direction resets the timer when enabled.
// Up to 32 relays per tunnel; payload 0..1252 bytes. No fragmentation or retries.
// Oversize and overflow drop whole packets. Close before releasing the client port.
uint16_t gtcwg_udp_open(const GtcTunnel* tunnel, const char* ip, uint16_t port,
                        uint16_t client_port, uint32_t idle_ms, uint64_t* id);
// 1 if active / closed by this call; 0 if absent or expired. Reopen after expiry.
int32_t gtcwg_udp_active(const GtcTunnel* tunnel, uint64_t id);
int32_t gtcwg_udp_close(const GtcTunnel* tunnel, uint64_t id);

// Session totals across all UDP relays, including closed ones. Null tunnel: zeros.
// sent: queued into smoltcp; received: handed to the local UDP socket for delivery.
// dropped: relay-observed discards only, excluding invisible OS/stack/network loss.
// Each output is optional. Keep the tunnel alive throughout the call.
void gtcwg_udp_stats(const GtcTunnel* tunnel, uint64_t* sent, uint64_t* received, uint64_t* dropped);

int32_t gtcwg_handshake(const GtcTunnel* tunnel);
void gtcwg_stop(GtcTunnel* tunnel);

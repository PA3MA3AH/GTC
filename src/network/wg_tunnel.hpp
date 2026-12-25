#pragma once
#include <cstdint>
#include <memory>
#include "../core/wg_config.hpp"

struct GtcTunnel;

namespace gtc::network {

enum class SessionState { Direct, Blocked, Ready };
void startSession(const core::WireGuardConfig& config);
void stopSession();
SessionState sessionState();
uint16_t openStream(const char* ip, uint16_t port);
int testWireGuardHandshake();

struct UdpStats {
    uint64_t queued = 0;
    uint64_t delivered = 0;
    uint64_t dropped = 0;
};
UdpStats udpStats();

// One remote endpoint per bound loopback client. Destroy before releasing
// the client port. A relay must never keep a stopped game session alive.
class UdpRelay {
public:
    UdpRelay(const char* ip, uint16_t port, uint16_t clientPort, uint32_t idleMs = 0);
    ~UdpRelay();
    UdpRelay(const UdpRelay&) = delete;
    UdpRelay& operator=(const UdpRelay&) = delete;
    UdpRelay(UdpRelay&&) noexcept = default;

    // Zero after expiry, failed setup, or session replacement.
    [[nodiscard]] uint16_t loopbackPort() const;

private:
    std::weak_ptr<GtcTunnel> owner;
    uint64_t id = 0;
    uint16_t localPort = 0;
};

}

#include "wg_tunnel.hpp"
#include <atomic>
#include <memory>

extern "C" {
    #include "gtcwg.h"
}

namespace gtc::network {
namespace {
std::atomic<SessionState> state{SessionState::Direct};
std::atomic<std::shared_ptr<GtcTunnel>> session;
}

void startSession(const core::WireGuardConfig& cfg) {
    if (cfg.privateKey.empty() && cfg.peerPublicKey.empty() && cfg.endpoint.empty() &&
        cfg.address.empty() && cfg.presharedKey.empty()) return;

    state = SessionState::Blocked;
    if (!cfg.isValid() || cfg.address.empty()) return;
    auto* tunnel = gtcwg_start(cfg.privateKey.c_str(), cfg.peerPublicKey.c_str(),
        cfg.presharedKey.c_str(), cfg.address.c_str(), cfg.endpoint.c_str(), nullptr, 0);
    if (!tunnel) return;
    session.store(std::shared_ptr<GtcTunnel>(tunnel, gtcwg_stop));
    state = SessionState::Ready;
}

void stopSession() {
    state = SessionState::Blocked;
    session.store(nullptr);
}

SessionState sessionState() {
    return state.load();
}

uint16_t openStream(const char* ip, uint16_t port) {
    auto tunnel = session.load();
    return tunnel ? gtcwg_open(tunnel.get(), ip, port) : 0;
}

UdpRelay::UdpRelay(const char* ip, uint16_t port, uint16_t clientPort, uint32_t idleMs) {
    auto tunnel = session.load();
    if (!ip || !tunnel || sessionState() != SessionState::Ready) return;
    localPort = gtcwg_udp_open(tunnel.get(), ip, port, clientPort, idleMs, &id);
    if (localPort) owner = tunnel;
}

UdpRelay::~UdpRelay() {
    // IDs are local to the session that allocated them.
    if (auto tunnel = owner.lock()) gtcwg_udp_close(tunnel.get(), id);
}

uint16_t UdpRelay::loopbackPort() const {
    auto tunnel = owner.lock();
    if (!tunnel || sessionState() != SessionState::Ready || tunnel != session.load()) return 0;
    return gtcwg_udp_active(tunnel.get(), id) ? localPort : 0;
}

UdpStats udpStats() {
    auto tunnel = session.load();
    UdpStats stats;
    if (tunnel) gtcwg_udp_stats(tunnel.get(), &stats.queued, &stats.delivered, &stats.dropped);
    return stats;
}

int testWireGuardHandshake() {
    auto tunnel = session.load();
    return tunnel ? gtcwg_handshake(tunnel.get()) : -1;
}

}

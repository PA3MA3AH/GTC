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

int testWireGuardHandshake() {
    auto tunnel = session.load();
    return tunnel ? gtcwg_handshake(tunnel.get()) : -1;
}

}

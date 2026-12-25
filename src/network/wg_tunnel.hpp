#pragma once
#include <cstdint>
#include "../core/wg_config.hpp"

namespace gtc::network {

enum class SessionState { Direct, Blocked, Ready };
void startSession(const core::WireGuardConfig& config);
void stopSession();
SessionState sessionState();
uint16_t openStream(const char* ip, uint16_t port);
int testWireGuardHandshake();

}

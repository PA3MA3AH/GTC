#pragma once
#include <string>
#include "../core/wg_config.hpp"

namespace gtc::network {

// Asks api.ipify.org for our public IP through the in-mod tunnel.
// Blocking. Call from a background thread only.
std::string checkTunnelIp(const gtc::core::WireGuardConfig& cfg);

}

#pragma once
#include <string>

namespace gtc::network {

// Asks api.ipify.org for our public IP through the in-mod tunnel.
// Blocking. Call from a background thread only.
std::string checkTunnelIp();
// HTTP HEAD only. Reports the actual socket route and status without fetching audio.
std::string checkMusicCdn();

}

#pragma once
#include <cstdint>

namespace gtc::network {
    bool installHooks();
    void uninstallHooks();
    bool hooksReady();
    uint64_t redirectedCount();
    // Install after the TCP hooks and before loading a Globed connection.
    bool installGlobedUdp(const wchar_t* moduleName = L"dankmeme.globed2.dll");
    bool globedUdpReady();
    uint64_t udpRelayCount();
}

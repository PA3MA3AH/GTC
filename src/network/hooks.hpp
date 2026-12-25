#pragma once
#include <cstdint>

namespace gtc::network {
    bool installHooks();
    void uninstallHooks();
    bool hooksReady();
    uint64_t redirectedCount();
}

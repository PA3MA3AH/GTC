#pragma once
#include <string>
#include <deque>
#include <array>
#include <mutex>
#include "categories.hpp"

namespace gtc::core {

struct CategoryStatus {
    Protocol protocol = Protocol::WireGuard;
    uint64_t wireGuardCount = 0;
    uint64_t directCount = 0;
    std::string pingText = "...";
    bool checking = false;
};

class TrafficState {
public:
    static TrafficState& instance() {
        static TrafficState inst;
        return inst;
    }

    void pushLog(const std::string& line) {
        std::lock_guard lock(m_logMutex);
        m_log.push_back(line);
        if (m_log.size() > 200) m_log.pop_front();
    }

    std::deque<std::string> getLogSnapshot() {
        std::lock_guard lock(m_logMutex);
        return m_log;
    }

    CategoryStatus getStatus(TrafficCategory cat) {
        // Other and Shared always use WireGuard and have no configurable row.
        if (static_cast<size_t>(cat) >= m_status.size()) return {};
        std::lock_guard lock(m_statusMutex);
        return m_status[static_cast<size_t>(cat)];
    }

    void setProtocol(TrafficCategory cat, Protocol p) {
        if (static_cast<size_t>(cat) >= m_status.size()) return;
        std::lock_guard lock(m_statusMutex);
        m_status[static_cast<size_t>(cat)].protocol = p;
    }

    void setPingText(TrafficCategory cat, const std::string& text) {
        if (static_cast<size_t>(cat) >= m_status.size()) return;
        std::lock_guard lock(m_statusMutex);
        m_status[static_cast<size_t>(cat)].pingText = text;
    }

    void setChecking(TrafficCategory cat, bool v) {
        if (static_cast<size_t>(cat) >= m_status.size()) return;
        std::lock_guard lock(m_statusMutex);
        m_status[static_cast<size_t>(cat)].checking = v;
    }

    Protocol routeFor(TrafficCategory cat) {
        auto index = static_cast<size_t>(cat);
        if (index >= categories.size()) return Protocol::WireGuard;
        std::lock_guard lock(m_statusMutex);
        return m_status[index].protocol;
    }

    void countConnection(TrafficCategory cat, Protocol route) {
        auto index = static_cast<size_t>(cat);
        if (index >= categories.size()) return;
        std::lock_guard lock(m_statusMutex);
        auto& status = m_status[index];
        if (route == Protocol::Direct) ++status.directCount;
        else ++status.wireGuardCount;
    }

    static const char* protocolName(Protocol p) {
        return p == Protocol::WireGuard ? "WireGuard" : "Direct";
    }

    static Protocol nextProtocol(Protocol p) {
        return p == Protocol::WireGuard ? Protocol::Direct : Protocol::WireGuard;
    }

private:
    TrafficState() = default;
    std::mutex m_logMutex;
    std::mutex m_statusMutex;
    std::deque<std::string> m_log;
    std::array<CategoryStatus, categories.size()> m_status;
};

}

#pragma once
#include "../core/categories.hpp"
#include <chrono>
#include <mutex>
#include <unordered_map>

namespace gtc::network {

class DnsCache {
    using Category = core::TrafficCategory;
    using Clock = std::chrono::steady_clock;
    struct Observation {
        Clock::time_point http{}, https{}, other{};
        uint16_t otherPort = 0;

        bool active(Clock::time_point now) const {
            return http > now || https > now || other > now;
        }

        bool matches(uint16_t port, Clock::time_point now) const {
            if (port == 80) return http > now;
            if (port == 443) return https > now;
            return port == otherPort && other > now;
        }
    };
    // Keep independent expiry times so refreshing one name cannot prolong a conflict.
    using Entry = std::array<Observation, core::categories.size() + 1>;
    std::unordered_map<std::string, Entry> entries;
    std::mutex mutex;

public:
    void remember(const std::string& ip, uint16_t port, Category category,
                  Clock::time_point now = Clock::now()) {
        if (category == Category::Shared) return;
        std::lock_guard lock(mutex);
        if (entries.size() >= 2048 && !entries.contains(ip)) {
            std::erase_if(entries, [now](const auto& item) {
                for (auto& record : item.second) if (record.active(now)) return false;
                return true;
            });
            if (entries.size() >= 2048) return;
        }
        auto& record = entries[ip][static_cast<size_t>(category)];
        auto expiry = now + std::chrono::minutes(2);
        // A lookup without a service only identifies ordinary web traffic.
        if (!port || port == 80) record.http = expiry;
        if (!port || port == 443) record.https = expiry;
        if (port && port != 80 && port != 443) {
            record.otherPort = port;
            record.other = expiry;
        }
    }

    Category lookup(const std::string& ip, uint16_t port, Clock::time_point now = Clock::now()) {
        return lookupTcp(ip, port, false, now);
    }

    static bool isServerPort(uint16_t port) {
        return port && port != 53 && port != 80 && port != 443 && port != 853;
    }

    Category lookupTcp(const std::string& ip, uint16_t port, bool globedCaller,
                       Clock::time_point now = Clock::now()) {
        // Qunet can resolve numeric server endpoints outside Winsock DNS. Use
        // caller identity for this connection only, never as a cached IP rule.
        // Keep web requests and DNS on the usual domain-based policy.
        const bool server = globedCaller && isServerPort(port);
        auto fallback = server ? Category::GlobedOnline : Category::Other;
        std::lock_guard lock(mutex);
        auto entry = entries.find(ip);
        if (entry == entries.end()) return fallback;
        bool seen = false;
        Category result = fallback;
        for (size_t i = 0; i < entry->second.size(); ++i) {
            auto& record = entry->second[i];
            if (!record.active(now)) continue;
            if (seen || (server && static_cast<Category>(i) != Category::GlobedOnline))
                return Category::Shared;
            seen = true;
            if (record.matches(port, now)) result = static_cast<Category>(i);
        }
        return result;
    }
};

}

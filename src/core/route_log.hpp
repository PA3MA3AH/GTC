#pragma once
#include "categories.hpp"
#include <chrono>
#include <mutex>

namespace gtc::core {

// Only routing metadata goes to Geode. Keep addresses and request data out of the log.
class RouteLog {
public:
    using Sink = void (*)(const std::string&, bool);
    using Clock = std::chrono::steady_clock;

    static RouteLog& instance() {
        static RouteLog log;
        return log;
    }

    void setSink(Sink sink) {
        std::lock_guard lock(mutex);
        output = sink;
    }

    void write(TrafficCategory category, bool udp, bool warning, const std::string& message,
               Clock::time_point now = Clock::now()) {
        Sink sink;
        uint64_t repeats = 0;
        {
            std::lock_guard lock(mutex);
            if (!output) return;
            auto& last = entries[static_cast<size_t>(category)][udp][warning];
            if (message == last.message && now - last.time < std::chrono::seconds(5)) {
                ++last.repeats;
                return;
            }
            repeats = last.repeats;
            last = {message, now, 0};
            sink = output;
        }
        std::string line = std::string(udp ? "UDP " : "TCP ") + categoryLabel(category) + " | " + message;
        if (repeats) line += " | previous repeats suppressed: " + std::to_string(repeats);
        sink(line, warning);
    }

private:
    struct Entry {
        std::string message;
        Clock::time_point time{};
        uint64_t repeats = 0;
    };
    std::mutex mutex;
    Sink output = nullptr;
    Entry entries[static_cast<size_t>(TrafficCategory::Shared) + 1][2][2]{};
};

}

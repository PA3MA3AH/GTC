#include "../src/network/dns_cache.hpp"
#include "../src/network/http_status.hpp"
#include "../src/core/route_preferences.hpp"
#include "../src/core/route_log.hpp"
#include <cstdio>
#include <cstdlib>
#include <map>
#include <thread>

using namespace gtc::core;
using namespace std::chrono_literals;
using enum TrafficCategory;
using gtc::network::DnsCache;

namespace {
void check(bool ok, const char* expression, int line) {
    if (ok) return;
    std::fprintf(stderr, "Category test failed on line %d: %s\n", line, expression);
    std::exit(1);
}
#define CHECK(expr) check((expr), #expr, __LINE__)

struct CategoryCase {
    TrafficCategory category;
    const char* host;
    const char* directKey;
};

constexpr std::array cases{
    CategoryCase{GlobedOnline, "globed.dev", "direct-globed"},
    CategoryCase{GeodeModsUpdate, "API.Geode-SDK.org.", "direct-geode"},
    CategoryCase{GdMusicDownload, "audio.ngfiles.com", "direct-music"},
    CategoryCase{GdOnline, "www.boomlings.com", "direct-gd"},
};
static_assert(cases.size() == categories.size());

void testRouteLog() {
    static std::deque<std::string> lines;
    RouteLog log;
    log.setSink([](const std::string& line, bool warning) {
        lines.push_back((warning ? "WARN " : "INFO ") + line);
    });
    auto now = RouteLog::Clock::now();
    for (int i = 0; i < 8; ++i) log.write(GdOnline, false, false, "pending", now);
    log.write(GdOnline, false, true, "failed", now);
    log.write(GlobedOnline, true, false, "opened", now);
    log.write(GdOnline, false, false, "pending", now + 5s);
    CHECK(lines.size() == 4);
    CHECK(lines[0] == "INFO TCP GD | pending");
    CHECK(lines[1] == "WARN TCP GD | failed");
    CHECK(lines[2] == "INFO UDP Globed | opened");
    CHECK(lines[3].ends_with("previous repeats suppressed: 7"));
}

void testNames() {
    for (const auto& item : cases) {
        CHECK(classifyHost(item.host) == item.category);
        CHECK(categories[static_cast<size_t>(item.category)].directKey == std::string_view(item.directKey));
    }
    CHECK(classifyHost("central.globed.dev") == GlobedOnline);
    CHECK(classifyHost("www.newgrounds.com") == GdMusicDownload);
    CHECK(classifyHost("geometrydash.com") == GdOnline);
    CHECK(classifyHost("www.robtopgames.com") == GdOnline);
    for (const char* host : {"", "notglobed.dev", "api.geode-sdk.org.example", "api.ipify.org",
                             "wrongngfiles.com", "notboomlings.com", "192.0.2.1"}) {
        CHECK(classifyHost(host) == Other);
    }
}

void testIndependentChoices() {
    auto& state = TrafficState::instance();
    for (const auto& item : cases) {
        DnsCache cache;
        cache.remember("192.0.2.1", 443, classifyHost(item.host));
        auto cat = cache.lookup("192.0.2.1", 443);
        CHECK(cat == item.category);
        CHECK(state.routeFor(cat) == Protocol::WireGuard);
        state.setProtocol(cat, TrafficState::nextProtocol(state.routeFor(cat)));
        for (const auto& peer : cases) {
            auto expected = peer.category == cat ? Protocol::Direct : Protocol::WireGuard;
            CHECK(state.routeFor(peer.category) == expected);
        }
        state.setProtocol(cat, TrafficState::nextProtocol(state.routeFor(cat)));
        CHECK(state.routeFor(cat) == Protocol::WireGuard);
    }
}

struct FakeStore {
    std::map<std::string, bool> values;
    size_t writes = 0;

    template <class T>
    T getSavedValue(const char* key, T fallback) const {
        auto it = values.find(key);
        return it == values.end() ? fallback : it->second;
    }

    template <class T>
    void setSavedValue(const char* key, T value) {
        values[key] = value;
        ++writes;
    }
};

void testRoutePreferences() {
    auto& state = TrafficState::instance();
    FakeStore empty;
    for (const auto& item : cases) state.setProtocol(item.category, Protocol::Direct);
    loadRoutePreferences(empty);
    for (const auto& item : cases) CHECK(state.routeFor(item.category) == Protocol::WireGuard);
    for (auto cat : {Other, Shared}) {
        CHECK(!setRoutePreference(empty, cat, Protocol::Direct));
        CHECK(state.routeFor(cat) == Protocol::WireGuard);
    }
    CHECK(empty.writes == 0);

    for (unsigned mask = 0; mask < (1u << cases.size()); ++mask) {
        FakeStore store;
        for (size_t i = 0; i < cases.size(); ++i) {
            const auto& item = cases[i];
            bool direct = mask & (1u << i);
            auto route = direct ? Protocol::Direct : Protocol::WireGuard;
            CHECK(setRoutePreference(store, item.category, route));
            CHECK(state.routeFor(item.category) == route);
            CHECK(store.values.at(item.directKey) == direct);
            state.setProtocol(item.category, TrafficState::nextProtocol(route));
        }
        CHECK(store.values.size() == cases.size());
        loadRoutePreferences(store);
        for (size_t i = 0; i < cases.size(); ++i) {
            auto expected = (mask & (1u << i)) ? Protocol::Direct : Protocol::WireGuard;
            CHECK(state.routeFor(cases[i].category) == expected);
        }

        for (const auto& item : cases) {
            auto expected = store.values;
            auto next = TrafficState::nextProtocol(state.routeFor(item.category));
            expected[item.directKey] = next == Protocol::Direct;
            auto writes = store.writes;
            CHECK(setRoutePreference(store, item.category, next));
            CHECK(store.writes == writes + 1 && store.values == expected);
            for (const auto& peer : cases) {
                CHECK((state.routeFor(peer.category) == Protocol::Direct) == expected.at(peer.directKey));
            }
        }
    }
}

void testConflictsAndExpiry() {
    auto& state = TrafficState::instance();
    for (const auto& item : cases) state.setProtocol(item.category, Protocol::Direct);
    const auto now = std::chrono::steady_clock::now();
    const char* ip = "192.0.2.1";
    for (const auto& item : cases) {
        for (auto conflict : {GlobedOnline, GeodeModsUpdate, GdMusicDownload, GdOnline, Other}) {
            if (conflict == item.category) continue;
            DnsCache cache;
            CHECK(cache.lookup(ip, 443, now) == Other);
            cache.remember(ip, 0, item.category, now);
            CHECK(cache.lookup(ip, 80, now) == item.category);
            CHECK(cache.lookup(ip, 8443, now) == Other);
            cache.remember(ip, 443, conflict, now + 10s);
            CHECK(cache.lookup(ip, 443, now + 10s) == Shared);
            CHECK(state.routeFor(cache.lookup(ip, 443, now + 10s)) == Protocol::WireGuard);
            cache.remember(ip, 443, item.category, now + 60s);
            CHECK(cache.lookup(ip, 443, now + 129s) == Shared);
            CHECK(cache.lookup(ip, 443, now + 130s) == item.category);
            CHECK(state.routeFor(cache.lookup(ip, 443, now + 130s)) == Protocol::Direct);
            CHECK(cache.lookup(ip, 443, now + 180s) == Other);
            CHECK(state.routeFor(cache.lookup(ip, 443, now + 180s)) == Protocol::WireGuard);
        }
    }
    DnsCache cache;
    CHECK(cache.lookupTcp(ip, 5340, true, now) == GlobedOnline);
    CHECK(cache.lookupTcp(ip, 5340, false, now) == Other);
    for (auto port : {0, 53, 80, 443, 853}) CHECK(cache.lookupTcp(ip, port, true, now) == Other);
    cache.remember(ip, 443, classifyHost("audio.ngfiles.com"), now);
    CHECK(cache.lookupTcp(ip, 5340, true, now) == Shared);
    CHECK(cache.lookupTcp(ip, 443, true, now) == GdMusicDownload);
    CHECK(cache.lookupTcp(ip, 5340, true, now + 121s) == GlobedOnline);
    cache.remember(ip, 443, classifyHost("www.newgrounds.com"), now);
    CHECK(cache.lookup(ip, 443, now) == GdMusicDownload);
    cache.remember(ip, 8443, GlobedOnline, now);
    CHECK(cache.lookup(ip, 443, now) == Shared);
    CHECK(cache.lookup(ip, 8443, now) == Shared);
    CHECK(cache.lookupTcp(ip, 8443, true, now) == Shared);
    for (const auto& item : cases) state.setProtocol(item.category, Protocol::WireGuard);
}

void testConcurrentCounts() {
    auto& state = TrafficState::instance();
    for (auto cat : {Other, Shared}) {
        state.setProtocol(cat, Protocol::Direct);
        state.setPingText(cat, "unused");
        state.setChecking(cat, true);
        state.countConnection(cat, Protocol::WireGuard);
        state.countConnection(cat, Protocol::Direct);
        CHECK(state.routeFor(cat) == Protocol::WireGuard);
        const auto status = state.getStatus(cat);
        CHECK(status.protocol == Protocol::WireGuard);
        CHECK(!status.checking && status.pingText == CategoryStatus{}.pingText);
        CHECK(status.wireGuardCount == 0 && status.directCount == 0);
    }
    for (const auto& item : cases) {
        auto status = state.getStatus(item.category);
        CHECK(status.wireGuardCount == 0 && status.directCount == 0);
    }
    auto count = [&] {
        for (int i = 0; i < 1000; ++i) {
            for (const auto& item : cases) {
                state.countConnection(item.category, Protocol::WireGuard);
                if (i % 2 == 0) state.countConnection(item.category, Protocol::Direct);
            }
        }
    };
    std::jthread worker(count);
    count();
    worker.join();
    for (const auto& item : cases) {
        auto status = state.getStatus(item.category);
        CHECK(status.wireGuardCount == 2000 && status.directCount == 1000);
    }
}

void testConcurrentDns() {
    DnsCache cache;
    std::jthread writer([&] {
        for (int i = 0; i < 1000; ++i) cache.remember("2001:db8::1", 443, GdOnline);
    });
    for (int i = 0; i < 1000; ++i) {
        auto category = cache.lookup("2001:db8::1", 443);
        CHECK(category == Other || category == GdOnline);
    }
    writer.join();
    CHECK(cache.lookup("2001:db8::1", 443) == GdOnline);
}
}

int main() {
    CHECK(gtc::network::httpStatus("HTTP/1.1 200 OK\r\n") == 200);
    CHECK(gtc::network::httpStatus("HTTP/1.0 403 Forbidden\r\n") == 403);
    CHECK(gtc::network::httpStatus("HTTP/1.1 301 Moved\r\n") == 301);
    for (auto invalid : {"", "HTTP/1.1 2", "HTTP/1.1 2001", "HTTP/1.1 60x", "header: 200 OK"})
        CHECK(gtc::network::httpStatus(invalid) == 0);
    testRouteLog();
    testNames();
    testIndependentChoices();
    testRoutePreferences();
    testConflictsAndExpiry();
    testConcurrentCounts();
    testConcurrentDns();
    std::puts("Categories: four routes, 16 saved combinations, DNS conflicts, expiry and concurrent counts passed");
}

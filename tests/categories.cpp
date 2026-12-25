#include "../src/network/dns_cache.hpp"
#include "../src/core/traffic_state.hpp"
#include <cassert>
#include <thread>

using namespace gtc::core;
using namespace std::chrono_literals;
using enum TrafficCategory;

int main() {
    assert(classifyHost("API.Geode-SDK.org.") == GeodeModsUpdate);
    assert(classifyHost("www.boomlings.com") == GdOnline);
    assert(classifyHost("globed.dev") == GlobedOnline);
    assert(classifyHost("audio.ngfiles.com") == GdMusicDownload);
    assert(classifyHost("www.newgrounds.com") == GdMusicDownload);
    assert(classifyHost("notglobed.dev") == Other);
    assert(classifyHost("api.geode-sdk.org.example") == Other);
    assert(classifyHost("api.ipify.org") == Other);

    gtc::network::DnsCache cache;
    auto now = std::chrono::steady_clock::now();
    auto& state = TrafficState::instance();
    const char* ip = "192.0.2.1";
    assert(cache.lookup(ip, 443, now) == Other);
    cache.remember(ip, 0, GeodeModsUpdate, now);
    assert(cache.lookup(ip, 80, now) == GeodeModsUpdate);
    assert(cache.lookup(ip, 8443, now) == Other);
    auto route = [&](auto time) { return state.routeFor(cache.lookup(ip, 443, time)); };
    assert(route(now) == Protocol::WireGuard);
    state.setProtocol(GeodeModsUpdate, Protocol::Direct);
    assert(route(now) == Protocol::Direct);
    cache.remember(ip, 443, Other, now + 10s);
    assert(cache.lookup(ip, 443, now + 11s) == Shared);
    assert(route(now + 11s) == Protocol::WireGuard);
    cache.remember(ip, 443, GeodeModsUpdate, now + 60s);
    assert(route(now + 131s) == Protocol::Direct);
    assert(route(now + 180s) == Protocol::WireGuard);
    cache.remember(ip, 443, GdOnline, now + 90s);
    state.setProtocol(GdOnline, Protocol::Direct);
    assert(route(now + 100s) == Protocol::WireGuard);

    std::jthread writer([&] {
        for (int i = 0; i < 1000; ++i) cache.remember("2001:db8::1", 443, GdOnline);
    });
    for (int i = 0; i < 1000; ++i) {
        auto category = cache.lookup("2001:db8::1", 443);
        assert(category == Other || category == GdOnline);
    }
    writer.join();
    assert(cache.lookup("2001:db8::1", 443) == GdOnline);
}

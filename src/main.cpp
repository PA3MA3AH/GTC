#include <Geode/Geode.hpp>
#include "network/hooks.hpp"
#include "network/dns_routes.hpp"
#include "network/wg_tunnel.hpp"
#include "core/config_store.hpp"
#include <Geode/loader/GameEvent.hpp>
#include "network/wg_smoketest.hpp"
#include "core/route_preferences.hpp"
#include "core/route_log.hpp"

using namespace geode::prelude;

$on_mod(Loaded) {
    log::info("[GTC] loading...");

    using namespace gtc::core;
    RouteLog::instance().setSink([](const std::string& line, bool warning) {
        if (warning) log::warn("[GTC] {}", line);
        else log::info("[GTC] {}", line);
    });
    loadRoutePreferences(*Mod::get());

    gtc::network::startSession(loadWireGuardConfig());
    if (!gtc::network::installHooks()) {
        log::error("[GTC] Winsock hooks incomplete; some connections may bypass WireGuard");
    } else {
        if (!gtc::network::dnsHooksReady()) {
            log::warn("[GTC] DNS hooks unavailable; category bypass disabled");
        } else if (gtc::network::sessionState() != gtc::network::SessionState::Direct) {
            gtc::network::startDnsRefresh();
        }
        if (Mod::get()->getSettingValue<bool>("globed-udp") && !gtc::network::installGlobedUdp())
            log::error("[GTC] Globed UDP hooks unavailable; UDP remains direct");
    }
    gtc::network::runWireGuardSmokeTest();
    using namespace gtc::network;
    auto state = sessionState();
    log::info("[GTC] session={} | TCP hooks={} | DNS hooks={} | Globed UDP hooks={}",
        state == SessionState::Ready ? "WireGuard IPv4 ready" : state == SessionState::Blocked ? "WG blocked" : "Direct",
        hooksReady(), dnsHooksReady(), globedUdpReady());
}

$on_game(Exiting) {
    gtc::core::RouteLog::instance().setSink(nullptr);
    auto stats = gtc::network::udpStats();
    log::info("[GTC] Session end | TCP WG attempts={} | UDP queued={} delivered={} relay drops={}",
        gtc::network::redirectedCount(), stats.queued, stats.delivered, stats.dropped);
    gtc::network::stopSession();
    gtc::network::uninstallHooks();
}

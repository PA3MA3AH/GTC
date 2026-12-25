#include <Geode/Geode.hpp>
#include "network/hooks.hpp"
#include "network/dns_routes.hpp"
#include "network/wg_tunnel.hpp"
#include "core/config_store.hpp"
#include <Geode/loader/GameEvent.hpp>
#include "network/wg_smoketest.hpp"
#include "core/route_preferences.hpp"

using namespace geode::prelude;

$on_mod(Loaded) {
    log::info("[GTC] loading...");

    using namespace gtc::core;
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
}

$on_game(Exiting) {
    gtc::network::stopSession();
    gtc::network::uninstallHooks();
}

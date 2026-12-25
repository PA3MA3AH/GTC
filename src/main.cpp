#include <Geode/Geode.hpp>
#include "network/hooks.hpp"
#include "network/wg_tunnel.hpp"
#include "core/config_store.hpp"
#include <Geode/loader/GameEvent.hpp>
#include "network/wg_smoketest.hpp"
#include "core/traffic_state.hpp"

using namespace geode::prelude;

$on_mod(Loaded) {
    log::info("[GTC] loading...");

    using namespace gtc::core;
    auto protocol = Mod::get()->getSettingValue<int64_t>("default-protocol") == 1
        ? Protocol::VLESS : Protocol::WireGuard;
    for (int i = 0; i < static_cast<int>(TrafficCategory::Count); i++) {
        TrafficState::instance().setProtocol(static_cast<TrafficCategory>(i), protocol);
    }

    gtc::network::startSession(loadWireGuardConfig());
    if (!gtc::network::installHooks()) {
        log::error("[GTC] Winsock hooks incomplete; some connections may bypass WireGuard");
    }
    gtc::network::runWireGuardSmokeTest();
}

$on_game(Exiting) {
    gtc::network::stopSession();
    gtc::network::uninstallHooks();
}

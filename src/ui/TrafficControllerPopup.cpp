#include "TrafficControllerPopup.hpp"
#include "WireGuardConfigPopup.hpp"
#include "VlessConfigPopup.hpp"

#include "../core/ping.hpp"
#include "../network/dns_routes.hpp"
#include "../network/wg_tunnel.hpp"
#include "../network/hooks.hpp"
#include "../network/tunnel_check.hpp"

#include <atomic>
#include <thread>

using namespace gtc::core;

namespace {

std::atomic<bool> s_testRunning = false;

std::string routingStatus() {
    using namespace gtc::network;
    if (!hooksReady()) return "Hook error - traffic may bypass WG";
    if (sessionState() == SessionState::Direct) return "Direct - no WG config at launch";
    if (!dnsHooksReady()) return "DNS hook error - Direct disabled";
    if (sessionState() == SessionState::Blocked) return "WG blocked - check WG config";
    return fmt::format("WG: {} redirects | UDP direct", redirectedCount());
}

// "ip-mode" setting: 0 = IPv4, 1 = IPv6, 2 = both. Call on the main thread.
int addressFamily() {
    auto mode = Mod::get()->getSettingValue<int64_t>("ip-mode");
    return mode == 0 ? AF_INET : mode == 1 ? AF_INET6 : AF_UNSPEC;
}

}

TrafficControllerPopup* TrafficControllerPopup::create() {
    auto ret = new TrafficControllerPopup();
    if (ret->init()) {
        ret->autorelease();
        return ret;
    }
    delete ret;
    return nullptr;
}

bool TrafficControllerPopup::init() {
    if (!Popup::init(420.f, 320.f)) {
        return false;
    }

    this->setTitle("Traffic Controller");

    auto size = m_size;

    m_statusLabel = CCLabelBMFont::create("", "chatFont.fnt");
    m_statusLabel->setPosition({ size.width / 2.f - 35.f, size.height - 45.f });
    m_statusLabel->setScale(0.6f);
    m_mainLayer->addChild(m_statusLabel);

    m_buttonMenu = CCMenu::create();
    m_buttonMenu->setPosition({ 0.f, 0.f });
    m_mainLayer->addChild(m_buttonMenu);

    float rowY = size.height - 79.f;
    float rowStep = 34.f;

    for (size_t i = 0; i < categories.size(); i++) {
        auto cat = static_cast<TrafficCategory>(i);
        auto status = TrafficState::instance().getStatus(cat);

        auto nameLabel = CCLabelBMFont::create(
            categories[i].name,
            "goldFont.fnt"
        );
        nameLabel->setAnchorPoint({ 0.f, 0.5f });
        nameLabel->setPosition({ 20.f, rowY });
        nameLabel->setScale(0.5f);
        m_mainLayer->addChild(nameLabel);

        auto sprite = ButtonSprite::create(
            TrafficState::protocolName(status.protocol),
            "goldFont.fnt",
            "GJ_button_04.png",
            0.6f
        );

        auto button = CCMenuItemSpriteExtra::create(
            sprite,
            this,
            menu_selector(TrafficControllerPopup::onCycleProtocol)
        );

        button->setTag(i);
        button->setPosition({ 218.f, rowY });
        m_buttonMenu->addChild(button);

        auto pingLabel = CCLabelBMFont::create(
            status.pingText.c_str(),
            "chatFont.fnt"
        );
        pingLabel->setAnchorPoint({ 1.f, 0.5f });
        pingLabel->setPosition({ size.width - 20.f, rowY });
        pingLabel->setScale(0.5f);
        m_mainLayer->addChild(pingLabel);

        m_rows[i].protocolButton = button;
        m_rows[i].protocolSprite = sprite;
        m_rows[i].pingLabel = pingLabel;

        rowY -= rowStep;
    }

    m_logLabel = CCLabelBMFont::create("", "chatFont.fnt");
    m_logLabel->setAnchorPoint({ 0.f, 1.f });
    m_logLabel->setPosition({ 20.f, rowY - 10.f });
    m_logLabel->setScale(0.4f);
    m_mainLayer->addChild(m_logLabel);

    this->schedule(
        schedule_selector(TrafficControllerPopup::onRefresh),
        1.0f
    );

    this->onRefresh(0.f);

    auto configMenu = CCMenu::create();
    configMenu->setPosition({ 0.f, 0.f });
    m_mainLayer->addChild(configMenu);

    auto wgSprite = ButtonSprite::create(
        "WG Config",
        "goldFont.fnt",
        "GJ_button_04.png",
        0.5f
    );

    auto wgButton = CCMenuItemSpriteExtra::create(
        wgSprite,
        this,
        menu_selector(TrafficControllerPopup::onOpenWgConfig)
    );

    wgButton->setPosition({ 80.f, 20.f });
    configMenu->addChild(wgButton);

    auto vlessSprite = ButtonSprite::create(
        "VLESS Config",
        "goldFont.fnt",
        "GJ_button_04.png",
        0.5f
    );

    auto vlessButton = CCMenuItemSpriteExtra::create(
        vlessSprite,
        this,
        menu_selector(TrafficControllerPopup::onOpenVlessConfig)
    );

    vlessButton->setPosition({ 210.f, 20.f });
    configMenu->addChild(vlessButton);

    auto testSprite = ButtonSprite::create(
        "Test Handshake",
        "goldFont.fnt",
        "GJ_button_04.png",
        0.5f
    );

    auto testButton = CCMenuItemSpriteExtra::create(
        testSprite,
        this,
        menu_selector(TrafficControllerPopup::onTestHandshake)
    );

    testButton->setPosition({ 350.f, 20.f });
    configMenu->addChild(testButton);

    auto ipSprite = ButtonSprite::create("Tunnel IP", "goldFont.fnt", "GJ_button_04.png", 0.5f);
    ipSprite->setScale(0.8f);
    auto ipButton = CCMenuItemSpriteExtra::create(
        ipSprite, this, menu_selector(TrafficControllerPopup::onTunnelIp));
    ipButton->setPosition({ size.width - 55.f, size.height - 45.f });
    configMenu->addChild(ipButton);

    return true;
}

void TrafficControllerPopup::onCycleProtocol(CCObject* sender) {
    auto button = static_cast<CCMenuItemSpriteExtra*>(sender);
    auto cat = static_cast<TrafficCategory>(button->getTag());

    auto current = TrafficState::instance().getStatus(cat).protocol;
    auto next = TrafficState::nextProtocol(current);

    TrafficState::instance().setProtocol(cat, next);
    Mod::get()->setSavedValue<bool>(categories[button->getTag()].directKey, next == Protocol::Direct);
    TrafficState::instance().pushLog(fmt::format("[{}] New TCP connections: {}",
        categoryLabel(cat), TrafficState::protocolName(next)));
    updateRow(cat);
}

void TrafficControllerPopup::updateRow(TrafficCategory cat) {
    int i = static_cast<int>(cat);
    auto status = TrafficState::instance().getStatus(cat);

    using namespace gtc::network;
    bool noConfig = sessionState() == SessionState::Direct;
    bool canChoose = !noConfig && hooksReady() && dnsHooksReady();
    auto mode = noConfig ? Protocol::Direct : canChoose ? status.protocol : Protocol::WireGuard;
    auto& row = m_rows[i];
    row.protocolButton->setEnabled(canChoose);
    row.protocolSprite->setString(TrafficState::protocolName(mode));
    auto text = noConfig ? status.pingText : fmt::format("WG: {}  Direct: {}", status.wireGuardCount, status.directCount);
    row.pingLabel->setString(text.c_str());
}

void TrafficControllerPopup::spawnPingCheck(TrafficCategory cat) {
    if (TrafficState::instance().getStatus(cat).checking) {
        return;
    }

    TrafficState::instance().setChecking(cat, true);

    int family = addressFamily();

    std::thread([cat, family]() {
        std::string text;

        switch (cat) {
            case TrafficCategory::GeodeModsUpdate: {
                int ms = measureTcpPingMs(
                    "api.geode-sdk.org",
                    443,
                    family
                );

                text = ms >= 0
                    ? fmt::format("{} ms", ms)
                    : "N/A";

                break;
            }

            case TrafficCategory::GdMusicDownload: {
                int ngMs = measureTcpPingMs(
                    "www.newgrounds.com",
                    443,
                    family
                );

                int audioMs = measureTcpPingMs(
                    "audio.ngfiles.com",
                    443,
                    family
                );

                text = fmt::format(
                    "NG:{} Audio:{}",
                    ngMs >= 0
                        ? std::to_string(ngMs) + "ms"
                        : "N/A",

                    audioMs >= 0
                        ? std::to_string(audioMs) + "ms"
                        : "N/A"
                );

                break;
            }

            case TrafficCategory::GlobedOnline: {
                int ms = measureTcpPingMs(
                    "138.201.21.106",
                    443,
                    family
                );

                text = ms >= 0
                    ? fmt::format("{} ms", ms)
                    : "N/A (UDP relay)";

                break;
            }

            case TrafficCategory::GdOnline: {
                int ms = measureTcpPingMs("www.boomlings.com", 443, family);
                text = ms >= 0 ? fmt::format("{} ms", ms) : "N/A";
                break;
            }

            default:
                break;
        }

        TrafficState::instance().setPingText(cat, text);
        TrafficState::instance().setChecking(cat, false);
    }).detach();
}

void TrafficControllerPopup::updateLog() {
    auto snapshot = TrafficState::instance().getLogSnapshot();

    std::string text;
    int count = 0;

    for (
        auto it = snapshot.rbegin();
        it != snapshot.rend() && count < 6;
        ++it, ++count
    ) {
        text = *it + "\n" + text;
    }

    m_logLabel->setString(text.c_str());
}

void TrafficControllerPopup::onRefresh(float dt) {
    m_statusLabel->setString(routingStatus().c_str());
    for (size_t i = 0; i < categories.size(); i++) {
        auto cat = static_cast<TrafficCategory>(i);
        if (gtc::network::sessionState() == gtc::network::SessionState::Direct) {
            spawnPingCheck(cat);
        }
        updateRow(cat);
    }

    updateLog();
}

void TrafficControllerPopup::onOpenWgConfig(CCObject*) {
    WireGuardConfigPopup::create()->show();
}

void TrafficControllerPopup::onOpenVlessConfig(CCObject*) {
    VlessConfigPopup::create()->show();
}

void TrafficControllerPopup::onTestHandshake(CCObject*) {
    if (gtc::network::sessionState() != gtc::network::SessionState::Ready) {
        TrafficState::instance().pushLog("[WG Test] Check WG Config and restart");
        return;
    }

    if (s_testRunning.exchange(true)) {
        TrafficState::instance().pushLog("[WG Test] Already running");
        return;
    }

    TrafficState::instance().pushLog("[WG Test] Starting handshake test...");

    std::thread([]() {
        auto rtt = gtc::network::testWireGuardHandshake();
        TrafficState::instance().pushLog(rtt >= 0
            ? fmt::format("[WG Test] SUCCESS - rtt: {}ms", rtt)
            : "[WG Test] FAILED - no valid response, check endpoint and PSK");
        s_testRunning = false;
    }).detach();
}

void TrafficControllerPopup::onTunnelIp(CCObject*) {
    if (gtc::network::sessionState() != gtc::network::SessionState::Ready) {
        TrafficState::instance().pushLog("[Tunnel] Check WG Config and restart");
        return;
    }
    if (s_testRunning.exchange(true)) {
        TrafficState::instance().pushLog("[Tunnel] Another test is running");
        return;
    }

    TrafficState::instance().pushLog("[Tunnel] Requesting public IP...");
    std::thread([]() {
        TrafficState::instance().pushLog("[Tunnel] " + gtc::network::checkTunnelIp());
        s_testRunning = false;
    }).detach();
}

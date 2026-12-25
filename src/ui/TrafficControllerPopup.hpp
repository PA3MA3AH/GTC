#pragma once
#include <Geode/Geode.hpp>
#include <Geode/ui/Popup.hpp>
#include "../core/traffic_state.hpp"

using namespace geode::prelude;

class TrafficControllerPopup : public geode::Popup {
public:
    static TrafficControllerPopup* create();

protected:
    bool init();
    void onRefresh(float dt);
    void onCycleProtocol(CCObject* sender);
    void updateRow(gtc::core::TrafficCategory cat);
    void updateLog();
    void spawnPingCheck(gtc::core::TrafficCategory cat);
    void onOpenWgConfig(CCObject*);
    void onOpenVlessConfig(CCObject*);
    void onTestHandshake(CCObject*);
    void onTunnelIp(CCObject*);
    void onMusicCdn(CCObject*);
    void runHttpCheck(bool music);

private:
    CCLabelBMFont* m_statusLabel = nullptr;
    CCLabelBMFont* m_udpLabel = nullptr;

    struct RowUI {
        CCMenuItemSpriteExtra* protocolButton = nullptr;
        ButtonSprite* protocolSprite = nullptr;
        CCLabelBMFont* pingLabel = nullptr;
    };
    std::array<RowUI, gtc::core::categories.size()> m_rows{};

    CCLabelBMFont* m_logLabel = nullptr;
    CCMenu* m_buttonMenu = nullptr;
};

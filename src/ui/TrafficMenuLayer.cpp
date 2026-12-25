#include <Geode/Geode.hpp>
#include <Geode/modify/MenuLayer.hpp>
#include "TrafficControllerPopup.hpp"
#include <algorithm>

using namespace geode::prelude;

class $modify(TrafficMenuLayer, MenuLayer) {
    bool init() {
        if (!MenuLayer::init()) {
            return false;
        }

        auto iconPath = (Mod::get()->getResourcesDir() / "GTClogo-uhd.png").string();
        auto sprite = CCSprite::create(iconPath.c_str());

        if (!sprite) {
            log::warn("[GTC] Failed to load GTClogo-uhd.png from resources dir, falling back to default icon");
            sprite = CCSprite::createWithSpriteFrameName("GJ_likeBtn_001.png");
        } else {
            auto contentSize = sprite->getContentSize();
            log::info("[GTC] Loaded icon raw content size: {}x{}", contentSize.width, contentSize.height);

            constexpr float targetSize = 45.f;
            float scale = targetSize / std::max(contentSize.width, contentSize.height);
            sprite->setScale(scale);
        }

        auto button = CCMenuItemSpriteExtra::create(
            sprite,
            this,
            menu_selector(TrafficMenuLayer::onTrafficController)
        );
        button->setID("traffic-controller-button"_spr);

        auto menu = this->getChildByID("bottom-menu");
        if (menu) {
            menu->addChild(button);
            menu->updateLayout();
        }

        log::info("[GTC] TrafficMenuLayer button added");
        return true;
    }

    void onTrafficController(CCObject*) {
        TrafficControllerPopup::create()->show();
    }
};

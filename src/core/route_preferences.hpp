#pragma once
#include "traffic_state.hpp"

namespace gtc::core {

template <class Store>
void loadRoutePreferences(Store& store) {
    for (size_t i = 0; i < categories.size(); ++i) {
        bool direct = store.template getSavedValue<bool>(categories[i].directKey, false);
        TrafficState::instance().setProtocol(static_cast<TrafficCategory>(i),
            direct ? Protocol::Direct : Protocol::WireGuard);
    }
}

template <class Store>
bool setRoutePreference(Store& store, TrafficCategory cat, Protocol protocol) {
    auto index = static_cast<size_t>(cat);
    if (index >= categories.size()) return false;
    TrafficState::instance().setProtocol(cat, protocol);
    store.template setSavedValue<bool>(categories[index].directKey, protocol == Protocol::Direct);
    return true;
}

}

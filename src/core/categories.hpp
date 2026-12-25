#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace gtc::core {

enum class TrafficCategory { GlobedOnline, GeodeModsUpdate, GdMusicDownload, GdOnline, Other, Shared };
enum class Protocol { WireGuard, Direct };

struct CategoryInfo {
    const char* name;
    const char* shortName;
    const char* directKey;
};

inline constexpr std::array categories{
    CategoryInfo{"Globed Online", "Globed", "direct-globed"},
    CategoryInfo{"Geode Mods Update", "Geode", "direct-geode"},
    CategoryInfo{"GD Music Download", "Music", "direct-music"},
    CategoryInfo{"GD Online", "GD", "direct-gd"},
};

inline const char* categoryLabel(TrafficCategory category) {
    if (category == TrafficCategory::Shared) return "Shared";
    if (category == TrafficCategory::Other) return "Other";
    return categories[static_cast<size_t>(category)].shortName;
}

inline TrafficCategory classifyHost(std::string host) {
    if (host.ends_with('.')) host.pop_back();
    for (char& c : host) {
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    }
    auto matches = [&](std::string_view domain) {
        if (!host.ends_with(domain)) return false;
        return host.size() == domain.size() || host[host.size() - domain.size() - 1] == '.';
    };
    if (matches("globed.dev")) return TrafficCategory::GlobedOnline;
    if (matches("geode-sdk.org")) return TrafficCategory::GeodeModsUpdate;
    if (matches("newgrounds.com") || matches("ngfiles.com")) return TrafficCategory::GdMusicDownload;
    if (matches("boomlings.com") || matches("geometrydash.com") || matches("robtopgames.com"))
        return TrafficCategory::GdOnline;
    return TrafficCategory::Other;
}

}

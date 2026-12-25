#pragma once
#include <charconv>
#include <string_view>

namespace gtc::network {
inline int httpStatus(std::string_view response) {
    if (!response.starts_with("HTTP/1.1 ") && !response.starts_with("HTTP/1.0 ")) return 0;
    if (response.size() < 13 || (response[12] != ' ' && response[12] != '\r')) return 0;
    int code = 0;
    const auto end = response.data() + 12;
    auto result = std::from_chars(response.data() + 9, end, code);
    if (result.ec != std::errc{} || result.ptr != end || code < 100 || code > 599) return 0;
    return code;
}
}

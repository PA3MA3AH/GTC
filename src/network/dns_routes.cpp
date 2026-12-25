#include "dns_routes.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <MinHook.h>
#include <atomic>
#include <condition_variable>
#include <thread>

namespace gtc::network {
namespace {
decltype(&getaddrinfo) originalLookup;
decltype(&GetAddrInfoW) originalWideLookup;
using LegacyLookup = hostent* (WSAAPI*)(const char*);
LegacyLookup originalLegacyLookup;
std::atomic<bool> installed{false};
std::jthread refresh;

void rememberAddress(core::TrafficCategory category, const sockaddr* address, size_t length) {
    if (!address) return;
    char ip[INET6_ADDRSTRLEN]{};
    uint16_t port;
    if (address->sa_family == AF_INET && length >= sizeof(sockaddr_in)) {
        auto* v4 = reinterpret_cast<const sockaddr_in*>(address);
        if (!inet_ntop(AF_INET, &v4->sin_addr, ip, sizeof(ip))) return;
        port = ntohs(v4->sin_port);
    } else if (address->sa_family == AF_INET6 && length >= sizeof(sockaddr_in6)) {
        auto* v6 = reinterpret_cast<const sockaddr_in6*>(address);
        if (IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)) {
            if (!inet_ntop(AF_INET, v6->sin6_addr.s6_addr + 12, ip, sizeof(ip))) return;
        } else if (!inet_ntop(AF_INET6, &v6->sin6_addr, ip, sizeof(ip))) return;
        port = ntohs(v6->sin6_port);
    } else return;
    dnsCache().remember(ip, port, category);
}

template<class Info>
void rememberResults(const std::string& host, const Info* list) {
    auto category = core::classifyHost(host);
    for (auto* item = list; item; item = item->ai_next) {
        if (item->ai_socktype != 0 && item->ai_socktype != SOCK_STREAM) continue;
        rememberAddress(category, item->ai_addr, item->ai_addrlen);
    }
}

int WSAAPI lookup(const char* host, const char* service, const addrinfo* hints, addrinfo** results) {
    int status = originalLookup(host, service, hints, results);
    int error = WSAGetLastError();
    if (!status && host && results) rememberResults(host, *results);
    WSASetLastError(error);
    return status;
}

int WSAAPI wideLookup(const wchar_t* host, const wchar_t* service, const ADDRINFOW* hints, ADDRINFOW** results) {
    int status = originalWideLookup(host, service, hints, results);
    int error = WSAGetLastError();
    if (!status && host && results) {
        std::string name;
        for (auto* p = host; *p; ++p) name += *p <= 127 ? static_cast<char>(*p) : '?';
        rememberResults(name, *results);
    }
    WSASetLastError(error);
    return status;
}

hostent* WSAAPI legacyLookup(const char* host) {
    auto* result = originalLegacyLookup(host);
    int error = WSAGetLastError();
    if (host && result && result->h_addrtype == AF_INET && result->h_length == 4) {
        auto category = core::classifyHost(host);
        for (auto** p = result->h_addr_list; p && *p; ++p) {
            char ip[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, *p, ip, sizeof(ip))) dnsCache().remember(ip, 0, category);
        }
    }
    WSASetLastError(error);
    return result;
}

template<class Fn>
bool install(const char* symbol, Fn callback, Fn& original) {
    auto target = reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), symbol));
    return target && MH_CreateHook(target, reinterpret_cast<void*>(callback),
        reinterpret_cast<void**>(&original)) == MH_OK && MH_EnableHook(target) == MH_OK;
}

void refreshNames(std::stop_token stop) {
    // Some Geode requests use c-ares and skip the system resolver entirely.
    constexpr const char* hosts[] = {"api.geode-sdk.org", "www.boomlings.com", "audio.ngfiles.com",
                                     "www.newgrounds.com", "globed.dev"};
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    std::mutex mutex;
    std::condition_variable_any wake;
    std::unique_lock lock(mutex);
    while (!stop.stop_requested()) {
        for (auto* host : hosts) {
            if (stop.stop_requested()) return;
            addrinfo* results = nullptr;
            if (!getaddrinfo(host, nullptr, &hints, &results)) freeaddrinfo(results);
        }
        wake.wait_for(lock, stop, std::chrono::seconds(60), [] { return false; });
    }
}
}

DnsCache& dnsCache() {
    static DnsCache cache;
    return cache;
}

bool installDnsHooks() {
    installed = install("getaddrinfo", &lookup, originalLookup) &&
        install("GetAddrInfoW", &wideLookup, originalWideLookup) &&
        install("gethostbyname", &legacyLookup, originalLegacyLookup);
    return installed;
}

bool dnsHooksReady() { return installed; }

void startDnsRefresh() {
    if (installed) refresh = std::jthread(refreshNames);
}

void stopDnsRefresh() {
    installed = false;
    if (refresh.joinable()) {
        refresh.request_stop();
        refresh.join();
    }
}
}

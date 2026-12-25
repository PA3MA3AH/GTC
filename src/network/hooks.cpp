#include "hooks.hpp"
#include "dns_routes.hpp"
#include "wg_tunnel.hpp"
#include "udp_routes.hpp"
#include "../core/traffic_state.hpp"
#include "../core/route_log.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <MinHook.h>
#include <atomic>
#include <cstring>
#include <intrin.h>

namespace gtc::network {
namespace {
decltype(&connect) originalConnect;
decltype(&WSAConnect) originalWSAConnect;
LPFN_CONNECTEX originalEx[2]{};
std::atomic<bool> ready{false};
std::atomic<uint64_t> redirects{0};
bool initialized = false;

bool localIPv4(const IN_ADDR& address) {
    const auto* b = reinterpret_cast<const uint8_t*>(&address);
    return b[0] == 0 || b[0] == 127 || b[0] == 10 ||
        (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
        (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) ||
        (b[0] >= 224 && b[0] < 240) || address.s_addr == INADDR_BROADCAST;
}

bool localIPv6(const IN6_ADDR& ip) {
    return IN6_IS_ADDR_LOOPBACK(&ip) || IN6_IS_ADDR_UNSPECIFIED(&ip) ||
        IN6_IS_ADDR_LINKLOCAL(&ip) || IN6_IS_ADDR_MULTICAST(&ip) || (ip.s6_addr[0] & 0xfe) == 0xfc;
}

struct Destination {
    const sockaddr* address;
    int length;
    const void* caller;
    bool allowUdp = true;
    sockaddr_storage relay{};
    UdpConnect udp{};
    core::TrafficCategory category = core::TrafficCategory::Other;
    std::string details{};
    bool viaRelay = false;

    int blocked(const char* reason) {
        core::RouteLog::instance().write(category, false, true, details + " | blocked: " + reason);
        return WSAENETUNREACH;
    }

    void recordResult(bool accepted) const {
        if (details.empty()) return;
        const int error = WSAGetLastError();
        const bool pending = !accepted && (error == WSAEWOULDBLOCK || error == WSA_IO_PENDING ||
                                          error == WSAEINPROGRESS || error == WSAEALREADY);
        std::string result = viaRelay ? "local relay" : "direct socket";
        if (accepted) result += " connected";
        else result += std::string(pending ? " pending" : " failed") + " (WSA " + std::to_string(error) + ")";
        core::RouteLog::instance().write(category, false, !accepted && !pending, details + " | " + result);
        WSASetLastError(error);
    }

    void useLoopback(bool mapped, uint16_t port) {
        if (mapped) {
            auto* v6 = reinterpret_cast<sockaddr_in6*>(&relay);
            v6->sin6_family = AF_INET6;
            v6->sin6_port = htons(port);
            auto* bytes = v6->sin6_addr.s6_addr;
            bytes[10] = bytes[11] = 0xff;
            bytes[12] = 127;
            bytes[15] = 1;
            length = sizeof(*v6);
        } else {
            auto* v4 = reinterpret_cast<sockaddr_in*>(&relay);
            v4->sin_family = AF_INET;
            v4->sin_port = htons(port);
            v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            length = sizeof(*v4);
        }
        address = reinterpret_cast<const sockaddr*>(&relay);
    }
};

int routeExternal(Destination& dst, const char* api, const char* ip, uint16_t port,
                  bool ipv6, bool dualStack) {
    using namespace core;
    auto& traffic = TrafficState::instance();
    const bool globed = DnsCache::isServerPort(port) && isGlobedCaller(dst.caller);
    auto category = dnsHooksReady() ? dnsCache().lookupTcp(ip, port, globed) : TrafficCategory::Other;
    auto mode = traffic.routeFor(category);
    dst.category = category;
    dst.viaRelay = mode == Protocol::WireGuard;
    const char* reason = !dnsHooksReady() ? "DNS hooks unavailable" :
        category == TrafficCategory::Shared ? "shared destination" :
        category == TrafficCategory::Other ? "no DNS match" : globed ? "Globed DLL" : "DNS match";
    dst.details = std::string(TrafficState::protocolName(mode)) + " | " + reason + " | " + api +
        (ipv6 ? " IPv6:" : dualStack ? " IPv4-mapped:" : " IPv4:") + std::to_string(port);
    if (mode == Protocol::WireGuard) {
        if (ipv6) return dst.blocked("native IPv6 unsupported");
        if (sessionState() != SessionState::Ready || !ready) return dst.blocked("routing unavailable");
        auto localPort = openStream(ip, port);
        if (!localPort) return dst.blocked("relay open failed");
        dst.useLoopback(dualStack, localPort);
        ++redirects;
    }
    traffic.countConnection(category, mode);
    const char* label = mode == Protocol::Direct ? "Direct" : "WG";
    traffic.pushLog(std::string("[") + label + " " + categoryLabel(category) + " " + api + "] " + ip + ":" + std::to_string(port));
    return 0;
}

int route(SOCKET socket, Destination& dst, const char* api) {
    const auto state = sessionState();
    if (state == SessionState::Direct || !dst.address || dst.length < 2) return 0;
    const auto family = dst.address->sa_family;
    if (family != AF_INET && family != AF_INET6 && family != AF_UNSPEC) return 0;

    WSAPROTOCOL_INFOW protocol{};
    int size = sizeof(protocol);
    if (getsockopt(socket, SOL_SOCKET, SO_PROTOCOL_INFOW, reinterpret_cast<char*>(&protocol), &size))
        return WSAGetLastError();
    if (protocol.iSocketType == SOCK_DGRAM && protocol.iProtocol == IPPROTO_UDP && dst.allowUdp) {
        return dst.udp.prepare(socket, dst.caller, dst.address, dst.length, dst.relay);
    }
    if (family == AF_UNSPEC || protocol.iSocketType != SOCK_STREAM || protocol.iProtocol != IPPROTO_TCP) return 0;

    char text[INET6_ADDRSTRLEN]{};
    IN_ADDR ip{};
    uint16_t port;
    if (family == AF_INET6) {
        if (dst.length < static_cast<int>(sizeof(sockaddr_in6))) return WSAEFAULT;
        auto* v6 = reinterpret_cast<const sockaddr_in6*>(dst.address);
        if (localIPv6(v6->sin6_addr)) return 0;
        port = ntohs(v6->sin6_port);
        if (!IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)) {
            if (!inet_ntop(AF_INET6, &v6->sin6_addr, text, sizeof(text))) return WSAEADDRNOTAVAIL;
            return routeExternal(dst, api, text, port, true, false);
        }
        std::memcpy(&ip, v6->sin6_addr.s6_addr + 12, sizeof(ip));
    } else {
        if (dst.length < static_cast<int>(sizeof(sockaddr_in))) return WSAEFAULT;
        auto* v4 = reinterpret_cast<const sockaddr_in*>(dst.address);
        ip = v4->sin_addr;
        port = ntohs(v4->sin_port);
    }
    if (localIPv4(ip)) return 0;
    if (!port) return WSAEADDRNOTAVAIL;
    if (!inet_ntop(AF_INET, &ip, text, sizeof(text))) return WSAEADDRNOTAVAIL;
    return routeExternal(dst, api, text, port, false, protocol.iAddressFamily == AF_INET6);
}

bool prepare(SOCKET socket, Destination& dst, const char* api) {
    int saved = WSAGetLastError();
    int error = route(socket, dst, api);
    WSASetLastError(error ? error : saved);
    return !error;
}

// Keep the caller's socket, async mode, completion events and Winsock return value.
int WSAAPI hookedConnect(SOCKET s, const sockaddr* name, int length) {
    Destination dst{name, length, _ReturnAddress()};
    if (!prepare(s, dst, "connect")) return SOCKET_ERROR;
    auto result = originalConnect(s, dst.address, dst.length);
    dst.recordResult(result == 0);
    return dst.udp.finish(s, result);
}

int WSAAPI hookedWSAConnect(SOCKET s, const sockaddr* name, int length,
        LPWSABUF caller, LPWSABUF callee, LPQOS sqos, LPQOS gqos) {
    Destination dst{name, length, _ReturnAddress()};
    if (!prepare(s, dst, "WSAConnect")) return SOCKET_ERROR;
    auto result = originalWSAConnect(s, dst.address, dst.length, caller, callee, sqos, gqos);
    dst.recordResult(result == 0);
    return dst.udp.finish(s, result);
}

template<int Provider>
BOOL PASCAL hookedConnectEx(SOCKET s, const sockaddr* name, int length, PVOID data,
        DWORD bytes, LPDWORD sent, LPOVERLAPPED overlapped) {
    Destination dst{name, length, _ReturnAddress(), false};
    if (!prepare(s, dst, "ConnectEx")) return FALSE;
    auto result = originalEx[Provider](s, dst.address, dst.length, data, bytes, sent, overlapped);
    dst.recordResult(result != FALSE);
    return result;
}

LPFN_CONNECTEX findConnectEx(int family) {
    SOCKET probe = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (probe == INVALID_SOCKET) return nullptr;
    GUID id = WSAID_CONNECTEX;
    LPFN_CONNECTEX function = nullptr;
    DWORD bytes = 0;
    int result = WSAIoctl(probe, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id),
        &function, sizeof(function), &bytes, nullptr, nullptr);
    closesocket(probe);
    return result == 0 ? function : nullptr;
}

template<class Function>
bool attach(Function target, Function replacement, Function& original) {
    auto address = reinterpret_cast<void*>(target);
    return address && MH_CreateHook(address, reinterpret_cast<void*>(replacement),
        reinterpret_cast<void**>(&original)) == MH_OK && MH_EnableHook(address) == MH_OK;
}
}

bool installHooks() {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) return false;
    if (MH_Initialize() != MH_OK) {
        WSACleanup();
        return false;
    }
    initialized = true;
    auto ws = GetModuleHandleW(L"ws2_32.dll");
    auto tcp = reinterpret_cast<decltype(&connect)>(GetProcAddress(ws, "connect"));
    auto wsa = reinterpret_cast<decltype(&WSAConnect)>(GetProcAddress(ws, "WSAConnect"));
    auto v4 = findConnectEx(AF_INET);
    auto v6 = findConnectEx(AF_INET6);
    bool success = attach(tcp, &hookedConnect, originalConnect);
    success &= attach(wsa, &hookedWSAConnect, originalWSAConnect);
    success &= attach(v4, &hookedConnectEx<0>, originalEx[0]);
    if (v6 != v4) success &= attach(v6, &hookedConnectEx<1>, originalEx[1]);
    ready = success;
    if (success) installDnsHooks();
    return success;
}

void uninstallHooks() {
    if (!initialized) return;
    stopDnsRefresh();
    stopGlobedUdp();
    ready = false;
    MH_Uninitialize();
    WSACleanup();
    initialized = false;
}

bool hooksReady() { return ready; }
uint64_t redirectedCount() { return redirects; }
}

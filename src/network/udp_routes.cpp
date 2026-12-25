#include "udp_routes.hpp"
#include "dns_routes.hpp"
#include "hooks.hpp"
#include "wg_tunnel.hpp"
#include "../core/traffic_state.hpp"
#include "../core/route_log.hpp"
#include <ws2tcpip.h>
#include <intrin.h>
#include <MinHook.h>
#include <atomic>
#include <cstring>
#include <list>
#include <mutex>

namespace gtc::network {
struct UdpFlow {
    SOCKET socket;
    sockaddr_storage peer{};
    bool connected;
    UdpRelay relay;
    uint16_t localPort;

    UdpFlow(SOCKET s, const sockaddr* address, const char* ip, uint16_t port,
            uint16_t clientPort, bool connected)
      : socket(s), connected(connected),
        relay(ip, port, clientPort, connected ? UINT32_MAX : 0),
        localPort(relay.loopbackPort()) {
        std::memcpy(&peer, address, address->sa_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6));
    }
};

namespace {
using Flow = std::shared_ptr<UdpFlow>;
std::mutex routesMutex;
std::list<Flow> routes;
std::atomic<bool> enabled{false};
std::atomic<uint64_t> opened{0};
const wchar_t* clientModule = nullptr;
decltype(&sendto) originalSendTo;
decltype(&recvfrom) originalRecvFrom;
decltype(&getpeername) originalPeerName;
decltype(&closesocket) originalClose;

// A Rust relay can itself close a Winsock socket. Never call it or run a
// relay destructor while holding routesMutex.
void forget(SOCKET s, const Flow& only = {}) {
    std::list<Flow> retired;
    std::lock_guard lock(routesMutex);
    for (auto it = routes.begin(); it != routes.end();) {
        auto item = it++;
        if ((*item)->socket == s && (!only || *item == only))
            retired.splice(retired.end(), routes, item);
    }
}

void remember(const Flow& flow) {
    {
        std::lock_guard lock(routesMutex);
        routes.push_back(flow);
        ++opened;
    }
    const auto& peer = flow->peer;
    const bool mapped = peer.ss_family == AF_INET6;
    auto port = mapped ? reinterpret_cast<const sockaddr_in6&>(peer).sin6_port
                       : reinterpret_cast<const sockaddr_in&>(peer).sin_port;
    std::string detail = flow->connected ? "WireGuard | connected socket" : "WireGuard | sendto";
    detail += mapped ? " IPv4-mapped:" : " IPv4:";
    core::RouteLog::instance().write(core::TrafficCategory::GlobedOnline, true, false,
        detail + std::to_string(ntohs(port)) + " | relay opened");
}

void logRouteError(const char* api, int error) {
    std::string reason = error == WSAENETUNREACH ? "IPv6 or relay unavailable" : "socket setup failed";
    core::RouteLog::instance().write(core::TrafficCategory::GlobedOnline, true, true,
        std::string("WireGuard | ") + api + " blocked: " + reason + " (WSA " + std::to_string(error) + ")");
}

bool samePeer(const sockaddr_storage& a, const sockaddr* b) {
    if (a.ss_family != b->sa_family) return false;
    if (a.ss_family == AF_INET) {
        auto& x = reinterpret_cast<const sockaddr_in&>(a);
        auto& y = *reinterpret_cast<const sockaddr_in*>(b);
        return x.sin_port == y.sin_port && x.sin_addr.s_addr == y.sin_addr.s_addr;
    }
    auto& x = reinterpret_cast<const sockaddr_in6&>(a);
    auto& y = *reinterpret_cast<const sockaddr_in6*>(b);
    return x.sin6_port == y.sin6_port && IN6_ARE_ADDR_EQUAL(&x.sin6_addr, &y.sin6_addr);
}

Flow cached(SOCKET s, const sockaddr* address) {
    std::list<Flow> snapshot;
    {
        std::lock_guard lock(routesMutex);
        snapshot = routes;
    }
    Flow match;
    for (auto& f : snapshot) {
        if (f->connected) continue;
        if (!f->relay.loopbackPort()) forget(f->socket, f);
        else if (f->socket == s && samePeer(f->peer, address)) match = f;
    }
    return match;
}

bool local(const IN_ADDR& address) {
    auto b = reinterpret_cast<const unsigned char*>(&address);
    return b[0] == 0 || b[0] == 127 || b[0] == 10 || b[0] >= 224 ||
           (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
           (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
}

int makeRoute(SOCKET s, const sockaddr* address, int length, bool connected,
              Flow& flow, sockaddr_storage& loopback) {
    using namespace core;
    if (!address || length < 2 || sessionState() == SessionState::Direct) return 0;
    // Both protocols share one category button. When DNS hooks are unavailable
    // that button is locked to WireGuard, regardless of the saved preference.
    if (dnsHooksReady() &&
        TrafficState::instance().routeFor(TrafficCategory::GlobedOnline) == Protocol::Direct) return 0;
    IN_ADDR ip{};
    uint16_t port;
    const bool mapped = address->sa_family == AF_INET6;
    if (mapped) {
        if (length < sizeof(sockaddr_in6)) return WSAEFAULT;
        auto& v6 = *reinterpret_cast<const sockaddr_in6*>(address);
        port = ntohs(v6.sin6_port);
        if (port == 53 || IN6_IS_ADDR_LOOPBACK(&v6.sin6_addr) || IN6_IS_ADDR_LINKLOCAL(&v6.sin6_addr) ||
            IN6_IS_ADDR_MULTICAST(&v6.sin6_addr) || IN6_IS_ADDR_UNSPECIFIED(&v6.sin6_addr) ||
            (v6.sin6_addr.s6_addr[0] & 0xfe) == 0xfc) return 0;
        if (!IN6_IS_ADDR_V4MAPPED(&v6.sin6_addr)) return WSAENETUNREACH;
        std::memcpy(&ip, v6.sin6_addr.s6_addr + 12, 4);
    } else if (address->sa_family == AF_INET) {
        if (length < sizeof(sockaddr_in)) return WSAEFAULT;
        auto& v4 = *reinterpret_cast<const sockaddr_in*>(address);
        ip = v4.sin_addr;
        port = ntohs(v4.sin_port);
    } else return 0;
    if (local(ip) || port == 53) return 0;
    if (!port) return WSAEADDRNOTAVAIL;
    if (sessionState() != SessionState::Ready) return WSAENETUNREACH;
    if (!connected) flow = cached(s, address);
    if (!flow) {
        // Qunet binds its UDP sockets before connect/sendto. A concrete
        // non-loopback source cannot communicate with the loopback relay.
        sockaddr_storage bound{};
        int size = sizeof(bound);
        if (getsockname(s, reinterpret_cast<sockaddr*>(&bound), &size)) return WSAGetLastError();
        uint16_t source;
        if (bound.ss_family == AF_INET) {
            auto& a = reinterpret_cast<sockaddr_in&>(bound);
            if (a.sin_addr.s_addr && a.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) return WSAEADDRNOTAVAIL;
            source = ntohs(a.sin_port);
        } else if (bound.ss_family == AF_INET6) {
            auto& a = reinterpret_cast<sockaddr_in6&>(bound);
            if (!IN6_IS_ADDR_UNSPECIFIED(&a.sin6_addr) && !IN6_IS_ADDR_V4MAPPED(&a.sin6_addr))
                return WSAEADDRNOTAVAIL;
            source = ntohs(a.sin6_port);
        } else return WSAEAFNOSUPPORT;
        if (!source) return WSAEINVAL;
        char text[INET_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET, &ip, text, sizeof(text))) return WSAEADDRNOTAVAIL;
        flow = std::make_shared<UdpFlow>(s, address, text, port, source, connected);
        if (!flow->localPort) return WSAENETUNREACH;
        if (!connected) remember(flow);
    }
    if (mapped) {
        auto& dest = reinterpret_cast<sockaddr_in6&>(loopback);
        dest.sin6_family = AF_INET6;
        dest.sin6_port = htons(flow->localPort);
        auto* b = dest.sin6_addr.s6_addr;
        b[10] = b[11] = 0xff;
        b[12] = 127;
        b[15] = 1;
    } else {
        auto& dest = reinterpret_cast<sockaddr_in&>(loopback);
        dest.sin_family = AF_INET;
        dest.sin_port = htons(flow->localPort);
        dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    return 0;
}

void restorePeer(SOCKET s, sockaddr* address, int length) {
    if (!address || length < 2 || !enabled.load()) return;
    uint16_t port;
    size_t bytes;
    if (address->sa_family == AF_INET && length >= sizeof(sockaddr_in)) {
        auto& a = *reinterpret_cast<sockaddr_in*>(address);
        if (a.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) return;
        port = ntohs(a.sin_port);
        bytes = sizeof(a);
    } else if (address->sa_family == AF_INET6 && length >= sizeof(sockaddr_in6)) {
        auto& a = *reinterpret_cast<sockaddr_in6*>(address);
        if (!IN6_IS_ADDR_V4MAPPED(&a.sin6_addr)) return;
        IN_ADDR ip;
        std::memcpy(&ip, a.sin6_addr.s6_addr + 12, 4);
        if (ip.s_addr != htonl(INADDR_LOOPBACK)) return;
        port = ntohs(a.sin6_port);
        bytes = sizeof(a);
    } else return;
    std::lock_guard lock(routesMutex);
    for (auto& f : routes) {
        if (f->socket == s && f->localPort == port && f->peer.ss_family == address->sa_family) {
            std::memcpy(address, &f->peer, bytes);
            return;
        }
    }
}

int WSAAPI sendTo(SOCKET s, const char* buf, int size, int flags, const sockaddr* to, int length) {
    const int saved = WSAGetLastError();
    sockaddr_storage loopback{};
    Flow flow;
    if (to && enabled.load() && isGlobedCaller(_ReturnAddress())) {
        int type = 0, len = sizeof(type);
        if (!getsockopt(s, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &len) && type == SOCK_DGRAM) {
            int error = makeRoute(s, to, length, false, flow, loopback);
            if (error) {
                logRouteError("sendto", error);
                WSASetLastError(error);
                return SOCKET_ERROR;
            }
            if (flow) {
                to = reinterpret_cast<sockaddr*>(&loopback);
                length = to->sa_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
            }
        }
    }
    WSASetLastError(saved);
    return originalSendTo(s, buf, size, flags, to, length);
}

int WSAAPI recvFrom(SOCKET s, char* buf, int size, int flags, sockaddr* from, int* length) {
    int result = originalRecvFrom(s, buf, size, flags, from, length);
    int saved = WSAGetLastError();
    if (from && length && (result >= 0 || saved == WSAEMSGSIZE)) restorePeer(s, from, *length);
    WSASetLastError(saved);
    return result;
}

int WSAAPI peerName(SOCKET s, sockaddr* name, int* length) {
    int result = originalPeerName(s, name, length);
    int saved = WSAGetLastError();
    if (!result && name && length) restorePeer(s, name, *length);
    WSASetLastError(saved);
    return result;
}

int WSAAPI closeSocket(SOCKET s) {
    int saved = WSAGetLastError();
    if (enabled.load()) forget(s);
    WSASetLastError(saved);
    return originalClose(s);
}

template<class Fn>
bool attach(const char* name, Fn hook, Fn& original) {
    auto address = reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), name));
    return address && MH_CreateHook(address, reinterpret_cast<void*>(hook),
        reinterpret_cast<void**>(&original)) == MH_OK && MH_EnableHook(address) == MH_OK;
}
}

// Globed links Qunet statically. Identify its calls independently of whether
// the optional UDP hooks are enabled. The test client overrides the DLL name.
bool isGlobedCaller(const void* caller) {
    if (!caller) return false;
    HMODULE source = nullptr;
    constexpr DWORD flags = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
    return GetModuleHandleExA(flags, static_cast<const char*>(caller), &source) &&
           source == GetModuleHandleW(enabled.load() ? clientModule : L"dankmeme.globed2.dll");
}

int UdpConnect::prepare(SOCKET s, const void* caller, const sockaddr*& address, int& length,
                        sockaddr_storage& storage) {
    if (!enabled.load() || !isGlobedCaller(caller)) return 0;
    replace = true;
    int error = makeRoute(s, address, length, true, flow, storage);
    if (error) logRouteError("connect", error);
    if (!error && flow) {
        address = reinterpret_cast<sockaddr*>(&storage);
        length = address->sa_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    }
    return error;
}

int UdpConnect::finish(SOCKET s, int result) {
    if (!replace) return result;
    int saved = WSAGetLastError();
    if (result == 0 || saved == WSAEWOULDBLOCK) {
        forget(s);
        if (flow) remember(flow);
    }
    flow.reset();
    WSASetLastError(saved);
    return result;
}

bool installGlobedUdp(const wchar_t* moduleName) {
    if (!hooksReady() || enabled.load()) return false;
    clientModule = moduleName;
    enabled = attach("closesocket", &closeSocket, originalClose) &&
              attach("getpeername", &peerName, originalPeerName) &&
              attach("recvfrom", &recvFrom, originalRecvFrom) &&
              attach("sendto", &sendTo, originalSendTo);
    return enabled.load();
}

void stopGlobedUdp() {
    enabled = false;
    std::list<Flow> retired;
    std::lock_guard lock(routesMutex);
    retired.swap(routes);
}

bool globedUdpReady() { return enabled.load(); }
uint64_t udpRelayCount() { return opened.load(); }
}

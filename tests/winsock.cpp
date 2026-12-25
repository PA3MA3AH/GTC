#include "../src/network/hooks.hpp"
#include "../src/network/wg_tunnel.hpp"
#include "../src/network/dns_routes.hpp"
#include "../src/core/traffic_state.hpp"
#include "../src/core/route_log.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>

using namespace gtc::network;
using namespace gtc::core;
using enum TrafficCategory;

namespace {
SessionState state = SessionState::Ready;
uint16_t relayPort = 0;
SOCKET listener;
const char* expectedTarget = "192.0.2.1";
std::string diagnostic;

void check(bool ok, int line) {
    if (ok) return;
    std::fprintf(stderr, "Winsock test failed on line %d (WSA %d)\n", line, WSAGetLastError());
    std::exit(1);
}
#define CHECK(expr) check((expr), __LINE__)

struct Counts {
    uint64_t redirects = redirectedCount();
    std::array<uint64_t, categories.size()> wg{}, direct{};

    Counts() {
        for (size_t i = 0; i < categories.size(); ++i) {
            auto row = TrafficState::instance().getStatus(static_cast<TrafficCategory>(i));
            wg[i] = row.wireGuardCount;
            direct[i] = row.directCount;
        }
    }
    bool operator==(const Counts&) const = default;
};

void checkAttempt(Counts before, TrafficCategory category, Protocol mode) {
    if (mode == Protocol::WireGuard) ++before.redirects;
    if (category != Other && category != Shared) {
        auto& counters = mode == Protocol::WireGuard ? before.wg : before.direct;
        ++counters[static_cast<size_t>(category)];
    }
    CHECK(Counts{} == before);
    auto log = TrafficState::instance().getLogSnapshot();
    auto prefix = std::string(mode == Protocol::WireGuard ? "[WG " : "[Direct ") + categoryLabel(category) + " ";
    CHECK(!log.empty() && log.back().starts_with(prefix));
}

sockaddr_in address(const char* ip, uint16_t port) {
    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_port = htons(port);
    CHECK(inet_pton(AF_INET, ip, &target.sin_addr) == 1);
    return target;
}

void checkPeer(SOCKET client) {
    sockaddr_in peer{};
    int length = sizeof(peer);
    SOCKET accepted = accept(listener, reinterpret_cast<sockaddr*>(&peer), &length);
    CHECK(accepted != INVALID_SOCKET);
    CHECK(peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    closesocket(accepted);
    closesocket(client);
}

void testLocalAndUdp() {
    Counts before;
    auto local = address("127.0.0.1", relayPort);
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(client, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0);
    checkPeer(client);
    auto endpoint = address("192.0.2.1", 8443);
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(connect(udp, reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint)) == 0);
    closesocket(udp);
    CHECK(Counts{} == before);
}

void testNonblocking(TrafficCategory category) {
    Counts before;
    auto target = address(expectedTarget, 443);
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    u_long mode = 1;
    CHECK(ioctlsocket(client, FIONBIO, &mode) == 0);
    int result = connect(client, reinterpret_cast<sockaddr*>(&target), sizeof(target));
    CHECK(result == 0 || WSAGetLastError() == WSAEWOULDBLOCK);
    if (before.redirects == 0) {
        CHECK(diagnostic.find(result == 0 ? "local relay connected" : "local relay pending") != std::string::npos);
    }
    fd_set writes{};
    FD_SET(client, &writes);
    timeval timeout{2, 0};
    CHECK(select(0, nullptr, &writes, nullptr, &timeout) == 1);
    CHECK(target.sin_port == htons(443));
    checkPeer(client);
    checkAttempt(before, category, Protocol::WireGuard);
}

void testDualStack() {
    Counts before;
    SOCKET client = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    DWORD only = 0;
    CHECK(setsockopt(client, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&only), sizeof(only)) == 0);
    sockaddr_in6 target{};
    target.sin6_family = AF_INET6;
    target.sin6_port = htons(443);
    auto* dst = reinterpret_cast<sockaddr*>(&target);
    CHECK(inet_pton(AF_INET6, "2001:db8::1", &target.sin6_addr) == 1);
    CHECK(connect(client, dst, sizeof(target)) == SOCKET_ERROR && WSAGetLastError() == WSAENETUNREACH);
    CHECK(diagnostic.ends_with("blocked: native IPv6 unsupported"));
    CHECK(Counts{} == before);
    CHECK(inet_pton(AF_INET6, "::ffff:192.0.2.1", &target.sin6_addr) == 1);
    CHECK(WSAConnect(client, dst, sizeof(target), nullptr, nullptr, nullptr, nullptr) == 0);
    checkPeer(client);
    checkAttempt(before, Other, Protocol::WireGuard);
}

LPFN_CONNECTEX connectExFor(SOCKET client) {
    GUID id = WSAID_CONNECTEX;
    LPFN_CONNECTEX fn = nullptr;
    DWORD bytes = 0;
    CHECK(WSAIoctl(client, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id),
        &fn, sizeof(fn), &bytes, nullptr, nullptr) == 0);
    return fn;
}

void testConnectEx() {
    Counts before;
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    auto any = address("0.0.0.0", 0);
    CHECK(bind(client, reinterpret_cast<sockaddr*>(&any), sizeof(any)) == 0);
    auto fn = connectExFor(client);
    DWORD bytes = 0;
    auto target = address("192.0.2.1", 443);
    OVERLAPPED event{};
    event.hEvent = WSACreateEvent();
    char payload = 'X';
    BOOL ok = fn(client, reinterpret_cast<sockaddr*>(&target), sizeof(target), &payload, 1, &bytes, &event);
    CHECK(ok || WSAGetLastError() == WSA_IO_PENDING);
    CHECK(WaitForSingleObject(event.hEvent, 3000) == WAIT_OBJECT_0);
    DWORD flags = 0;
    CHECK(WSAGetOverlappedResult(client, &event, &bytes, FALSE, &flags) && bytes == 1);
    SOCKET accepted = accept(listener, nullptr, nullptr);
    char received = 0;
    CHECK(recv(accepted, &received, 1, 0) == 1 && received == payload);
    closesocket(accepted);
    WSACloseEvent(event.hEvent);
    closesocket(client);
    checkAttempt(before, Other, Protocol::WireGuard);
}

void testBlocked() {
    Counts before;
    auto target = address(expectedTarget, 443);
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    auto savedPort = relayPort;
    relayPort = 0;
    for (auto mode : {SessionState::Ready, SessionState::Blocked}) {
        state = mode;
        CHECK(connect(client, reinterpret_cast<sockaddr*>(&target), sizeof(target)) == SOCKET_ERROR);
        CHECK(WSAGetLastError() == WSAENETUNREACH);
        CHECK(diagnostic.ends_with(mode == SessionState::Ready ? "relay open failed" : "routing unavailable"));
        CHECK(Counts{} == before);
    }
    state = SessionState::Ready;
    relayPort = savedPort;
    closesocket(client);
}

void testRejectedAttempt(TrafficCategory category, Protocol mode) {
    Counts before;
    auto target = address(expectedTarget, 443);
    // Winsock rejects unbound ConnectEx after routing, before any packet is sent.
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    auto fn = connectExFor(client);
    DWORD bytes = 0;
    OVERLAPPED event{};
    CHECK(!fn(client, reinterpret_cast<sockaddr*>(&target), sizeof(target), nullptr, 0, &bytes, &event));
    CHECK(WSAGetLastError() == WSAEINVAL);
    CHECK(diagnostic.find("ConnectEx IPv4:443") != std::string::npos);
    CHECK(diagnostic.find("failed (WSA 10022)") != std::string::npos);
    closesocket(client);
    checkAttempt(before, category, mode);
}

void testDirectRoundTrips() {
    constexpr auto ip = "192.0.2.1";
    auto target = address(ip, 0);
    auto* addr = reinterpret_cast<sockaddr*>(&target);
    SOCKET server = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(server != INVALID_SOCKET);
    if (bind(server, addr, sizeof(target)) == SOCKET_ERROR) {
        std::printf("SKIP TCP Direct round trips: cannot bind local TEST-NET-1 %s (WSA %d)\n",
                    ip, WSAGetLastError());
        closesocket(server);
        return;
    }
    int length = sizeof(target);
    CHECK(getsockname(server, addr, &length) == 0);
    const auto port = ntohs(target.sin_port);
    CHECK(port != 0 && target.sin_addr.s_addr == address(ip, 0).sin_addr.s_addr);
    CHECK(listen(server, 1) == 0);

    auto& traffic = TrafficState::instance();
    for (size_t i = 0; i < categories.size(); ++i) {
        auto cat = static_cast<TrafficCategory>(i);
        dnsCache().remember(ip, port, cat);
        CHECK(dnsCache().lookup(ip, port) == cat);
        traffic.setProtocol(cat, Protocol::Direct);
        Counts before;
        SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(client != INVALID_SOCKET);
        CHECK(connect(client, addr, sizeof(target)) == 0);
        sockaddr_in peer{};
        length = sizeof(peer);
        CHECK(getpeername(client, reinterpret_cast<sockaddr*>(&peer), &length) == 0);
        CHECK(peer.sin_addr.s_addr == target.sin_addr.s_addr && peer.sin_port == target.sin_port);
        SOCKET accepted = accept(server, nullptr, nullptr);
        CHECK(accepted != INVALID_SOCKET);
        const char request = static_cast<char>('A' + i);
        const char reply = static_cast<char>('a' + i);
        char received = 0;
        CHECK(send(client, &request, 1, 0) == 1);
        CHECK(recv(accepted, &received, 1, 0) == 1 && received == request);
        CHECK(send(accepted, &reply, 1, 0) == 1);
        CHECK(recv(client, &received, 1, 0) == 1 && received == reply);
        closesocket(accepted);
        closesocket(client);
        checkAttempt(before, cat, Protocol::Direct);
        traffic.setProtocol(cat, Protocol::WireGuard);
        // Expire this observation before reusing the IP, or the cache reports Shared.
        dnsCache().remember(ip, port, cat, std::chrono::steady_clock::now() - std::chrono::hours(1));
        std::printf("TCP Direct round trip passed: %s\n", categories[i].name);
    }
    closesocket(server);
}

void testCategoryRouting() {
    auto& traffic = TrafficState::instance();
    constexpr std::array targets{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"};
    static_assert(targets.size() == categories.size());
    for (size_t i = 0; i < targets.size(); ++i) {
        auto cat = static_cast<TrafficCategory>(i);
        expectedTarget = targets[i];
        dnsCache().remember(expectedTarget, 443, cat);
        testNonblocking(cat);
        testBlocked();
        testRejectedAttempt(cat, Protocol::WireGuard);
        traffic.setProtocol(cat, Protocol::Direct);
        testRejectedAttempt(cat, Protocol::Direct);
        state = SessionState::Blocked;
        testRejectedAttempt(cat, Protocol::Direct);
        state = SessionState::Ready;
        traffic.setProtocol(cat, Protocol::WireGuard);
        testNonblocking(cat);
    }
}

void testFallbacks() {
    for (auto cat : {GlobedOnline, GeodeModsUpdate, GdMusicDownload, GdOnline}) {
        TrafficState::instance().setProtocol(cat, Protocol::Direct);
    }
    expectedTarget = "192.0.2.10";
    testNonblocking(Other);
    dnsCache().remember(expectedTarget, 443, GeodeModsUpdate);
    dnsCache().remember(expectedTarget, 443, GdOnline);
    testNonblocking(Shared);

    expectedTarget = "192.0.2.1";
    addrinfo hints{};
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    addrinfo* list = nullptr;
    CHECK(getaddrinfo(expectedTarget, "443", &hints, &list) == 0);
    freeaddrinfo(list);
    CHECK(dnsCache().lookup(expectedTarget, 443) == Shared);
    testNonblocking(Shared);

    dnsCache().remember("2001:db8::1", 443, GdOnline);
    ADDRINFOW wideHints{};
    wideHints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    ADDRINFOW* wide = nullptr;
    CHECK(GetAddrInfoW(L"2001:db8::1", L"443", &wideHints, &wide) == 0);
    FreeAddrInfoW(wide);
    CHECK(dnsCache().lookup("2001:db8::1", 443) == Shared);

    expectedTarget = "192.0.2.2";
    stopDnsRefresh();
    CHECK(!dnsHooksReady());
    testNonblocking(Other);
}
}

// Substitute only the tunnel; all Winsock calls and the MinHook detours are real.
SessionState gtc::network::sessionState() { return state; }
UdpRelay::UdpRelay(const char*, uint16_t, uint16_t, uint32_t) { CHECK(false); }
UdpRelay::~UdpRelay() = default;
uint16_t UdpRelay::loopbackPort() const { return 0; }
uint16_t gtc::network::openStream(const char* ip, uint16_t port) {
    CHECK(std::string(ip) == expectedTarget && port == 443);
    return relayPort;
}

int main() {
    RouteLog::instance().setSink([](const std::string& line, bool) {
        CHECK(line.find("192.0.2.") == std::string::npos && line.find("2001:db8") == std::string::npos);
        diagnostic = line;
        WSASetLastError(WSAEFAULT); // Logging must preserve the original result.
    });
    CHECK(installHooks());
    CHECK(dnsHooksReady());
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    auto local = address("127.0.0.1", 0);
    auto* addr = reinterpret_cast<sockaddr*>(&local);
    CHECK(bind(listener, addr, sizeof(local)) == 0);
    int length = sizeof(local);
    CHECK(getsockname(listener, addr, &length) == 0);
    relayPort = ntohs(local.sin_port);
    CHECK(listen(listener, 8) == 0);
    testLocalAndUdp();
    testNonblocking(Other);
    testDualStack();
    testConnectEx();
    testDirectRoundTrips();
    testCategoryRouting();
    testFallbacks();
    closesocket(listener);
    uninstallHooks();
    std::puts("Winsock redirect tests passed");
}

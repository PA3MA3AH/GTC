// Run with the windows_udp_fixture test in an isolated loopback namespace.
#include "../src/network/hooks.hpp"
#include "../src/network/dns_routes.hpp"
#include "../src/network/wg_tunnel.hpp"
#include "../src/core/traffic_state.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
extern "C" {
#include "wireguard_ffi.h"
}

using namespace gtc::network;
using namespace gtc::core;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "UDP test line %d: %s (WSA %d)\n", __LINE__, #expr, WSAGetLastError()); \
    std::exit(1); } } while (false)

static std::string fixtureValue(unsigned char byte, bool publicKey = false) {
    x25519_key key{};
    std::memset(key.key, byte, sizeof(key.key));
    const char* text = x25519_key_to_base64(publicKey ? x25519_public_key(key) : key);
    std::string encoded(text);
    x25519_key_to_str_free(text);
    return encoded;
}

static sockaddr_in target(uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    CHECK(inet_pton(AF_INET, "192.0.2.1", &a.sin_addr) == 1);
    return a;
}

static SOCKET client(bool dual = false) {
    SOCKET s = WSASocketW(dual ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP,
                          nullptr, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s != INVALID_SOCKET);
    sockaddr_storage a{};
    a.ss_family = dual ? AF_INET6 : AF_INET;
    if (dual) {
        DWORD only = 0;
        CHECK(!setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&only), sizeof(only)));
    }
    CHECK(!bind(s, reinterpret_cast<sockaddr*>(&a), dual ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)));
    u_long mode = 1;
    CHECK(!ioctlsocket(s, FIONBIO, &mode));
    return s;
}

static void readable(SOCKET s) {
    fd_set reads;
    FD_ZERO(&reads);
    FD_SET(s, &reads);
    timeval timeout{4, 0};
    CHECK(select(0, &reads, nullptr, nullptr, &timeout) == 1);
}

static void connected(bool wsa = false) {
    auto before = udpRelayCount();
    SOCKET s = client();
    auto peer = target(5000);
    auto address = reinterpret_cast<sockaddr*>(&peer);
    if (wsa) CHECK(!WSAConnect(s, address, sizeof(peer), nullptr, nullptr, nullptr, nullptr));
    else CHECK(!connect(s, address, sizeof(peer)));
    CHECK(udpRelayCount() == before + 1);
    sockaddr_in actual{};
    int size = sizeof(actual);
    CHECK(!getpeername(s, reinterpret_cast<sockaddr*>(&actual), &size));
    CHECK(actual.sin_port == peer.sin_port && actual.sin_addr.s_addr == peer.sin_addr.s_addr);
    char msg[1200]{}, reply[1200]{};
    msg[1199] = '!';
    CHECK(send(s, msg, sizeof(msg), 0) == sizeof(msg));
    readable(s);
    CHECK(recv(s, reply, sizeof(reply), 0) == sizeof(msg));
    CHECK(!std::memcmp(msg, reply, sizeof(msg)));
    CHECK(!closesocket(s));
}

static void blockedV6() {
    SOCKET s = client(true);
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(5000);
    CHECK(inet_pton(AF_INET6, "2001:db8::1", &addr.sin6_addr) == 1);
    CHECK(connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR);
    CHECK(WSAGetLastError() == WSAENETUNREACH);
    CHECK(!closesocket(s));
}

static void pinger(bool dual) {
    SOCKET s = client(dual);
    const auto before = udpRelayCount();
    const int size = dual ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    for (int i = 0; i < 4; ++i) {
        const uint16_t port = 5000 + i % 2;
        auto v4 = target(port);
        sockaddr_in6 v6{};
        v6.sin6_family = AF_INET6;
        v6.sin6_port = htons(port);
        CHECK(inet_pton(AF_INET6, "::ffff:192.0.2.1", &v6.sin6_addr) == 1);
        auto addr = dual ? reinterpret_cast<sockaddr*>(&v6) : reinterpret_cast<sockaddr*>(&v4);
        char data = 'a' + i;
        CHECK(sendto(s, &data, 1, 0, addr, size) == 1);
        CHECK(udpRelayCount() == before + (i == 0 ? 1 : 2));
        readable(s);
        for (int flags : {MSG_PEEK, 0}) {
            sockaddr_storage from{};
            int len = sizeof(from);
            char response{};
            CHECK(recvfrom(s, &response, 1, flags, reinterpret_cast<sockaddr*>(&from), &len) == 1);
            CHECK(data == response && len == size);
            CHECK(!std::memcmp(&from, addr, size));
        }
    }
    CHECK(!closesocket(s));
}

static void numericServer() {
    auto category = TrafficCategory::GlobedOnline;
    auto& traffic = TrafficState::instance();
    const auto attempts = traffic.getStatus(category).wireGuardCount;
    auto dest = target(5340);
    CHECK(dnsCache().lookup("192.0.2.1", 5340) == TrafficCategory::Other);
    SOCKET tcp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(tcp != INVALID_SOCKET);
    CHECK(!connect(tcp, reinterpret_cast<sockaddr*>(&dest), sizeof(dest)));
    CHECK(traffic.getStatus(category).wireGuardCount == attempts + 1);
    CHECK(send(tcp, "G", 1, 0) == 1);
    readable(tcp);
    char reply = 0;
    CHECK(recv(tcp, &reply, 1, 0) == 1 && reply == 'G');
    CHECK(!closesocket(tcp));
    CHECK(dnsCache().lookup("192.0.2.1", 5340) == TrafficCategory::Other);
    std::puts("Numeric Globed TCP endpoint passed");
}

// Simulate a large TCP download in the music category while a connected UDP
// socket is active. The echo peer only exchanges synthetic bytes.
static void mixedTraffic() {
    auto category = classifyHost("audio.ngfiles.com");
    CHECK(category == TrafficCategory::GdMusicDownload && dnsHooksReady());
    dnsCache().remember("192.0.2.1", 443, category);
    auto& traffic = TrafficState::instance();
    const auto attempts = traffic.getStatus(category).wireGuardCount;
    const auto before = udpStats();
    SOCKET tcp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(tcp != INVALID_SOCKET);
    DWORD timeout = 4000;
    for (int option : {SO_SNDTIMEO, SO_RCVTIMEO})
        CHECK(!setsockopt(tcp, SOL_SOCKET, option, reinterpret_cast<char*>(&timeout), sizeof(timeout)));
    auto dest = target(443);
    CHECK(!connect(tcp, reinterpret_cast<sockaddr*>(&dest), sizeof(dest)));
    CHECK(traffic.getStatus(category).wireGuardCount == attempts + 1);
    SOCKET udp = client();
    dest = target(5001);
    CHECK(!connect(udp, reinterpret_cast<sockaddr*>(&dest), sizeof(dest)));
    constexpr int block = 32768;
    char request[block], response[block];
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < block; ++j) request[j] = static_cast<char>(j + i);
        for (int offset = 0; offset < block;) {
            int n = send(tcp, request + offset, block - offset, 0);
            CHECK(n > 0);
            offset += n;
        }
        CHECK(send(udp, request, 1200, 0) == 1200);
        readable(udp);
        CHECK(recv(udp, response, block, 0) == 1200 && !std::memcmp(request, response, 1200));
        for (int offset = 0; offset < block;) {
            int n = recv(tcp, response + offset, block - offset, 0);
            CHECK(n > 0);
            offset += n;
        }
        CHECK(!std::memcmp(request, response, block));
        if (i == 15) CHECK(testWireGuardHandshake() >= 0);
    }
    CHECK(!closesocket(tcp));
    CHECK(!closesocket(udp));
    const auto after = udpStats();
    CHECK(after.queued == before.queued + 32 && after.delivered == before.delivered + 32);
    CHECK(after.dropped == before.dropped);
    std::puts("1 MiB TCP + 32 UDP round trips across a handshake passed");
}

static void direct() {
    const auto before = udpRelayCount();
    TrafficState::instance().setProtocol(TrafficCategory::GlobedOnline, Protocol::Direct);
    SOCKET s = client();
    auto peer = target(5000);
    CHECK(!connect(s, reinterpret_cast<sockaddr*>(&peer), sizeof(peer)));
    CHECK(!closesocket(s));
    TrafficState::instance().setProtocol(TrafficCategory::GlobedOnline, Protocol::WireGuard);
    for (auto [ip, port] : {std::pair{"127.0.0.1", 5000}, {"10.0.0.1", 5000}, {"192.0.2.1", 53}}) {
        s = client();
        peer.sin_port = htons(port);
        CHECK(inet_pton(AF_INET, ip, &peer.sin_addr) == 1);
        // A missing LAN route in the isolated test network is acceptable.
        connect(s, reinterpret_cast<sockaddr*>(&peer), sizeof(peer));
        CHECK(!closesocket(s));
    }
    CHECK(udpRelayCount() == before);
}

// The same endpoint exists both on the isolated host and inside WireGuard.
// The direct server returns 'D', whereas the tunnel echoes the request.
static void switchPingerRoute() {
    auto peer = target(5000);
    auto dest = reinterpret_cast<sockaddr*>(&peer);
    SOCKET server = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(server != INVALID_SOCKET);
    if (bind(server, dest, sizeof(peer)) == SOCKET_ERROR) {
        std::printf("SKIP UDP route switch: cannot bind local TEST-NET-1 (WSA %d)\n", WSAGetLastError());
        CHECK(!closesocket(server));
        return;
    }
    SOCKET s = client();
    const auto before = udpStats();
    const auto relays = udpRelayCount();
    for (auto mode : {Protocol::WireGuard, Protocol::Direct, Protocol::WireGuard}) {
        TrafficState::instance().setProtocol(TrafficCategory::GlobedOnline, mode);
        CHECK(sendto(s, "W", 1, 0, dest, sizeof(peer)) == 1);
        sockaddr_in from{};
        int length = sizeof(from);
        auto source = reinterpret_cast<sockaddr*>(&from);
        char data = 0;
        if (mode == Protocol::Direct) {
            readable(server);
            CHECK(recvfrom(server, &data, 1, 0, source, &length) == 1 && data == 'W');
            CHECK(sendto(server, "D", 1, 0, source, length) == 1);
        }
        readable(s);
        CHECK(recvfrom(s, &data, 1, 0, source, &length) == 1);
        CHECK(data == (mode == Protocol::Direct ? 'D' : 'W'));
        CHECK(from.sin_port == peer.sin_port && from.sin_addr.s_addr == peer.sin_addr.s_addr);
    }
    CHECK(udpRelayCount() == relays + 1);
    const auto after = udpStats();
    CHECK(after.queued == before.queued + 2 && after.delivered == before.delivered + 2);
    CHECK(after.dropped == before.dropped);
    CHECK(!closesocket(s));
    CHECK(!closesocket(server));
    std::puts("UDP Direct and WG on the same socket passed");
}

static void reconnect() {
    const auto before = udpStats();
    const auto relays = udpRelayCount();
    SOCKET s = client();
    // Exceed the session limit on one socket: every reconnect retires its old peer.
    for (int i = 0; i < 36; ++i) {
        auto peer = target(5000 + i % 2);
        CHECK(!connect(s, reinterpret_cast<sockaddr*>(&peer), sizeof(peer)));
        sockaddr_in actual{};
        int length = sizeof(actual);
        CHECK(!getpeername(s, reinterpret_cast<sockaddr*>(&actual), &length));
        CHECK(actual.sin_port == peer.sin_port && actual.sin_addr.s_addr == peer.sin_addr.s_addr);
        // Changing the preference must leave the connected socket on its original route.
        TrafficState::instance().setProtocol(TrafficCategory::GlobedOnline, Protocol::Direct);
        char payload[1400]{}, reply[1252]{};
        payload[1251] = static_cast<char>(i + 1);
        if (!i) CHECK(send(s, payload, sizeof(payload), 0) == sizeof(payload));
        CHECK(send(s, payload, sizeof(reply), 0) == sizeof(reply));
        readable(s);
        CHECK(recv(s, reply, sizeof(reply), 0) == sizeof(reply));
        CHECK(!std::memcmp(payload, reply, sizeof(reply)));
        TrafficState::instance().setProtocol(TrafficCategory::GlobedOnline, Protocol::WireGuard);
    }
    CHECK(!closesocket(s));
    const auto after = udpStats();
    CHECK(udpRelayCount() == relays + 36);
    CHECK(after.queued == before.queued + 36 && after.delivered == before.delivered + 36);
    CHECK(after.dropped == before.dropped + 1);
    std::puts("UDP reconnect, route persistence and oversize recovery passed");
}

int main(int argc, char** argv) {
    CHECK(argc == 2);
    int port = std::atoi(argv[1]);
    CHECK(port > 0 && port <= 65535);
    WireGuardConfig cfg;
    cfg.privateKey = fixtureValue(9);
    cfg.peerPublicKey = fixtureValue(7, true);
    cfg.presharedKey = fixtureValue(3);
    cfg.address = "10.0.0.2/32";
    cfg.endpoint = "127.0.0.1:" + std::to_string(port);
    startSession(cfg);
    CHECK(sessionState() == SessionState::Ready);
    CHECK(installHooks());
    CHECK(!globedUdpReady());
    // The test process is not Globed. The normal filter must leave it alone.
    CHECK(installGlobedUdp());
    SOCKET other = client();
    auto peer = target(5000);
    CHECK(!connect(other, reinterpret_cast<sockaddr*>(&peer), sizeof(peer)));
    CHECK(!closesocket(other));
    CHECK(udpRelayCount() == 0);
    uninstallHooks();
    CHECK(installHooks());
    CHECK(installGlobedUdp(nullptr)); // Treat this test executable as the game client.
    direct();
    blockedV6();
    connected();
    pinger(false);
    pinger(true);
    // More than the relay cap: a leaked flow on closesocket must fail this test.
    for (int i = 0; i < 34; ++i) connected(i % 2 == 0);
    auto stats = udpStats();
    CHECK(stats.queued == 43 && stats.delivered == 43 && stats.dropped == 0);
    switchPingerRoute();
    reconnect();
    CHECK(redirectedCount() == 0);
    numericServer();
    mixedTraffic();
    CHECK(redirectedCount() == 2);
    // The disabled category controls show WireGuard when DNS hooks are unavailable.
    // A previous Direct preference must not override that mode for UDP.
    stopDnsRefresh();
    CHECK(!dnsHooksReady());
    TrafficState::instance().setProtocol(TrafficCategory::GlobedOnline, Protocol::Direct);
    connected();
    pinger(true);
    blockedV6();
    std::puts("UDP DNS failure fallback passed");
    stopSession();
    CHECK(udpStats().delivered == 0);
    uninstallHooks();
    std::puts("UDP Winsock -> WireGuard: connected, multi-peer, dual stack and cleanup passed");
}

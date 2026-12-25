#include "../src/network/hooks.hpp"
#include "../src/network/wg_tunnel.hpp"
#include "../src/network/dns_routes.hpp"
#include "../src/core/traffic_state.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <cstdio>
#include <cstdlib>

using namespace gtc::network;

namespace {
SessionState state = SessionState::Ready;
uint16_t relayPort = 0;
SOCKET listener;

void check(bool ok, int line) {
    if (ok) return;
    std::fprintf(stderr, "Winsock test failed on line %d (WSA %d)\n", line, WSAGetLastError());
    std::exit(1);
}
#define CHECK(expr) check((expr), __LINE__)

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
    auto local = address("127.0.0.1", relayPort);
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(client, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0);
    checkPeer(client);
    auto endpoint = address("192.0.2.1", 8443);
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(connect(udp, reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint)) == 0);
    closesocket(udp);
    CHECK(redirectedCount() == 0);
}

void testNonblocking() {
    auto target = address("192.0.2.1", 443);
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    u_long mode = 1;
    CHECK(ioctlsocket(client, FIONBIO, &mode) == 0);
    int result = connect(client, reinterpret_cast<sockaddr*>(&target), sizeof(target));
    CHECK(result == 0 || WSAGetLastError() == WSAEWOULDBLOCK);
    fd_set writes{};
    FD_SET(client, &writes);
    timeval timeout{2, 0};
    CHECK(select(0, nullptr, &writes, nullptr, &timeout) == 1);
    CHECK(target.sin_port == htons(443));
    checkPeer(client);
}

void testDualStack() {
    SOCKET client = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    DWORD only = 0;
    CHECK(setsockopt(client, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&only), sizeof(only)) == 0);
    sockaddr_in6 target{};
    target.sin6_family = AF_INET6;
    target.sin6_port = htons(443);
    auto* dst = reinterpret_cast<sockaddr*>(&target);
    CHECK(inet_pton(AF_INET6, "2001:db8::1", &target.sin6_addr) == 1);
    CHECK(connect(client, dst, sizeof(target)) == SOCKET_ERROR && WSAGetLastError() == WSAENETUNREACH);
    CHECK(inet_pton(AF_INET6, "::ffff:192.0.2.1", &target.sin6_addr) == 1);
    CHECK(WSAConnect(client, dst, sizeof(target), nullptr, nullptr, nullptr, nullptr) == 0);
    checkPeer(client);
}

void testConnectEx() {
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    auto any = address("0.0.0.0", 0);
    CHECK(bind(client, reinterpret_cast<sockaddr*>(&any), sizeof(any)) == 0);
    GUID id = WSAID_CONNECTEX;
    LPFN_CONNECTEX fn = nullptr;
    DWORD bytes = 0;
    CHECK(WSAIoctl(client, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id),
        &fn, sizeof(fn), &bytes, nullptr, nullptr) == 0);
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
}

void testBlocked() {
    auto target = address("192.0.2.1", 443);
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    relayPort = 0;
    for (auto mode : {SessionState::Ready, SessionState::Blocked}) {
        state = mode;
        CHECK(connect(client, reinterpret_cast<sockaddr*>(&target), sizeof(target)) == SOCKET_ERROR);
        CHECK(WSAGetLastError() == WSAENETUNREACH);
    }
    closesocket(client);
}

void testCategoryRouting() {
    using namespace gtc::core;
    auto& traffic = TrafficState::instance();
    auto cat = TrafficCategory::GdOnline;
    dnsCache().remember("192.0.2.1", 443, cat);
    testNonblocking();
    CHECK(traffic.getStatus(cat).wireGuardCount == 1);
    traffic.setProtocol(cat, Protocol::Direct);
    auto target = address("192.0.2.1", 443);
    // An unbound ConnectEx is rejected by Winsock without sending anything.
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    GUID id = WSAID_CONNECTEX;
    LPFN_CONNECTEX fn = nullptr;
    DWORD bytes = 0;
    CHECK(WSAIoctl(client, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id),
        &fn, sizeof(fn), &bytes, nullptr, nullptr) == 0);
    OVERLAPPED event{};
    state = SessionState::Blocked;
    CHECK(!fn(client, reinterpret_cast<sockaddr*>(&target), sizeof(target), nullptr, 0, &bytes, &event));
    CHECK(WSAGetLastError() == WSAEINVAL);
    CHECK(traffic.getStatus(cat).directCount == 1);
    closesocket(client);
    state = SessionState::Ready;

    addrinfo* list = nullptr;
    CHECK(getaddrinfo("192.0.2.1", "443", nullptr, &list) == 0);
    freeaddrinfo(list);
    CHECK(dnsCache().lookup("192.0.2.1", 443) == TrafficCategory::Shared);
    testNonblocking();
    CHECK(redirectedCount() == 5);
    CHECK(traffic.getStatus(cat).directCount == 1);

    dnsCache().remember("2001:db8::1", 443, cat);
    ADDRINFOW* wide = nullptr;
    CHECK(GetAddrInfoW(L"2001:db8::1", L"443", nullptr, &wide) == 0);
    FreeAddrInfoW(wide);
    CHECK(dnsCache().lookup("2001:db8::1", 443) == TrafficCategory::Shared);
}
}

// Substitute only the tunnel; all Winsock calls and the MinHook detours are real.
SessionState gtc::network::sessionState() { return state; }
uint16_t gtc::network::openStream(const char* ip, uint16_t port) {
    CHECK(std::string(ip) == "192.0.2.1" && port == 443);
    return relayPort;
}

int main() {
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
    testNonblocking();
    testDualStack();
    testConnectEx();
    CHECK(redirectedCount() == 3);
    testCategoryRouting();
    testBlocked();
    closesocket(listener);
    uninstallHooks();
    std::puts("Winsock redirect tests passed");
}

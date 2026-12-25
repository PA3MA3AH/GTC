// Linux host test of the C++ owner and the real Rust ABI. No external traffic.
#include "../src/network/wg_tunnel.hpp"
#include <arpa/inet.h>
#include <unistd.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <thread>
#include <utility>
extern "C" {
#include "wireguard_ffi.h"
}

using namespace gtc::network;
using namespace std::chrono_literals;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "UDP session test failed at line %d: %s\n", __LINE__, #expr); \
    std::exit(1); } } while (false)

static std::string encode(x25519_key key) {
    const char* text = x25519_key_to_base64(key);
    std::string result(text);
    x25519_key_to_str_free(text);
    return result;
}

struct Loopback {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    uint16_t port;

    explicit Loopback(uint16_t requested = 0) {
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        local.sin_port = htons(requested);
        socklen_t len = sizeof(local);
        CHECK(bind(fd, reinterpret_cast<sockaddr*>(&local), len) == 0);
        CHECK(getsockname(fd, reinterpret_cast<sockaddr*>(&local), &len) == 0);
        port = ntohs(local.sin_port);
    }
    ~Loopback() { close(fd); }
};

int main() {
    Loopback client, peer;
    gtc::core::WireGuardConfig cfg;
    cfg.privateKey = encode(x25519_secret_key());
    cfg.peerPublicKey = encode(x25519_public_key(x25519_secret_key()));
    cfg.endpoint = "127.0.0.1:" + std::to_string(peer.port);
    cfg.address = "10.0.0.2/32";
    constexpr auto target = "192.0.2.1";
    CHECK(!UdpRelay(target, 443, client.port).loopbackPort());
    startSession(cfg);
    CHECK(sessionState() == SessionState::Ready);
    CHECK(!UdpRelay(target, 443, 0).loopbackPort());
    std::optional<UdpRelay> old(std::in_place, target, 443, client.port);
    const auto firstPort = old->loopbackPort();
    CHECK(firstPort);
    stopSession();
    CHECK(!old->loopbackPort());
    Loopback released(firstPort);
    startSession(cfg);
    uint16_t secondPort;
    {
        UdpRelay second(target, 443, client.port);
        secondPort = second.loopbackPort();
        CHECK(secondPort);
        old.reset(); // The first ID in the new session can equal the old one.
        UdpRelay moved(std::move(second));
        CHECK(!second.loopbackPort());
        CHECK(moved.loopbackPort() == secondPort);
    }
    Loopback closed(secondPort);
    UdpRelay shortLived(target, 443, client.port, 100);
    CHECK(shortLived.loopbackPort());
    std::this_thread::sleep_for(200ms);
    CHECK(!shortLived.loopbackPort());
    stopSession();
    std::puts("UDP C++/Rust session lifetime: OK");
}

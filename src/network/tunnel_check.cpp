#include "tunnel_check.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <memory>

extern "C" {
    #include "gtcwg.h"
}

namespace gtc::network {

std::string checkTunnelIp(const gtc::core::WireGuardConfig& cfg) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* found = nullptr;
    if (getaddrinfo("api.ipify.org", "80", &hints, &found) != 0) {
        return "FAILED - cannot resolve api.ipify.org";
    }
    char ip[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(found->ai_addr)->sin_addr, ip, sizeof(ip));
    freeaddrinfo(found);

    char error[256] = {};
    std::unique_ptr<GtcTunnel, decltype(&gtcwg_stop)> tunnel(
        gtcwg_start(cfg.privateKey.c_str(), cfg.peerPublicKey.c_str(), cfg.presharedKey.c_str(),
                    cfg.address.c_str(), cfg.endpoint.c_str(), error, sizeof(error)),
        &gtcwg_stop);
    if (!tunnel) return std::string("FAILED - ") + error;

    uint16_t port = gtcwg_open(tunnel.get(), ip, 80);
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (port == 0 || sock == INVALID_SOCKET) {
        if (sock != INVALID_SOCKET) closesocket(sock);
        return "FAILED - cannot open local connection";
    }

    DWORD timeoutMs = 15000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = htons(port);
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    std::string response;
    const std::string request = "GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n";
    if (connect(sock, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0 &&
        send(sock, request.c_str(), static_cast<int>(request.size()), 0) > 0) {
        char buffer[1024];
        int n = 0;
        while (response.size() < 8192 && (n = recv(sock, buffer, sizeof(buffer), 0)) > 0) {
            response.append(buffer, n);
        }
    }
    closesocket(sock);

    auto body = response.find("\r\n\r\n");
    if (response.find(" 200 ") == std::string::npos || body == std::string::npos) {
        return "FAILED - no answer through the tunnel (check keys, PSK and endpoint)";
    }
    return "Public IP through tunnel: " + response.substr(body + 4);
}

}

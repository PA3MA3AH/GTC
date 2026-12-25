#include "tunnel_check.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include "hooks.hpp"
#include "wg_tunnel.hpp"

namespace gtc::network {

std::string checkTunnelIp() {
    if (!hooksReady() || sessionState() != SessionState::Ready) return "FAILED - WG routing unavailable";
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* found = nullptr;
    if (getaddrinfo("api.ipify.org", "80", &hints, &found) != 0) {
        return "FAILED - cannot resolve api.ipify.org";
    }
    auto target = *reinterpret_cast<const sockaddr_in*>(found->ai_addr);
    freeaddrinfo(found);
    if ((ntohl(target.sin_addr.s_addr) >> 24) == 127) return "FAILED - local DNS result";
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return "FAILED - cannot create TCP socket";

    DWORD timeoutMs = 15000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));

    sockaddr_in peer{};
    int size = sizeof(peer);
    if (connect(sock, reinterpret_cast<sockaddr*>(&target), sizeof(target)) != 0 ||
        getpeername(sock, reinterpret_cast<sockaddr*>(&peer), &size) != 0 ||
        peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
        closesocket(sock);
        return "FAILED - connect was not redirected to the local relay";
    }

    std::string response;
    const std::string request = "GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n";
    if (send(sock, request.c_str(), static_cast<int>(request.size()), 0) == static_cast<int>(request.size())) {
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
    auto ip = response.substr(body + 4);
    ip.resize(ip.find_last_not_of("\r\n ") + 1);
    IN_ADDR parsed{};
    if (ip.size() >= INET_ADDRSTRLEN || inet_pton(AF_INET, ip.c_str(), &parsed) != 1) {
        return "FAILED - invalid public IPv4 response";
    }
    return "Public IP through tunnel: " + ip;
}

}

#include "tunnel_check.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include "hooks.hpp"
#include "wg_tunnel.hpp"
#include "http_status.hpp"
#include "dns_routes.hpp"
#include "../core/traffic_state.hpp"

namespace gtc::network {

namespace {
struct ProbeSocket {
    SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ~ProbeSocket() { if (fd != INVALID_SOCKET) closesocket(fd); }
};

bool connectWithTimeout(SOCKET fd, const sockaddr_in& target) {
    u_long mode = 1;
    if (ioctlsocket(fd, FIONBIO, &mode)) return false;
    if (connect(fd, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) != 0) {
        if (WSAGetLastError() != WSAEWOULDBLOCK) return false;
        fd_set writable{}, errors{};
        FD_SET(fd, &writable);
        FD_SET(fd, &errors);
        timeval timeout{8, 0};
        if (select(0, nullptr, &writable, &errors, &timeout) <= 0 || FD_ISSET(fd, &errors)) return false;
        int error = 0, size = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size) || error) return false;
    }
    mode = 0;
    return ioctlsocket(fd, FIONBIO, &mode) == 0;
}

std::string request(SOCKET sock, const std::string& host, bool head) {
    const std::string message = std::string(head ? "HEAD" : "GET") + " / HTTP/1.1\r\nHost: " + host +
        "\r\nConnection: close\r\n\r\n";
    size_t offset = 0;
    while (offset < message.size()) {
        int n = send(sock, message.data() + offset, static_cast<int>(message.size() - offset), 0);
        if (n <= 0) return {};
        offset += n;
    }
    std::string response;
    char buffer[1024];
    while (response.size() < 8192) {
        int n = recv(sock, buffer, sizeof(buffer), 0);
        if (n <= 0) break;
        response.append(buffer, n);
        if (head && response.find("\r\n") != std::string::npos) break;
    }
    return response;
}

std::string probe(bool music) {
    if (!hooksReady() || sessionState() != SessionState::Ready) return "FAILED - WG routing unavailable";
    const char* host = music ? "audio.ngfiles.com" : "api.ipify.org";
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* found = nullptr;
    if (getaddrinfo(host, "80", &hints, &found) != 0) return "FAILED - DNS lookup";
    auto target = *reinterpret_cast<const sockaddr_in*>(found->ai_addr);
    freeaddrinfo(found);
    if ((ntohl(target.sin_addr.s_addr) >> 24) == 127) return "FAILED - local DNS result";
    ProbeSocket socket;
    if (socket.fd == INVALID_SOCKET) return "FAILED - cannot create TCP socket";

    DWORD timeoutMs = 15000;
    for (int option : {SO_RCVTIMEO, SO_SNDTIMEO}) {
        if (setsockopt(socket.fd, SOL_SOCKET, option, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs)))
            return "FAILED - cannot set socket timeout";
    }

    sockaddr_in peer{};
    int size = sizeof(peer);
    if (!connectWithTimeout(socket.fd, target)) return "FAILED - TCP connect failed or timed out";
    if (getpeername(socket.fd, reinterpret_cast<sockaddr*>(&peer), &size)) return "FAILED - unknown TCP peer";
    bool relayed = peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    if (!relayed && (!music || !dnsHooksReady() ||
        core::TrafficState::instance().routeFor(core::TrafficCategory::GdMusicDownload) != core::Protocol::Direct ||
        peer.sin_addr.s_addr != target.sin_addr.s_addr || peer.sin_port != target.sin_port)) {
        return "FAILED - expected local relay";
    }

    auto response = request(socket.fd, host, music);
    auto status = httpStatus(response);
    if (music) {
        std::string route = relayed ? "WireGuard" : "Direct";
        if (!status) return "FAILED - " + route + " | no HTTP response";
        return route + " | HEAD / | HTTP " + std::to_string(status);
    }
    auto body = response.find("\r\n\r\n");
    if (status != 200 || body == std::string::npos) {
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

std::string checkTunnelIp() { return probe(false); }
std::string checkMusicCdn() { return probe(true); }
}

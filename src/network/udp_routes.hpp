#pragma once
#include <winsock2.h>
#include <memory>

namespace gtc::network {
bool isGlobedCaller(const void* caller);
struct UdpFlow;

// Commit a new connected peer only after Winsock accepts connect().
struct UdpConnect {
    std::shared_ptr<UdpFlow> flow;
    bool replace = false;
    int prepare(SOCKET s, const void* caller, const sockaddr*& address, int& length,
                sockaddr_storage& storage);
    int finish(SOCKET s, int result);
};

void stopGlobedUdp();
}

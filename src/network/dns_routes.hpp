#pragma once
#include "dns_cache.hpp"

namespace gtc::network {
    DnsCache& dnsCache();
    bool installDnsHooks();
    bool dnsHooksReady();
    void startDnsRefresh();
    void stopDnsRefresh();
}

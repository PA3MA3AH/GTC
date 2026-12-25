# Geode Traffic Controller

**v1.4.0-beta.6** by **Jyste** · `jyste.gtc`

<img src="logo.png" width="150" alt="the mod's logo" />

Choose **WireGuard** or **Direct** for new TCP connections from Geometry Dash and its mods. Experimental IPv4 UDP routing for Globed is off by default. GTC only handles connections inside the game process.

**Target:** Windows x64, Geometry Dash 2.2091, Geode 6.1.0 and `geode.node-ids` v1.23.3 or newer.

## Getting started

1. Open **Traffic Controller** from the bottom row of the main menu. Without a WireGuard configuration at launch, all traffic goes direct. The category buttons are disabled and the rows show direct TCP ping checks. **Direct Ping IP Version** only affects these checks.
2. Open **WG Config**. Enter the client private key, tunnel IPv4 address, peer public key and endpoint (`host:port` with IPv4 support). Include the preshared key if your peer uses one. Select **Save** and restart the game.
3. Use **Test Handshake** to check the peer response. **Tunnel IP** makes an HTTP request to `api.ipify.org` through the relay and displays the public IPv4 address in the log. This checks one connection.
4. Click a category's route button to switch between **WireGuard** (default) and **Direct**. GTC saves the choice and applies it to new connections immediately. Existing connections keep their route.
5. **Music CDN** sends a plain HTTP `HEAD /` to `audio.ngfiles.com` on port 80. It reports the socket route and HTTP status, without following redirects or requesting audio. The test counts as one TCP attempt. A reply confirms HTTP reachability only; it does not verify a song download or HTTPS.

Geode's log includes the category, route, matching rule, socket API, family, port and immediate Winsock result. A pending connection can still fail; a connected WireGuard relay only confirms the local hop. Identical messages within five seconds are grouped. GTC omits endpoint IPs and WireGuard keys from these diagnostics. The in-game panel can still show IPs.

GTC saves the configuration in Geode's mod data. Keep it private and redact addresses from logs and screenshots before sharing them. **Allowed IPs** is saved but does not control routing. **VLESS Config** can validate and save a URI; VLESS routing is unavailable.

## How GTC chooses a TCP route

GTC uses recent DNS results to match an IP address and port to a category. The domains below include their subdomains. Entries expire after two minutes unless refreshed. Lookups without a port apply to ports 80 and 443 only. With a configured session and working hooks, GTC also resolves selected service names about once a minute.

| Category | Domains | In-game check |
| --- | --- | --- |
| Globed Online | `globed.dev` | With Globed installed, reopen its server list and check that it loads. |
| Geode Mods Update | `geode-sdk.org` | Refresh the online mod list and check that results appear. |
| GD Music Download | `newgrounds.com`, `ngfiles.com` | Download an uncached Newgrounds song and check that it plays. |
| GD Online | `boomlings.com`, `geometrydash.com`, `robtopgames.com` | Run a new online level search and check the results. |

- Globed can resolve servers independently. For external TCP calls from `dankmeme.globed2.dll` on ports other than 53, 80, 443 and 853, the calling DLL identifies **Globed Online** even for numeric endpoints. This applies with or without the UDP option. A conflicting DNS association makes the address `Shared`. GTC never applies this caller information to another mod.
- With a configured session, unmatched destinations (`Other`) and IPs associated with multiple categories (`Shared`) use WireGuard, even if all four buttons say **Direct**. A separate resolver or a download on another domain can change the match.
- GTC leaves system DNS resolution and local network connections alone.
- The tunnel carries IPv4 only. External native IPv6 connections assigned to WireGuard fail. If the session is blocked or the relay cannot start, WireGuard connections fail without retrying directly. Recognized Direct categories can still connect.
- A DNS hook error locks the category controls to WireGuard and disables saved Direct exceptions for TCP and enabled Globed UDP routing. A TCP hook error means some connections may bypass WireGuard.

## Globed UDP (experimental)

UDP stays direct by default. To try the relay, save a working WireGuard profile, enable **Globed UDP (experimental)** in GTC's Geode settings and **restart the game**. Changing this setting in either direction requires a restart. Use the existing **Globed Online** button to choose the route.

GTC checks which DLL called Winsock, so numeric server addresses work without a DNS match. Only ordinary calls from `dankmeme.globed2.dll` qualify:

- **Connected UDP:** `connect` or `WSAConnect` selects the route. The socket keeps it for `send` and `recv` until you reconnect, even if you change the button.
- **Server pings:** each `sendto` on an unconnected socket uses the current choice. One socket can ping several servers. GTC uses a separate relay per socket and destination and restores the server address on `recvfrom`.

**Limits:** WireGuard requires a bound socket that can reach loopback and an IPv4 destination, including IPv4-mapped addresses on dual-stack sockets. External native IPv6 fails on this route. The relay drops UDP payloads over **1,252 bytes** and packets that exceed its queue capacity. It does not fragment or retry them. Up to 32 relays can be active per tunnel. Ping relays expire after 60 seconds of inactivity; connected relays have no idle timeout. If GTC cannot open a required relay, the call fails without a Direct retry.

LAN, loopback, UDP destination port 53 and other mods' UDP stay direct. If the UDP hooks fail to install, UDP stays direct. Calls through another DLL or other APIs such as `WSASendTo` can bypass routing.

**In-game check:** With GTC beta.3, Globed 2.3.1 in Auto mode and Geometry Dash 2.2091 under Proton, all five regions answered pings and the EU server accepted an in-level connection. Other versions, networks and QUIC may behave differently. If you see `Network is unreachable` for an IPv6 address, check for a subsequent IPv4 connection. In this test Globed retried successfully. If needed, use **Force IPv4** in Globed’s **Developer (Network)** settings when available. GTC does not change Globed settings.

## Manual category check

1. Start with a working WireGuard session and no hook errors. For each row above, select **WireGuard**, note both counters and perform the action. Look for a new WG attempt in that row and the matching log entry.
2. Switch just that row to **Direct** and repeat with fresh content. Check for a new Direct attempt in that category. Record whether the action completed separately for each route.
3. If neither counter changes, check for `Other` or `Shared` in the log. Cached content, connection reuse and UDP may produce no new TCP attempt. Reconnect or restart and try again; verify that the route choice persists.

**Row counters show routed TCP attempts.** GTC counts Direct attempts and WG redirects before Winsock reports the connection result. An attempt can fail after being counted. The WG TCP total also includes redirects for `Other` and `Shared`, which have no category row.

For UDP, check **Globed UDP** in the status line. Select **WireGuard**, refresh server pings or reconnect and watch the separate UDP counters. Switch to **Direct** and reconnect to compare. Check replies and gameplay separately.

- **relays** counts relays opened, including those since closed. Reusing one leaves the count unchanged.
- **queued** counts outgoing datagrams accepted into the tunnel's transmit queue. This does not confirm server delivery.
- **received** counts replies passed back to the local UDP socket.
- **dropped** counts only discards observed by the relay. Loss elsewhere on the network may go unseen.

## Local checks on Linux

From the repository root, run:

```sh
./scripts/test-local.sh
```

You need a C++20 compiler, Rust and Cargo with the locked dependencies already cached. The script runs the category and preference checks with `-DNDEBUG`, runs `cargo test --locked --offline`, and links the C++ session test against the Rust static library. These checks run without Geode or Geometry Dash and do not exercise the Windows hooks or in-game UI.

### Optional QUIC check

Run `bash scripts/test-quic.sh` on Linux with OpenSSL 3.5 or later, including its QUIC server API and development headers. This test uses a local QUIC client, an in-memory test certificate and a local echo server. It verifies 64 KiB of stream data through the Rust UDP relay and a mock WireGuard peer, and checks that the relay reported no drops. It uses no game profile or public servers. The test covers OpenSSL QUIC, not Globed’s ngtcp2 implementation or its choice of datagram sizes.

## Windows UDP test

The Windows test client stands in for the Globed DLL. It checks connected UDP, multi-peer pings on IPv4 and dual-stack sockets, reconnects, oversized packets, socket cleanup and the DNS failure fallback. It also transfers 1 MiB of synthetic TCP data in the music category while exchanging UDP packets across a new handshake. This test runs without Geometry Dash, Globed, a personal profile or public servers.

After the build steps below, build the optional client in your configured Windows x64 CMake directory (shown as `build-win`):

```sh
cmake --build build-win --config Release --target gtc_tcp_test gtc_udp_test
```

### On Windows

With native Rust and the locked dependencies cached, open two PowerShell windows at the repository root. Start the peer in the first:

```powershell
cargo test --locked --offline --manifest-path rust/gtcwg/Cargo.toml --test roundtrip windows_udp_fixture -- --ignored --nocapture
```

Keep it open. Within 30 seconds of `GTC_FIXTURE <port>`, run the client in the second window, replacing `PORT` with that number. Omit `Release\` for a single-configuration build. Press Enter in the first window after the client exits.

```powershell
.\build-win\Release\gtc_udp_test.exe PORT
```

### On Linux with Wine: isolated loopback test

With Python 3, Wine, `unshare` and `ip` available, build the **native Linux** peer. Use the executable path Cargo prints in place of `rust/gtcwg/target/debug/deps/roundtrip-HASH` below. Adjust the Windows client path to match your build.

```sh
cargo test --locked --offline --manifest-path rust/gtcwg/Cargo.toml --test roundtrip --no-run
```

`scripts/test-udp.py` starts the peer and passes its port to the Windows client via Wine. It does not isolate the network. Run both in the same new network namespace with only loopback up. The Direct data checks require binding to `192.0.2.1`; they print `SKIP` if that address is unavailable. Use a separate Wine prefix with no running Wine processes and initialize it before the script's 25-second client timeout starts.

```sh
export WINEPREFIX="$PWD/build-win/wine-udp-test"
unshare --user --map-root-user --net sh -ec '
    ip link set lo up
    ip addr add 192.0.2.1/32 dev lo
    wineboot -i
    wine "$3"
    python3 scripts/test-udp.py "$1" "$2"
' sh rust/gtcwg/target/debug/deps/roundtrip-HASH build-win/gtc_udp_test.exe build-win/gtc_tcp_test.exe
```

The host must allow unprivileged user and network namespaces. Pass `--wine /path/to/wine` to the script for a different Wine executable. Look for `UDP Winsock -> WireGuard: connected, multi-peer, dual stack and cleanup passed` and a successful peer test.

## Build instructions

Set up the [Geode SDK and CLI](https://docs.geode-sdk.org/getting-started/) for Windows x64, set `GEODE_SDK` and use CMake 3.21+ with a C++23 compiler. Install the `x86_64-pc-windows-msvc` Rust target and `cargo-xwin`. From the repository root, build `gtcwg.lib` and then the mod:

```sh
./scripts/build-core.sh
geode build
```

See the [Geode build instructions](https://docs.geode-sdk.org/getting-started/create-mod#build) for more information.

## Resources

* [Geode SDK Documentation](https://docs.geode-sdk.org/)
* [Geode SDK Source Code](https://github.com/geode-sdk/geode/)
* [Geode CLI](https://github.com/geode-sdk/cli)
* [Bindings](https://github.com/geode-sdk/bindings/)
* [Dev Tools](https://github.com/geode-sdk/DevTools)

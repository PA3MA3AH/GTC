# Changelog

## v1.4.0-beta.6
- Add the Music CDN HTTP header check and report its route and status.
- Log route decisions, pending socket operations, errors, UDP relay creation and session totals in Geode. Suppress repeated events and omit IPs and key material from these logs.

## v1.4.0-beta.5
- Recognize numeric TCP servers by the calling Globed DLL, independently of the UDP setting. Keep ports 53, 80, 443 and 853 on the DNS policy. Conflicting associations stay on WireGuard.

## v1.4.0-beta.4
- Honor the WireGuard route shown by the locked Globed button when DNS hooks fail, even with a saved Direct preference. Show the IPv4 limit in the UDP status.
- Verify five regional pings and in-level play on the EU server with beta.3 and Globed 2.3.1 under Proton. Native IPv6 remains unsupported. QUIC is untested.
- Add tests for Direct data transfer, switching UDP routes, reconnecting, oversized packets and simultaneous TCP/UDP across a WireGuard handshake.

## v1.4.0-beta.3
- Add **Globed UDP (experimental)** to Geode settings. It is off by default and requires a WireGuard profile and a game restart. The four TCP categories are unchanged.
- Apply the Globed Online route to ordinary Winsock calls from the Globed DLL. Connected UDP keeps its route until reconnection. Server pings can use `sendto` for multiple destinations on one socket.
- Relay IPv4, including IPv4-mapped addresses, with a 1,252-byte UDP payload limit. Keep LAN traffic, UDP port 53 and other mods' UDP direct.
- Show UDP relays opened and datagrams queued, received and dropped separately from TCP attempts.
- Test connected UDP and multi-peer pings, including dual-stack sockets, against a local loopback peer. Public Globed servers and QUIC remain unverified.

## v1.4.0-beta.2
- Choose WireGuard or Direct for new TCP connections in Globed Online, Geode Mods Update, GD Music Download and GD Online. Save each choice across restarts.
- Match categories using recent DNS results. With a configured session, keep unknown and shared destinations on WireGuard. UDP and local traffic stay direct.
- Show per-category TCP attempt counts and a routing log. Without a WireGuard configuration at launch, show direct TCP ping checks instead of counters.
- Check the WireGuard handshake and public IPv4 address through the tunnel from Traffic Controller. Restart the game to apply changes to WG Config.

## v1.1.0
- Add Geometry Dash 2.2091 compatibility metadata for Windows.
- Require Geode 6.0.0 or newer.
- Preserve existing GTC functionality and implementation.

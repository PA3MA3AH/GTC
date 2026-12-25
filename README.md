# GTC — Geode Traffic Controller

<img src="logo.png" width="128" alt="GTC logo" />

**v1.4.0-beta.6** · [Changelog](changelog.md) · [Technical guide, builds and tests](TESTING.md)

GTC lets you choose which Geometry Dash connections use WireGuard and which go directly to the internet. It runs inside the game, so other apps keep their usual network settings. The mod includes a WireGuard client powered by [BoringTun](https://github.com/cloudflare/boringtun).

## Requirements

- Geometry Dash **2.2091** for Windows x64 (also tested under Proton)
- Geode **6.1.0** and `geode.node-ids` **1.23.3** or newer
- For tunneling: a WireGuard profile with a tunnel IPv4 address and a server reachable over IPv4

## Getting started

1. With the game closed, put `jyste.gtc.geode` in the game's `geode/mods/` folder. To build the package yourself, follow the [build instructions](TESTING.md#build-instructions).
2. Launch the game and select the round **GTC** button at the bottom of the main menu. Without a profile, connections go directly to their destinations.
3. Open **WG Config**. Enter the client private key, tunnel IPv4 address, peer public key and endpoint (`host:port`). Add the preshared key if your peer uses one. Select **Save** and restart the game.
4. Run **Test Handshake** to check the peer, then **Tunnel IP** to see the public IPv4 address for a request through the tunnel.
5. Choose **WireGuard** or **Direct** for each category. GTC saves the choice and applies it to new connections. Reconnect to move an existing session to a different route.

## What you can route

| Category | Traffic |
| --- | --- |
| Globed Online | Multiplayer connections and optional UDP server pings and gameplay |
| Geode Mods Update | Geode catalog and update requests |
| GD Music Download | Music requests to recognized Newgrounds domains |
| GD Online | Online levels, searches and other game services |

The rows count TCP connection attempts. **Music CDN** checks the route to the audio server using an HTTP header request without downloading a song.

**Globed UDP is experimental and off by default.** To try it, enable **Globed UDP (experimental)** in GTC's Geode settings, restart the game and choose a route under **Globed Online**. Check the separate UDP counters for relay activity.

## Limits and privacy

- WireGuard carries IPv4 only. With a profile, unknown and shared TCP destinations use WireGuard. Native IPv6 connections assigned to WireGuard fail. An application can retry over IPv4.
- LAN traffic, system DNS and other mods' UDP stay direct. Some networking APIs can bypass the hooks. See [routing rules and limitations](TESTING.md#how-gtc-chooses-a-tcp-route).
- **Allowed IPs** is stored but does not control routing. **VLESS Config** can save a URI; VLESS tunneling is unavailable in this beta.
- Geode stores the profile locally. Keep keys private and redact addresses before sharing screenshots of the in-game log.

## License

GTC is licensed under the [GNU General Public License, version 3 only](LICENSE) (`GPL-3.0-only`). Third-party components retain their own licenses.

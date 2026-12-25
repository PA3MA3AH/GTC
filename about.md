# Geode Traffic Controller

**v1.4.0-beta.6** by **Jyste** for Geometry Dash 2.2091 on Windows.

Open **Traffic Controller** from the bottom row of the main menu. Save your WireGuard settings in **WG Config** and restart the game. Without a configuration at launch, traffic goes direct and the rows show TCP ping checks.

Choose **WireGuard** or **Direct** for Globed Online, Geode Mods Update, GD Music Download and GD Online. Choices are saved and apply to new TCP connections. The row counters show TCP attempts. Check the result in the game to confirm a request completed.

With a configured session, unknown and shared TCP destinations use WireGuard. The tunnel supports IPv4 only. System DNS lookups, local traffic and UDP port 53 stay direct. **VLESS Config** only saves a URI.

Use **Test Handshake** to check your WireGuard peer and **Tunnel IP** to see the exit IPv4 address for one request. **Music CDN** checks the route and HTTP status without downloading audio. The Geode log groups repeated connection messages. The in-game log can show IP addresses.

**Globed UDP (experimental)** is off by default. Change it in GTC's Geode settings and restart the game. With a WireGuard profile, **Globed Online** also controls ordinary Winsock UDP calls from the Globed DLL. Reconnect to change a connected socket's route. Server pings to multiple destinations use the current choice. The separate UDP counters show relay activity.

The relay accepts IPv4, including IPv4-mapped addresses, with up to 1,252 bytes of UDP payload. Other mods' UDP stays direct. Globed 2.3.1 successfully connected to the EU game server in Auto mode under Proton. QUIC is unverified.

If the DNS hooks fail, GTC locks the category buttons to WireGuard for TCP and enabled Globed UDP routing. If the UDP hooks fail, UDP stays direct.

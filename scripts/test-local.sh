#!/usr/bin/env bash
# Linux host checks: no game, Geode SDK, Wine or WireGuard profile needed.
set -euo pipefail
cd "$(dirname "$0")/.."

out=build-local-tests
mkdir -p "$out"
"${CXX:-c++}" -std=c++20 -O2 -DNDEBUG -pthread -Wall -Wextra \
    tests/categories.cpp -o "$out/categories"
"$out/categories"
echo "TCP categories: OK"

# The fake peer and TCP echo service use loopback only.
cargo_out="${CARGO_TARGET_DIR:-rust/gtcwg/target}"
cargo test --locked --offline --manifest-path rust/gtcwg/Cargo.toml --target-dir "$cargo_out"

# Force a fresh static library even when Cargo also built the test rlib.
cargo build --locked --offline --manifest-path rust/gtcwg/Cargo.toml --target-dir "$cargo_out"
"${CXX:-c++}" -std=c++20 -O2 -DNDEBUG -pthread -Wall -Wextra \
    -Ithird_party/gtcwg/include -Ithird_party/boringtun/include \
    tests/udp_session.cpp src/network/wg_tunnel.cpp "$cargo_out/debug/libgtcwg.a" \
    -ldl -o "$out/udp-session"
"$out/udp-session"

#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build-local-tests
export GTC_QUIC_HELPER="$PWD/build-local-tests/quic"
"${CXX:-c++}" -std=c++20 -O2 -Wall -Wextra -pthread tests/quic.cpp -o "$GTC_QUIC_HELPER" -lssl -lcrypto
cargo test --locked --offline --manifest-path rust/gtcwg/Cargo.toml \
    --test roundtrip quic_over_wireguard -- --ignored --exact --nocapture

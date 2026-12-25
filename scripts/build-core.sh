#!/usr/bin/env bash
# Builds rust/gtcwg into third_party/gtcwg/lib/win64/gtcwg.lib. Run before `geode build`.
# Requires: rustup target add x86_64-pc-windows-msvc && cargo install cargo-xwin
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/rust/gtcwg"
cargo xwin build --locked --release --target x86_64-pc-windows-msvc
mkdir -p "$ROOT/third_party/gtcwg/lib/win64"
cp "${CARGO_TARGET_DIR:-target}/x86_64-pc-windows-msvc/release/gtcwg.lib" "$ROOT/third_party/gtcwg/lib/win64/"
echo "OK: third_party/gtcwg/lib/win64/gtcwg.lib"

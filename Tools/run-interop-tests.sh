#!/usr/bin/env bash
# Runs the interoperability tests against Tools/InteropPeer (a local str0m peer).
# Build the peer first: cargo build --release --locked --manifest-path Tools/InteropPeer/Cargo.toml
# SWIFTRTC_PEER_PORT moves the peer off 18775/18776.
set -euo pipefail
cd "$(dirname "$0")/.."
peer=Tools/InteropPeer/target/release/swiftrtc-interop-peer
export SWIFTRTC_PEER_PORT="${SWIFTRTC_PEER_PORT:-18775}"

run() {
    local peer_env="$1"; shift
    env $peer_env "$peer" &
    local pid=$!
    sleep 1
    local status=0
    for switch in "$@"; do
        echo "== $switch"
        env "$switch=1" swift test --disable-sandbox || status=1
    done
    kill "$pid"; wait "$pid" 2>/dev/null || true
    return $status
}

run "" SWIFTRTC_INTEROP SWIFTRTC_NETWORK_INTEROP SWIFTRTC_VIDEO_RR SWIFTRTC_RTP_ONLY SWIFTRTC_DTLS_SERVER_INTEROP
# The host candidate tests need a peer that only answers the offer's own port.
run "SWIFTRTC_PEER_REQUIRE_OFFER_PORT=1" SWIFTRTC_HOST_CANDIDATES

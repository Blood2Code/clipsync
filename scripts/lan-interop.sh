#!/usr/bin/env bash
# Runs the Android core's same-network client against the real Mac agent code on this machine.
# Needs: Rust (source ~/.cargo/env), JDK 21, the Android SDK, and Gradle (see android-keyboard/CLIPSYNC.md).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
key="$(python3 -c "import json;print(json.load(open('$root/tests/vectors/lan.json'))['groupKeyHex'])")"
log="$(mktemp)"
cd "$root/agent"
cargo build --example lan_node >/dev/null 2>&1
"$root/agent/target/debug/examples/lan_node" "$key" >"$log" 2>&1 &
node=$!
trap 'kill $node 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do grep -q '^PORT ' "$log" && break; sleep 0.2; done
port="$(grep '^PORT ' "$log" | awk '{print $2}')"
echo "agent node on port $port"
cd "$root/android-keyboard"
CLIPSYNC_LAN_NODE_PORT="$port" gradle --offline :clipsync-core:testDebugUnitTest --tests '*LanInteropTest' --rerun-tasks -q
grep -q 'GOT android-1 apply=true hello from the phone client' "$log" && echo "OK: the agent received the phone's clip" || { echo "FAIL: the agent did not get the clip"; cat "$log"; exit 1; }
grep -q 'FETCHED 33333333-3333-3333-3333-333333333333 41943040 ok=true' "$log" && echo "OK: the agent fetched the phone's 40 MB blob intact" || { echo "FAIL: the agent did not fetch the blob"; cat "$log"; exit 1; }

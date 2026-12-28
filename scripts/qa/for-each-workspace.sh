#!/usr/bin/env bash
# Runs a cargo command in every workspace of this SDK.
#
# `connect`, the `connect-*` crates that carry a transport, `connector-mcp` and `sign-cli` are
# workspaces of their own: the webrtc and Scrypto trees pin `regex` to ranges that do not
# overlap, so they cannot resolve together. `cargo <anything>` at the root therefore does NOT
# see them, and a gate that only runs at the root silently exempts all of those crates, which ship too.
#
# `conformance/address` is one too, never published: it holds the official Radix library as the
# reference `radixdlt-address` is checked against, which must stay out of what ships.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

WORKSPACES=(. crates/connect crates/connect-auto crates/connect-iroh crates/connect-webrtc crates/connector-mcp crates/sign-cli conformance/address)

[ $# -eq 0 ] && { echo "usage: $0 <command> [args...]" >&2; exit 2; }

failed=()
for ws in "${WORKSPACES[@]}"; do
    echo "══ ${ws}: $* ══"
    (cd "$ws" && "$@") || failed+=("$ws")
done

if [ ${#failed[@]} -gt 0 ]; then
    printf '\nFAILED in %d workspace(s):\n' "${#failed[@]}" >&2
    printf '  - %s\n' "${failed[@]}" >&2
    exit 1
fi
echo
echo "OK in all ${#WORKSPACES[@]} workspaces."

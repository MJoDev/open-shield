#!/usr/bin/env bash
# Checks which address the proxy attributes a request to.
#
# The address is decided by nginx's real_ip module from the configuration
# docker-entrypoint.sh renders, so nothing short of the real image can test it.
# No engine or backend runs: requests end in a 502, and the address is read from
# the access log, which prints the same remote_addr the Lua hook sends to the
# engine.
#
# The container sits on a network inside 100.64.0.0/10, the range Railway's edge
# connects from. A request to its own address there arrives from a trusted peer;
# one to 127.0.0.1 arrives from a peer that is not.
#
#   ./scripts/test-real-ip.sh            builds the proxy image and tests it
#   OS_PROXY_IMAGE=name ./scripts/...    tests an image that already exists
set -euo pipefail

cd "$(dirname "$0")/.."

run="openshield-realip-$$"
image="${OS_PROXY_IMAGE:-}"
subnet="${OS_TEST_SUBNET:-100.64.77.0/24}"
peer="${subnet%.*}.10"
failures=0

cleanup() {
    docker rm -f "$run-railway" "$run-append" "$run-direct" >/dev/null 2>&1 || true
    docker network rm "$run" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [ -z "$image" ]; then
    image="open-shield-proxy:realip-test"
    docker build -q -t "$image" proxy >/dev/null
fi
docker network create --subnet "$subnet" "$run" >/dev/null

# start <name> [VAR=value...] — runs the proxy and waits until it answers.
start() {
    local name="$run-$1" args=() var
    shift
    for var in "$@"; do args+=(-e "$var"); done
    docker run -d --name "$name" --network "$run" --ip "$peer" \
        -e OS_BACKEND_URL=http://127.0.0.1:9 -e OS_ENGINE_URL=http://127.0.0.1:9 \
        ${args[@]+"${args[@]}"} "$image" >/dev/null
    for _ in $(seq 1 50); do
        if docker exec "$name" curl -fsS -o /dev/null \
            http://127.0.0.1/__openshield/health 2>/dev/null; then
            return
        fi
        sleep 0.2
    done
    echo "the proxy did not start:" >&2
    docker logs "$name" >&2
    exit 1
}

# check <name> <description> <expected ip> <host> [curl args...]
probe=0
check() {
    local name="$run-$1" description="$2" want="$3" host="$4" got=""
    shift 4
    probe=$((probe + 1))
    docker exec "$name" curl -sS -o /dev/null "$@" "http://$host/probe-$probe"
    for _ in $(seq 1 25); do
        got="$(docker logs "$name" 2>/dev/null \
            | sed -n "s|.*\"ip\":\"\([^\"]*\)\".*\"uri\":\"/probe-$probe\".*|\1|p")"
        [ -n "$got" ] && break
        sleep 0.2
    done
    if [ "$got" = "$want" ]; then
        printf '  ok    %s\n' "$description"
    else
        printf '  FAIL  %s: got "%s", want "%s"\n' "$description" "$got" "$want"
        failures=$((failures + 1))
    fi
}

client=203.0.113.50
forged=192.0.2.66

echo "Railway: X-Real-IP from 100.64.0.0/10"
start railway OS_TRUSTED_PROXY=100.64.0.0/10 OS_REAL_IP_HEADER=X-Real-IP
for hop in 152.233.23.193 152.233.23.194; do
    check railway "the client is resolved behind edge hop $hop" "$client" "$peer" \
        -H "X-Real-IP: $client" -H "X-Forwarded-For: $client, $hop"
done
check railway "a forged X-Forwarded-For entry is ignored" "$client" "$peer" \
    -H "X-Real-IP: $client" -H "X-Forwarded-For: $forged, $client, 152.233.23.194"
check railway "X-Forwarded-For is no fallback for a missing X-Real-IP" "$peer" "$peer" \
    -H "X-Forwarded-For: $forged"
check railway "an untrusted peer cannot name itself" 127.0.0.1 127.0.0.1 \
    -H "X-Real-IP: $forged" -H "X-Forwarded-For: $forged"
docker rm -f "$run-railway" >/dev/null

echo "Appending edge: the default header"
start append OS_TRUSTED_PROXY=100.64.0.0/10
check append "the right-most untrusted entry wins, forged headers do not" "$client" "$peer" \
    -H "X-Real-IP: $forged" -H "X-Forwarded-For: $forged, $client"
check append "a public edge hop is what the list names (why Railway differs)" \
    152.233.23.194 "$peer" -H "X-Forwarded-For: $client, 152.233.23.194"
docker rm -f "$run-append" >/dev/null

echo "Directly exposed: nothing trusted"
start direct OS_REAL_IP_HEADER=X-Real-IP
check direct "every header is ignored" "$peer" "$peer" \
    -H "X-Real-IP: $forged" -H "X-Forwarded-For: $forged"

if [ "$failures" -gt 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"

#!/usr/bin/env bash
# Installs cloudlogs2gelf on Ubuntu Server 24.04. Safe to run again.
#
#   sudo bash install.sh                 listen on the server's main address
#   sudo bash install.sh 127.0.0.1       listen locally only, for an SSH tunnel
#   sudo bash install.sh 10.0.0.5 9443   choose the address and the port
set -euo pipefail

fail() { echo "Error: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "run this script with sudo."
cd "$(dirname "$(readlink -f "$0")")"

. /etc/os-release
if [[ "${ID:-}" != ubuntu || "${VERSION_ID:-}" != 24.04 ]]; then
    echo "Warning: tested for Ubuntu 24.04, this is ${PRETTY_NAME:-unknown}."
fi

# An existing Docker is left as it is. Graylog may depend on it.
if ! command -v docker >/dev/null; then
    echo "Installing Docker from the Ubuntu repository..."
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -yq docker.io docker-compose-v2 docker-buildx
    systemctl enable --now docker
fi
docker info >/dev/null 2>&1 || fail "Docker is installed but not running."
docker compose version >/dev/null 2>&1 ||
    fail "the 'docker compose' plugin is missing. Install the one that matches your Docker."

if [[ -f .env && $# -eq 0 ]]; then
    echo "Keeping the existing .env."
else
    address="${1:-$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' || true)}"
    [[ -n "$address" ]] || fail "could not find the server's address. Run: sudo bash install.sh <address>"
    cat >.env <<EOF
BIND_ADDRESS=$address
ADMIN_PORT=${2:-8443}
HOSTNAMES=$address,$(hostname)
EOF
fi
value() { sed -n "s/^$1=//p" .env | tail -n 1; }
address="$(value BIND_ADDRESS)"
port="$(value ADMIN_PORT)"

running="$(docker ps -q --filter name='^cloudlogs2gelf$')"
if [[ -z "$running" ]] && [[ -n "$(ss -Hltn "sport = :$port")" ]]; then
    fail "port $port is already in use. Choose another: sudo bash install.sh $address 9443"
fi

echo "Building and starting the container..."
docker compose up -d --build

for _ in $(seq 60); do
    state="$(docker inspect -f '{{.State.Health.Status}}' cloudlogs2gelf 2>/dev/null || true)"
    [[ "$state" == healthy ]] && break
    sleep 1
done
if [[ "$state" != healthy ]]; then
    docker compose logs --tail 20
    fail "the container did not become healthy. Its log is above."
fi

code="$(docker logs --since "$(docker inspect -f '{{.State.StartedAt}}' cloudlogs2gelf)" cloudlogs2gelf 2>&1 |
    sed -n 's/^Setup code: //p' | tail -n 1)"
echo
echo "cloudlogs2gelf is running."
echo "  Open:       https://$address:$port"
if [[ -n "$code" ]]; then
    echo "  Setup code: $code"
fi
echo "The browser warns about the self-signed certificate. That is expected."

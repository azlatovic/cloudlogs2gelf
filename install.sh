#!/usr/bin/env bash
# Installs or updates cloudlogs2gelf on the Graylog server (Ubuntu). Safe to run again.
#
#   curl -fsSL https://raw.githubusercontent.com/azlatovic/cloudlogs2gelf/main/install.sh | sudo bash
#
#   ... | sudo bash -s -- 127.0.0.1       listen locally only, for an SSH tunnel
#   ... | sudo bash -s -- 192.0.2.5 9443  choose the address and the port
#
# From an unpacked copy: sudo bash install.sh [address] [port]
# CL2G_REF=<branch or tag> downloads another version than main.
set -euo pipefail

REPO=azlatovic/cloudlogs2gelf
TARGET=/opt/cloudlogs2gelf

fail() { echo "Error: $*" >&2; exit 1; }
value() { sed -n "s/^$1=//p" .env | tail -n 1; }

download() {
    local ref="${CL2G_REF:-main}" new
    command -v curl >/dev/null || fail "curl is missing. Run: apt-get install curl"
    new="$(mktemp -d "$TARGET.new-XXXXXX")"
    echo "Downloading $REPO ($ref)..."
    if ! curl -fsSL "https://codeload.github.com/$REPO/tar.gz/$ref" | tar -xz --strip-components=1 -C "$new"; then
        rm -rf "$new"
        fail "the download failed."
    fi
    # Settings stay. Keys and the database are in a Docker volume, not here.
    if [[ -f "$TARGET/.env" ]]; then cp -p "$TARGET/.env" "$new/.env"; fi
    rm -rf "$TARGET"
    mv "$new" "$TARGET"
    chmod 755 "$TARGET"
}

main() {  # Everything in a function: a download cut short runs nothing.
    [[ $EUID -eq 0 ]] || fail "run this script with sudo."
    local source="${BASH_SOURCE[0]:-}" here=""
    if [[ -n "$source" && -f "$source" ]]; then here="$(dirname "$(readlink -f "$source")")"; fi
    if [[ -n "$here" && -f "$here/compose.yaml" ]]; then
        cd "$here"
    else
        download
        cd "$TARGET"
    fi

    . /etc/os-release
    case "${ID:-} ${VERSION_ID:-}" in
        "ubuntu 24.04" | "ubuntu 26.04") ;;
        *) echo "Warning: made for Ubuntu 24.04 and 26.04, this is ${PRETTY_NAME:-unknown}." ;;
    esac

    # An existing Docker is left as it is. Graylog may depend on it.
    if ! command -v docker >/dev/null; then
        echo "Installing Docker from the Ubuntu repository..."
        # A fresh server is often still updating itself, so wait for the lock.
        apt-get -o DPkg::Lock::Timeout=600 update -q
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -yq \
            docker.io docker-compose-v2 docker-buildx
        systemctl enable --now docker
    fi
    docker info >/dev/null 2>&1 || fail "Docker is installed but not running."
    docker compose version >/dev/null 2>&1 ||
        fail "the 'docker compose' plugin is missing. Install the one that matches your Docker."

    local address port listen running state="" code
    if [[ -f .env && $# -eq 0 ]]; then
        echo "Keeping the existing .env."
    else
        address="${1:-$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' || true)}"
        [[ -n "$address" ]] || fail "could not find the server's address. Give it as the first argument."
        printf 'BIND_ADDRESS=%s\nADMIN_PORT=%s\nHOSTNAMES=%s,%s\n' \
            "$address" "${2:-8443}" "$address" "$(hostname)" >.env
    fi
    # A Graylog in a container can be reached only if its input listens on all of the container's addresses.
    if ! grep -q '^GRAYLOG_LISTEN=' .env; then
        listen=127.0.0.1
        if docker ps --format '{{.Ports}}' | grep -- ':12202->12202/tcp' >/dev/null; then listen=0.0.0.0; fi
        echo "GRAYLOG_LISTEN=$listen" >>.env
    fi
    address="$(value BIND_ADDRESS)"
    port="$(value ADMIN_PORT)"

    running="$(docker ps -q --filter name='^cloudlogs2gelf$')"
    if [[ -z "$running" ]] && [[ -n "$(ss -Hltn "sport = :$port")" ]]; then
        fail "port $port is already in use. Choose another: address and port are the two arguments."
    fi

    # 10001 is the user of the container, see Dockerfile.
    bash update.sh install 10001 ||
        echo "Warning: the update service could not be set up. Update with this command, not from the page."

    echo "Building and starting the container..."
    docker compose up -d --build </dev/null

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
}

main "$@"

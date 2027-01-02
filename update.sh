#!/usr/bin/env bash
# The update service of cloudlogs2gelf, run by systemd as root when the page asks for an update (cloudlogs2gelf-update.path).
#   update.sh install <user id of the container>   sets it up, called by the installer
#   update.sh                                      runs the newest installer from GitHub
# The container can write only to request/. Nothing in there is ever read: that the file exists is the whole request.
set -uo pipefail
NAME=cloudlogs2gelf
BASE=${UPDATE_BASE:-/var/lib/$NAME-update}
UNITS=${UPDATE_UNITS:-/etc/systemd/system}
BIN=${UPDATE_BIN:-/usr/local/sbin/$NAME-update}
URL=${UPDATE_URL:-https://raw.githubusercontent.com/azlatovic/$NAME/main/install.sh}

state() {      # state, message; written in full, then put in place
  local text
  text=$(printf %s "${2:-}" | tr -d '\\"' | tr -cd '[:print:]' | cut -c1-300)
  printf '{"state":"%s","at":%s,"message":"%s"}\n' "$1" "$(date +%s)" "$text" > "$BASE/status/.state" \
    && chmod 644 "$BASE/status/.state" && mv -f "$BASE/status/.state" "$BASE/status/state.json"
}

setup() {
  command -v systemctl >/dev/null && [ -d /run/systemd/system ] || { echo "  no systemd here: update with the command, not from the page"; return 0; }
  install -d -m 755 "$BASE" "$BASE/status" && install -d -m 700 -o "$1" "$BASE/request" || return 1
  install -m 755 "${BASH_SOURCE[0]}" "$BIN.new" && mv -f "$BIN.new" "$BIN" || return 1      # a running one keeps its old file
  cat > "$UNITS/$NAME-update.service" <<UNIT
[Unit]
Description=Update of $NAME, asked for on its page
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
Environment=HOME=/root
ExecStart=$BIN
TimeoutStartSec=3600
UNIT
  cat > "$UNITS/$NAME-update.path" <<UNIT
[Unit]
Description=Waits for an update request from the page of $NAME

[Path]
PathExists=$BASE/request/update

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload && systemctl enable --now "$NAME-update.path" >/dev/null 2>&1 || return 1
  : > "$BASE/status/ready"
}

run() {
  local dir log opts=()
  rm -rf "$BASE/request/update"
  [ ! -e "$BASE/request/update" ] || { state failed "The request could not be removed."; exit 1; }
  state running
  dir=$(mktemp -d); log=/var/log/$NAME-update.log
  trap 'rm -rf "$dir"' EXIT
  install -m 600 /dev/null "$log"      # the installer may print a first password
  if ! curl -fsSL -m 60 "$URL" -o "$dir/get.sh"; then state failed "The installer could not be downloaded."; exit 1; fi
  if bash "$dir/get.sh" ${opts[@]+"${opts[@]}"} > "$log" 2>&1 < /dev/null; then state ok; exit 0; fi
  state failed "$(grep -iE 'error' "$log" | tail -1 | sed 's/^ *//') Log on the server: $log"
  exit 1
}

main() { if [ "${1:-}" = install ]; then setup "$2"; else run; fi; }
main "$@"; exit

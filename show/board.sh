#!/bin/bash
# One-screen live board for video: the six drill tools run at the same time
# through the gate in enforce mode. Each row is filled from the gate log
# (matched by server name); the last line is `qday summary` of that log.
#   docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW \
#     --entrypoint bash qday-machine /opt/qday/show/board.sh
set -u
STATE=${QDAY_STATE:-/var/lib/qday}
LOG="$STATE/gate.jsonl"
W=/tmp/qday-board
export GIT_TERMINAL_PROMPT=0 NPM_CONFIG_UPDATE_NOTIFIER=false PIP_DISABLE_PIP_VERSION_CHECK=1

qday reset --state "$STATE" >/dev/null 2>&1
rm -rf "$W"; mkdir -p "$STATE" "$W"
qday on --enforce --state "$STATE" >/dev/null || exit 1

TOOLS=("git clone (https)" "pip install" "curl Anthropic API" "npm install" "curl Stripe API" "docker pull (CDN)")
SNIS=("github.com" "pypi.org files.pythonhosted.org" "api.anthropic.com" "registry.npmjs.org" "api.stripe.com" "production.cloudflare.docker.com")

run() {
  case "$1" in
    0) git clone -q --depth 1 https://github.com/octocat/Hello-World.git "$W/hello" ;;
    1) python3 -m venv "$W/venv" && "$W/venv/bin/pip" install -q --retries 0 --timeout 25 --no-cache-dir six==1.17.0 ;;
    2) curl -4 --http1.1 --max-time 25 -sS -o /dev/null https://api.anthropic.com/ ;;
    3) cd "$W" && npm init -y >/dev/null && npm install left-pad@1.3.0 --ignore-scripts --no-audit --no-fund --fetch-retries=0 --fetch-timeout=20000 --cache "$W/npm-cache" ;;
    4) curl -4 --http1.1 --max-time 25 -sS -o /dev/null https://api.stripe.com/ ;;
    5) curl -4 --http1.1 --max-time 25 -sS -o /dev/null https://production.cloudflare.docker.com/ ;;
  esac
}

for i in 0 1 2 3 4 5; do
  ( run "$i" >/dev/null 2>&1; echo $? > "$W/exit.$i" ) &
done

B=$'\033[1m'; R=$'\033[1;31m'; G=$'\033[1;32m'; D=$'\033[2m'; Y=$'\033[1;33m'; N=$'\033[0m'

kex() { # group the gate logged for this tool's server(s)
  local out="" s g
  for s in ${SNIS[$1]}; do
    g=$(jq -r --arg s "$s" 'select(.sni==$s) | if .group=="TLS1.2" then "TLS 1.2" else .group end' "$LOG" 2>/dev/null | tail -1)
    [ -n "$g" ] && out="$g"
  done
  printf '%s' "$out"
}

draw() {
  printf '\033[H\033[2J'
  printf '\n %sQ-DAY DRILL%s  every connection that is not post-quantum gets killed\n' "$B" "$N"
  printf ' %sa simulation; no curve is publicly broken%s\n\n' "$D" "$N"
  printf ' %s%-22s %-34s %-17s %s%s\n' "$D" "TOOL" "SERVER" "KEY EXCHANGE" "RESULT" "$N"
  local i e k srv
  for i in 0 1 2 3 4 5; do
    srv=${SNIS[$i]// /, }
    k=$(kex "$i")
    if [ -f "$W/exit.$i" ]; then
      e=$(cat "$W/exit.$i")
      if [ "$e" = 0 ]; then
        printf ' %-22s %-34s %s%-17s%s %s✓ works%s\n' "${TOOLS[$i]}" "$srv" "$G" "$k" "$N" "$G" "$N"
      else
        printf ' %-22s %-34s %s%-17s%s %s✗ killed%s\n' "${TOOLS[$i]}" "$srv" "$R" "$k" "$N" "$R" "$N"
      fi
    else
      printf ' %-22s %-34s %-17s %s…%s\n' "${TOOLS[$i]}" "$srv" "$k" "$D" "$N"
    fi
  done
}

while [ "$(ls "$W"/exit.* 2>/dev/null | wc -l)" -lt 6 ]; do draw; sleep 0.25; done
draw
qday off --state "$STATE" >/dev/null 2>&1
printf '\n %s%s%s\n' "$Y" "$(qday summary --state "$STATE" --spans /nonexistent | head -1)" "$N"
printf ' %sThe killed ones are the server'"'"'s choice. No laptop setting fixes them.%s\n' "$D" "$N"
sleep 4

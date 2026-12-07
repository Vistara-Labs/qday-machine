#!/bin/bash
# One-screen live board for video: six developer operations run at the same
# time through the gate in enforce mode. Each row's verdict comes from the gate
# log (matched by server name): "killed" only when the gate logged a kill for
# that server; a non-zero exit without one is shown as "failed", not blocked.
# The last line is `qday summary` of the same log.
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

TOOLS=("git clone (https)" "pip install" "Anthropic API" "npm install" "Stripe API" "Docker CDN (TLS)")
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

B=$'\033[1m'; R=$'\033[1;31m'; G=$'\033[1;32m'; D=$'\033[2m'; Y=$'\033[1;33m'; C=$'\033[1;36m'; M=$'\033[35m'; N=$'\033[0m'

# What the gate logged for tool $1: prints "<verdict> <group>" for its last line.
gate() {
  local s line out=""
  for s in ${SNIS[$1]}; do
    line=$(jq -r --arg s "$s" 'select(.sni==$s) | "\(.verdict) \(if .group=="TLS1.2" then "TLS-1.2" else .group end)"' "$LOG" 2>/dev/null | tail -1)
    [ -n "$line" ] && out="$line"
  done
  printf '%s' "$out"
}

banner() {
  local Q=$'\033[1;30;46m'
  printf '\n  %s  Q-DAY  %s   %s|ψ⟩ = α|classical⟩ + β|post-quantum⟩%s   %s→ measure every handshake%s\n' "$Q" "$N" "$M" "$N" "$D" "$N"
  printf '\n  %sfire drill:%s every connection that is not post-quantum gets killed\n' "$B" "$N"
  printf '  %sa simulation · no curve is publicly broken%s\n\n' "$D" "$N"
}

draw() {
  printf '\033[H\033[2J'
  banner
  printf '  %s%-19s %-33s %-16s %s%s\n' "$D" "OPERATION" "SERVER" "KEY EXCHANGE" "RESULT" "$N"
  local i g verdict group srv
  for i in 0 1 2 3 4 5; do
    srv=${SNIS[$i]// /, }
    g=$(gate "$i"); verdict=${g%% *}; group=${g#* }; group=${group/TLS-1.2/TLS 1.2}
    [ -z "$g" ] && group=""
    if [ ! -f "$W/exit.$i" ]; then
      printf '  %-19s %-33s %-16s %s⟳ running%s\n' "${TOOLS[$i]}" "$srv" "$group" "$D" "$N"
    elif [ "$verdict" = "kill" ]; then
      printf '  %-19s %-33s %s%-16s%s %s✗ killed%s\n' "${TOOLS[$i]}" "$srv" "$R" "$group" "$N" "$R" "$N"
    elif [ "$(cat "$W/exit.$i")" = 0 ]; then
      printf '  %-19s %-33s %s%-16s%s %s✓ works%s\n' "${TOOLS[$i]}" "$srv" "$G" "$group" "$N" "$G" "$N"
    else
      printf '  %-19s %-33s %-16s %s! failed (not the gate)%s\n' "${TOOLS[$i]}" "$srv" "$group" "$Y" "$N"
    fi
  done
}

while [ "$(ls "$W"/exit.* 2>/dev/null | wc -l)" -lt 6 ]; do draw; sleep 0.2; done
draw
qday off --state "$STATE" >/dev/null 2>&1
# One square per client connection the gate judged, in order.
sq=$(jq -r 'select(.protocol=="tls" or .protocol=="ssh") | .verdict' "$LOG" | while read -r v; do
  if [ "$v" = allow ]; then printf '%s■%s ' "$G" "$N"; else printf '%s■%s ' "$R" "$N"; fi; done)
printf '\n  %s  %s%s%s\n' "$sq" "$Y" "$(qday summary --state "$STATE" --spans /nonexistent | head -1)" "$N"
printf '  %sThe killed ones are the server'"'"'s choice. No laptop setting fixes them.%s\n' "$D" "$N"
sleep 4

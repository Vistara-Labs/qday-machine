#!/bin/bash
# One-screen drill for video: the same six tools as the tmux show, run one at
# a time through the gate in enforce mode. Every verdict line and the final
# count are printed by `qday explain` / `qday summary` from the gate log.
#   docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW \
#     --entrypoint bash qday-machine /opt/qday/show/simple.sh
set -u
STATE=${QDAY_STATE:-/var/lib/qday}
LOG="$STATE/gate.jsonl"
W=/tmp/qday-simple
export GIT_TERMINAL_PROMPT=0 NPM_CONFIG_UPDATE_NOTIFIER=false PIP_DISABLE_PIP_VERSION_CHECK=1

say() { printf '\n\033[1;37m%s\033[0m\n' "$*"; sleep 1.5; }

qday reset --state "$STATE" >/dev/null 2>&1
rm -rf "$W"; mkdir -p "$STATE" "$W"
: > "$STATE/spans.jsonl"

say "Q-DAY DRILL: every connection that is not post-quantum gets killed."
printf 'A simulation. No curve is publicly broken.\n'
qday on --enforce --state "$STATE" >/dev/null || exit 1
sleep 1

run() {
  local title="$1"; shift
  printf '\n\033[1;36m$ %s\033[0m\n' "$title"
  local from to ec
  from=$(wc -l < "$LOG" 2>/dev/null || echo 0)
  "$@" >/dev/null 2>&1; ec=$?
  to=$(wc -l < "$LOG")
  printf '{"tool":"%s","phase":"drill","from":%s,"to":%s}\n' "$title" "$from" "$to" >> "$STATE/spans.jsonl"
  if [ "$ec" -eq 0 ]; then printf '\033[1;32m  works\033[0m\n'; else printf '\033[1;31m  broken\033[0m\n'; fi
  qday explain --state "$STATE" --from "$from" --to "$to" | sed 's/^/  /'
  sleep 1.2
}

run "git clone https://github.com/octocat/Hello-World.git" \
  git clone -q --depth 1 https://github.com/octocat/Hello-World.git "$W/hello"
run "pip install six" \
  sh -c "python3 -m venv $W/venv && $W/venv/bin/pip install -q --retries 0 --timeout 25 --no-cache-dir six==1.17.0"
run "curl https://api.anthropic.com/" \
  curl -4 --http1.1 --max-time 25 -sS -o /dev/null https://api.anthropic.com/
run "npm install left-pad" \
  sh -c "cd $W && npm init -y >/dev/null && npm install left-pad@1.3.0 --ignore-scripts --no-audit --no-fund --fetch-retries=0 --fetch-timeout=20000 --cache $W/npm-cache"
run "curl https://api.stripe.com/" \
  curl -4 --http1.1 --max-time 25 -sS -o /dev/null https://api.stripe.com/
run "curl https://production.cloudflare.docker.com/" \
  curl -4 --http1.1 --max-time 25 -sS -o /dev/null https://production.cloudflare.docker.com/

qday off --state "$STATE" >/dev/null 2>&1
say "RESULT (from the gate log):"
qday summary --state "$STATE" --phase drill | head -1 | sed $'s/^/\033[1;33m/; s/$/\033[0m/'
printf '\nThe broken ones are a server choice, not a laptop setting.\n'
sleep 4

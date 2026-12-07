#!/bin/bash
# Six-pane Q-Day show. Every tally on screen is printed by `qday summary`
# or `qday explain`, which only format the gate log.
set -u

QDAY_BIN=${QDAY_BIN:-qday}
STATE=${QDAY_STATE:-/var/lib/qday}
export QDAY_STATE="$STATE"
export QDAY_LIBMARK=${QDAY_LIBMARK:-/usr/local/lib/libqdaymark.so}
mkdir -p "$STATE" /tmp/qday-panes /tmp/qday-work
LOG="$STATE/gate.jsonl"

if [ "${QDAY_RECORD:-}" != "" ] && [ "${QDAY_RECORDING:-}" != "1" ]; then
  export QDAY_RECORDING=1
  export LANG=${LANG:-C.UTF-8}
  export LC_ALL=${LC_ALL:-C.UTF-8}
  unset QDAY_RECORD_ONCE
  exec asciinema rec --overwrite -q --cols 180 --rows 48 --idle-time-limit 2 \
    -t "Q-Day Machine" -c "bash $(printf %q "$0")" "$QDAY_RECORD"
fi

setup_layout() {
  tmux kill-session -t qday 2>/dev/null || true
  tmux new-session -d -s qday -n show -x 180 -y 48
  tmux set-option -t qday status-style "bg=black,fg=white"
  tmux set-option -t qday status-left " Q-DAY "
  tmux set-option -t qday status-right " %H:%M:%S "
  tmux set-option -t qday status-interval 1
  tmux set-option -t qday pane-border-style "fg=white"
  tmux set-option -t qday pane-active-border-style "fg=white"
  tmux split-window -h -p 34 -t qday:0.0
  tmux split-window -h -p 50 -t qday:0.0
  tmux split-window -v -p 67 -t qday:0.0
  local bot mid botm
  bot=$(tmux list-panes -t qday -F '#{pane_index} #{pane_left} #{pane_top}' | awk '$2==0 {if ($3+0>max){max=$3+0; id=$1}} END{print id}')
  tmux split-window -v -p 50 -t "qday:0.$bot"
  mid=$(tmux list-panes -t qday -F '#{pane_index} #{pane_left} #{pane_top}' | awk '$2>0 && $2<110 && $3==0 {print $1; exit}')
  tmux split-window -v -p 67 -t "qday:0.$mid"
  botm=$(tmux list-panes -t qday -F '#{pane_index} #{pane_left} #{pane_top}' | awk '$2>0 && $2<110 {if ($3+0>max){max=$3+0; id=$1}} END{print id}')
  tmux split-window -v -p 50 -t "qday:0.$botm"
  # Column-major: left git/pip/anthropic, middle npm/stripe/docker, right ledger.
  mapfile -t ORDER < <(tmux list-panes -t qday -F '#{pane_left} #{pane_top} #{pane_index}' | sort -n -k1,1 -k2,2 | awk '{print $3}')
  local names=("git clone" "pip install" "curl api.anthropic.com" "npm install" "curl api.stripe.com" "docker registry CDN" "ledger")
  local i
  for i in 0 1 2 3 4 5; do
    : > "/tmp/qday-panes/$i"
    tmux send-keys -t "qday:0.${ORDER[$i]}" "tail -n +1 -F /tmp/qday-panes/$i" C-m
  done
  tmux send-keys -t "qday:0.${ORDER[6]}" "$QDAY_BIN follow --state $STATE" C-m
  printf '%s\n' "${ORDER[@]}" > /tmp/qday-panes/order
}

pane() {
  local n="$1"
  shift
  printf '%s\n' "$@" >> "/tmp/qday-panes/$n"
}

run_tool() {
  local n="$1" phase="$2" title="$3"
  shift 3
  pane "$n" "" "======== $phase: $title ========"
  local from=0
  if [ -f "$LOG" ]; then
    from=$(wc -l < "$LOG")
  fi
  local out ec
  out=$(mktemp)
  set +e
  "$@" >"$out" 2>&1
  ec=$?
  set -e
  if [ "$ec" -eq 0 ]; then
    pane "$n" "command finished"
  else
    pane "$n" "command failed"
  fi
  tail -n 8 "$out" | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' >> "/tmp/qday-panes/$n"
  rm -f "$out"
  set +e
  local to=0
  if [ -f "$LOG" ]; then
    to=$(wc -l < "$LOG")
  fi
  if [ "$phase" != "baseline" ]; then
    printf '{"tool":"%s","phase":"%s","from":%s,"to":%s}\n' "$title" "$phase" "$from" "$to" >> "$STATE/spans.jsonl"
    "$QDAY_BIN" explain --state "$STATE" --from "$from" --to "$to" >> "/tmp/qday-panes/$n"
  fi
}

git_clone() {
  local phase="$1"
  local dest="/tmp/qday-work/$phase/hello"
  rm -rf "$dest"
  mkdir -p "/tmp/qday-work/$phase"
  git clone --depth 1 https://github.com/octocat/Hello-World.git "$dest"
}

npm_install() {
  local phase="$1"
  local dest="/tmp/qday-work/$phase/npm"
  rm -rf "$dest"
  mkdir -p "$dest"
  (
    cd "$dest"
    npm init -y >/dev/null
    npm install left-pad@1.3.0 --ignore-scripts --no-audit --no-fund --fetch-retries=0 --fetch-timeout=20000 \
      --cache "/tmp/qday-work/$phase/npm-cache" --prefer-online
  )
}

pip_install() {
  local phase="$1"
  local dest="/tmp/qday-work/$phase/venv"
  rm -rf "$dest"
  python3 -m venv "$dest"
  "$dest/bin/pip" install --retries 0 --timeout 25 --no-cache-dir six==1.17.0
}

curl_url() {
  curl -4 --http1.1 --retry 0 --max-redirs 0 --max-time 25 -sS -o /dev/null "$1"
}

phase_tools() {
  local phase="$1"
  if [ -f "$STATE/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$STATE/env.sh"
  fi
  if [ -f "$STATE/explicit.env" ]; then
    # shellcheck disable=SC1090
    . "$STATE/explicit.env"
  fi
  run_tool 0 "$phase" "git clone" git_clone "$phase"
  run_tool 1 "$phase" "pip install" pip_install "$phase"
  run_tool 2 "$phase" "curl api.anthropic.com" curl_url "https://api.anthropic.com/"
  run_tool 3 "$phase" "npm install" npm_install "$phase"
  run_tool 4 "$phase" "curl api.stripe.com" curl_url "https://api.stripe.com/"
  run_tool 5 "$phase" "docker registry CDN" curl_url "https://production.cloudflare.docker.com/"
}

summarise() {
  local phase="$1"
  "$QDAY_BIN" summary --state "$STATE" --phase "$phase" \
    --json "$STATE/summary-$phase.json" > "$STATE/summary-$phase.txt"
}

main() {
  export GIT_TERMINAL_PROMPT=0
  export NPM_CONFIG_UPDATE_NOTIFIER=false
  export NPM_CONFIG_AUDIT=false
  export NPM_CONFIG_FUND=false
  export PIP_DISABLE_PIP_VERSION_CHECK=1
  export DEBIAN_FRONTEND=noninteractive
  "$QDAY_BIN" reset --state "$STATE" >/dev/null 2>&1 || true
  mkdir -p "$STATE"
  : > "$STATE/spans.jsonl"
  setup_layout
  sleep 0.4
  pane 0 "git clone https://github.com/octocat/Hello-World.git"
  pane 1 "pip install six  (pypi.org)"
  pane 2 "curl https://api.anthropic.com/"
  pane 3 "npm install left-pad  (registry.npmjs.org)"
  pane 4 "curl https://api.stripe.com/"
  pane 5 "curl https://production.cloudflare.docker.com/"

  if [ "${QDAY_MODE:-enforce}" = "observe" ]; then
    # Watch-only: same tools, gate logs classical handshakes and lets them finish.
    "$QDAY_BIN" on --state "$STATE"
    sleep 0.3
    phase_tools observe
    summarise observe
    sleep 4
    "$QDAY_BIN" off --state "$STATE" >/dev/null 2>&1 || true
    tmux kill-session -t qday 2>/dev/null || true
    return 0
  fi

  phase_tools baseline
  "$QDAY_BIN" on --enforce --state "$STATE"
  sleep 0.3
  phase_tools enforce
  summarise enforce
  "$QDAY_BIN" pqup --state "$STATE" > "$STATE/pqup.out"
  # shellcheck disable=SC1090
  [ -f "$STATE/env.sh" ] && . "$STATE/env.sh"
  phase_tools recover
  summarise recover
  sleep 2
  "$QDAY_BIN" off --state "$STATE" >/dev/null 2>&1 || true
  tmux kill-session -t qday 2>/dev/null || true
}

if [ -z "${TMUX:-}" ]; then
  main >"$STATE/driver.log" 2>&1 &
  driver=$!
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    tmux has-session -t qday 2>/dev/null && break
    sleep 0.1
  done
  tmux attach -t qday || true
  wait "$driver"
else
  main
fi

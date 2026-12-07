#!/bin/bash
# Run the six-pane show twice in a fresh network namespace with nftables
# REDIRECT. This is the path exercised when Docker is not installed.
# Usage: sudo bash scripts/run-netns.sh [/path/to/repo]
set -eu
REPO=${1:-$(cd "$(dirname "$0")/.." && pwd)}
ROOT=/var/lib/qday-root
NS=qdayns
OUT_IF=$(ip route get 1.1.1.1 | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root" >&2
  exit 1
fi

export PATH="/usr/local/go/bin:$PATH"
cd "$REPO"
CGO_ENABLED=0 go build -o "$REPO/qday" ./cmd/qday
CGO_ENABLED=0 go build -o "$REPO/pq-gate" ./cmd/pq-gate
CGO_ENABLED=0 go build -o "$REPO/pqup" ./cmd/pqup
gcc -shared -fPIC -O2 -o "$REPO/libqdaymark.so" "$REPO/c/mark.c" -ldl

install -d "$ROOT/usr/local/bin" "$ROOT/usr/local/lib" "$ROOT/qday" "$REPO/recordings"
install -m 0755 "$REPO/qday" "$REPO/pq-gate" "$REPO/pqup" "$ROOT/usr/local/bin/"
install -m 0755 "$REPO/libqdaymark.so" "$ROOT/usr/local/lib/libqdaymark.so"
# Bind the repo so the show script and recordings are the same files.
mkdir -p "$ROOT/qday" "$ROOT/proc" "$ROOT/dev" "$ROOT/dev/pts"
mountpoint -q "$ROOT/proc" || mount --bind /proc "$ROOT/proc"
mountpoint -q "$ROOT/dev" || mount --bind /dev "$ROOT/dev"
mountpoint -q "$ROOT/dev/pts" || mount --bind /dev/pts "$ROOT/dev/pts"
mountpoint -q "$ROOT/qday" || mount --bind "$REPO" "$ROOT/qday"

ip netns del "$NS" 2>/dev/null || true
ip link del veth-qday 2>/dev/null || true
ip netns add "$NS"
ip link add veth-qday type veth peer name veth-ns
ip link set veth-ns netns "$NS"
ip addr add 10.99.0.1/24 dev veth-qday
ip link set veth-qday up
ip netns exec "$NS" ip addr add 10.99.0.2/24 dev veth-ns
ip netns exec "$NS" ip link set veth-ns up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip route add default via 10.99.0.1
ip netns exec "$NS" sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null
ip netns exec "$NS" sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null
sysctl -w net.ipv4.ip_forward=1 >/dev/null
iptables -t nat -C POSTROUTING -s 10.99.0.0/24 -o "$OUT_IF" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s 10.99.0.0/24 -o "$OUT_IF" -j MASQUERADE
# This VM's filter table is iptables-legacy, whose FORWARD policy is DROP.
# nft/iptables-nft accept is not enough on its own.
if iptables-legacy -S FORWARD >/dev/null 2>&1; then
  iptables-legacy -C FORWARD -i veth-qday -j ACCEPT 2>/dev/null || \
    iptables-legacy -I FORWARD 1 -i veth-qday -j ACCEPT
  iptables-legacy -C FORWARD -o veth-qday -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
    iptables-legacy -I FORWARD 1 -o veth-qday -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  iptables-legacy -t nat -C POSTROUTING -s 10.99.0.0/24 ! -o veth-qday -j MASQUERADE 2>/dev/null || \
    iptables-legacy -t nat -A POSTROUTING -s 10.99.0.0/24 ! -o veth-qday -j MASQUERADE
fi

echo "nameserver 1.1.1.1" > "$ROOT/etc/resolv.conf"
echo "nameserver 8.8.8.8" >> "$ROOT/etc/resolv.conf"

echo "netns up via $OUT_IF"
ip netns exec "$NS" curl -4 -fsS -o /dev/null --max-time 20 https://example.com
echo "egress ok"

run_once() {
  local n="$1"
  # asciinema allocates the pty tmux attach needs, including on the second run.
  ip netns exec "$NS" chroot "$ROOT" env \
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    HOME=/root \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    QDAY_BIN=/usr/local/bin/qday \
    QDAY_STATE=/var/lib/qday \
    QDAY_LIBMARK=/usr/local/lib/libqdaymark.so \
    QDAY_RECORD="/qday/recordings/qday-run$n.cast" \
    TERM=xterm-256color \
    bash /qday/show/drive.sh
  cp "$ROOT/var/lib/qday/summary-enforce.json" "$REPO/recordings/enforce-run$n.json"
  cp "$ROOT/var/lib/qday/summary-recover.json" "$REPO/recordings/recover-run$n.json"
  cp "$ROOT/var/lib/qday/driver.log" "$REPO/recordings/driver-run$n.log" || true
  cp "$ROOT/var/lib/qday/gate.jsonl" "$REPO/recordings/gate-run$n.jsonl" || true
  cp "$ROOT/var/lib/qday/pqup.out" "$REPO/recordings/pqup-run$n.txt" || true
}

run_once 1
# Second run from a clean gate: drive.sh resets state itself.
run_once 2

REPO="$REPO" python3 - <<'PY'
import json, os, pathlib, sys
repo = pathlib.Path(os.environ["REPO"]) / "recordings"
def load(name):
    return json.loads((repo/name).read_text())
a, b = load("enforce-run1.json"), load("enforce-run2.json")
c, d = load("recover-run1.json"), load("recover-run2.json")
def verdicts(rep):
    # Anycast addresses change between runs. The verdict is the group and the decision.
    tools=[]
    for t in rep["tools"]:
        lines=[]
        for l in t["lines"] or []:
            lines.append({k: l[k] for k in ("sni","protocol","group","verdict","reason")})
        lines.sort(key=lambda row: json.dumps(row, sort_keys=True))
        tools.append({"tool": t["tool"], "status": t["status"], "lines": lines})
    tools.sort(key=lambda t: t["tool"])
    return {"tools": tools, "counts": rep["counts"]}
def same(x, y, label):
    sx, sy = verdicts(x), verdicts(y)
    if sx != sy:
        print(label, "DIFFER")
        print("run1", json.dumps(sx, indent=2)[:4000])
        print("run2", json.dumps(sy, indent=2)[:4000])
        return False
    print(label, "identical")
    print(json.dumps(sx["counts"]))
    return True
ok = same(a, b, "enforce") and same(c, d, "recover")
sys.exit(0 if ok else 1)
PY
echo "netns runs done"

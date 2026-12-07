#!/bin/bash
# Short demo: your Mac's own ssh to GitHub through the qday gate (enforce),
# before and after one line of ssh config. Run on the Mac, not in the container.
# Needs: the qday-machine image, a GitHub SSH key in your agent, nc.
# Record it:  asciinema rec --cols 100 --rows 30 -c "bash show/ssh-fix-demo.sh" ssh-fix.cast
set -u
GATE=qday-sshgate-demo
PC='ProxyCommand=nc -X connect -x 127.0.0.1:18443 %h %p'

say()  { printf '\n\033[1;37m# %s\033[0m\n' "$*"; sleep 1.2; }
show() { printf '\033[1;36m$ %s\033[0m\n' "$*"; sleep 0.8; }
# Hide the GitHub username in "Hi <user>!".
redact() { sed -E 's/Hi [^!]+!/Hi <you>!/'; }

docker rm -f "$GATE" >/dev/null 2>&1
docker run -d --name "$GATE" -p 127.0.0.1:18443:18443 qday-machine gate --listen 0.0.0.0:18443 >/dev/null
sleep 1.5

say "A gate is running. It kills any SSH connection whose key exchange is not post-quantum."
say "1. Stock macOS ssh to GitHub:"
show "ssh -T git@github.com"
ssh -vv -T -o BatchMode=yes -o "$PC" git@github.com 2>&1 \
  | grep -E 'kex: algorithm|successfully authenticated|Connection closed' | redact
printf '\033[31mgate: %s\033[0m\n' "$(docker exec "$GATE" tail -1 /var/lib/qday/gate.jsonl | jq -r '"\(.group) -> \(.verdict)"')"
sleep 2

say "Why: Apple's /etc/ssh/crypto.conf puts classical P-256 first."
show "cat /etc/ssh/crypto.conf | grep Kex"
grep -i kex /etc/ssh/crypto.conf
sleep 2

say "2. The fix, one line in ~/.ssh/config under Host github.com:"
printf '   KexAlgorithms ^mlkem768x25519-sha256\n'
sleep 1.5
show "ssh -o KexAlgorithms=^mlkem768x25519-sha256 -T git@github.com"
ssh -vv -T -o BatchMode=yes -o "$PC" -o 'KexAlgorithms=^mlkem768x25519-sha256' git@github.com 2>&1 \
  | grep -E 'kex: algorithm|successfully authenticated' | redact
printf '\033[32mgate: %s\033[0m\n' "$(docker exec "$GATE" tail -1 /var/lib/qday/gate.jsonl | jq -r '"\(.group) -> \(.verdict)"')"
sleep 2

say "3. Real git, same fix:"
show "git clone git@github.com:octocat/Hello-World.git"
tmp=$(mktemp -d)
GIT_SSH_COMMAND="ssh -o BatchMode=yes -o '$PC' -o KexAlgorithms=^mlkem768x25519-sha256" \
  git clone -q --depth 1 git@github.com:octocat/Hello-World.git "$tmp/hello" && echo "cloned: $(ls "$tmp/hello")"
rm -rf "$tmp"
printf '\033[32mgate: %s\033[0m\n' "$(docker exec "$GATE" tail -1 /var/lib/qday/gate.jsonl | jq -r '"\(.group) -> \(.verdict)"')"
sleep 2

say "Post-quantum key exchange to GitHub, today, with one line of config."
sleep 2
docker rm -f "$GATE" >/dev/null 2>&1

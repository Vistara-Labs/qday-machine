# qday-machine

**Which of the servers your tools depend on would still work if classical key exchange were switched off? Find out in one command, and make git post-quantum with one line of config.**

![qday demo: six developer tools through a post-quantum gate, then git over SSH fixed with one line](docs/demo.gif)

## Check your own project

No Docker needed. qday is a single Go binary:

```bash
go install github.com/Vistara-Labs/qday-machine/cmd/qday@latest

qday scan .                                # the services this project depends on
qday scan --git                            # 133 common developer endpoints, plus git hosts over SSH
qday scan api.stripe.com ssh://github.com  # anything you name; --hosts file.txt for a list
qday scan . --share                        # a short summary you can post
```

`qday scan .` reads `package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml`, lockfiles, `.npmrc`, Dockerfiles, compose files and git remotes. From those it works out the registries, API hosts (from known SDKs such as `stripe`, `openai`, `@sentry/*` and `boto3`) and git servers the project talks to. It never opens `.env` files or key files, and it skips `node_modules` and `vendor`. It sends one handshake per endpoint and nothing else: TLS stops after the handshake, and SSH stops after reading the server's list of key exchanges.

```
# excerpt, from a test project
classical     api.stripe.com            TLS1.3  X25519          <- package.json (stripe)
classical     production.cloudflare.docker.com  TLS1.2  X25519  <- Dockerfile
post-quantum  api.anthropic.com         TLS1.3  X25519MLKEM768  <- api/requirements.txt (anthropic)
post-quantum  registry.npmjs.org        TLS1.3  X25519MLKEM768  <- package.json
post-quantum  ssh://github.com          SSH     mlkem768x25519-sha256  <- .git/config
```

Other output formats: `--json`, `--markdown`, and `--fail-on-classical`, which exits 3 when anything is classical.

## Run the drill

The drill blocks every classical handshake on a dev box and shows which tools break. It runs in a container because it rewrites the container's firewall:

```bash
docker buildx build --platform linux/arm64 -t qday-machine --load . && \
docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW qday-machine
```

(Intel Mac or amd64 Linux: `--platform linux/amd64`. Watch-only, nothing killed: add `on` at the end.)

The GIF above is the one-screen board, which runs all six tools at once:

```bash
docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW --entrypoint bash qday-machine /opt/qday/show/board.sh
```

Six everyday tools run through a gate: `git clone`, `pip install`, `npm install`, and `curl` to Anthropic, Stripe and Docker's registry CDN. The gate resets every TLS or SSH connection that did not negotiate a post-quantum hybrid key exchange (ML-KEM, or sntrup for SSH). `pqup` then applies the fixes that are possible from the client side and the tools run again. Every number on screen is counted from the gate's log.

From an Apple M4 Pro on 7 December 2026 ([`results/mac-2026-12-07/`](results/mac-2026-12-07/)):

| UTC | Result |
|---|---|
| 14:29 and 20:30 | `3 of 7 connections post-quantum end to end; 4 blocked by GitHub, npm, Stripe, Docker` |
| 21:09 | `4 of 7 connections post-quantum end to end; 3 blocked by GitHub, Stripe, Docker` |

**npm's registry switched to post-quantum on 7 December.** From this network it answered with TLS 1.2 at 20:30 UTC and negotiated `X25519MLKEM768` by 21:05 UTC. `registry.yarnpkg.com` was also TLS 1.2 at 14:30 UTC and post-quantum by 21:07 UTC (it was not checked at 20:30). The scoreboard (below) exists to catch changes like this.

At 21:09, pip (pypi.org, files.pythonhosted.org), npm and api.anthropic.com negotiated `X25519MLKEM768`. github.com over HTTPS chose `secp256r1`, api.stripe.com chose `x25519`, and production.cloudflare.docker.com only speaks TLS 1.2. No client setting changes what a server chooses.

## In CI

```yaml
- uses: actions/checkout@v4
- uses: Vistara-Labs/qday-machine@v1
  with:
    fail-on-classical: false   # true to fail the build
```

It writes a table to the job summary and a warning for each classical endpoint, with the file that named it.

## Scoreboard

[`scoreboard/`](scoreboard/) is a static page fed by a daily GitHub Actions scan (`.github/workflows/scoreboard.yml`). It shows the latest result for every endpoint, what changed since the previous scan, and per-endpoint history. Each snapshot records its vantage point. The first two snapshots come from the Mac run above, and they show the npm and Yarn registries switching.

## Caveats

- **This is a simulation.** It shows what a machine would look like if classical key exchange stopped being acceptable. It does not show that X25519, P-256 or any other curve is broken. **No elliptic curve is publicly known to be broken.**
- **Key exchange only.** Post-quantum here means the session keys were agreed with ML-KEM, which is what protects recorded traffic from later decryption. Certificates, SSH host keys and signatures are still classical on every endpoint tested.
- The gate is a policy filter and does not decrypt anything. It reads the key-exchange group that TLS 1.3 (ServerHello `key_share`) and SSH (both KEXINITs) already send in the clear, then splices the connection or resets it before the handshake finishes.
- A connection counts as post-quantum only if ML-KEM (or sntrup for SSH) was negotiated on the real end-to-end connection. `pqup --shield-local` wraps a connection in a loopback ML-KEM hop, but the last hop to the server stays classical, so those connections are labeled and not counted.
- Results depend on the network and the day. CDNs and anycast can answer differently from different places, and servers change: npm changed during the run above.
- Only TCP is gated. UDP 443 is rejected so QUIC falls back to TCP.

Why it matters: traffic recorded today can be stored and decrypted later if classical key exchange is ever broken ("harvest now, decrypt later"). A post-quantum key exchange closes that gap, and many servers already offer one.

## The fix that works today: git over SSH

GitHub's HTTPS endpoint is classical, but its SSH endpoint negotiates `mlkem768x25519-sha256` when the client offers it. Stock macOS does not offer it first. Apple ships `/etc/ssh/crypto.conf` with `KexAlgorithms ^ecdh-sha2-nistp256`, so on macOS 15.5 with OpenSSH 9.9p2, `ssh git@github.com` negotiates classical `ecdh-sha2-nistp256` even though the client supports ML-KEM.

Add this to `~/.ssh/config`. It needs OpenSSH 9.9 or later; check with `ssh -Q kex | grep mlkem`:

```
Host github.com
  KexAlgorithms ^mlkem768x25519-sha256
```

Check it:

```bash
ssh -vv -T git@github.com 2>&1 | grep -E 'kex: algorithm|successfully authenticated'
# debug1: kex: algorithm: mlkem768x25519-sha256
# Hi <you>! You've successfully authenticated, ...
```

Then switch HTTPS remotes to SSH, either per repo (`git remote set-url origin git@github.com:owner/repo.git`) or globally (`git config --global url."git@github.com:".insteadOf "https://github.com/"`, which also rewrites other tools' GitHub HTTPS URLs).

This was tested through the gate from the Mac's own `ssh`, with the gate as a local CONNECT proxy so the key never left the Mac:

| | Negotiated | Gate |
|---|---|---|
| stock macOS `ssh -T git@github.com` | ecdh-sha2-nistp256 | kill |
| with `KexAlgorithms ^mlkem768x25519-sha256` | mlkem768x25519-sha256 | allow, key accepted |
| `git clone git@github.com:octocat/Hello-World.git`, same option | mlkem768x25519-sha256 | allow, clone succeeded |

Log: [`results/mac-2026-12-07/git-over-ssh/`](results/mac-2026-12-07/git-over-ssh/). To repeat it against your own machine:

```bash
docker run -d --name qday-sshgate -p 127.0.0.1:18443:18443 qday-machine gate --listen 0.0.0.0:18443
ssh -vv -T -o 'ProxyCommand=nc -X connect -x 127.0.0.1:18443 %h %p' git@github.com 2>&1 | grep 'kex: algorithm'
docker exec qday-sshgate cat /var/lib/qday/gate.jsonl
docker rm -f qday-sshgate
```

Inside the container, `pqup` does the same thing: it puts ML-KEM at the head of OpenSSH's defaults (`KexAlgorithms ^mlkem768x25519-sha256,...`) and rewrites GitHub/GitLab HTTPS remotes to SSH only when `ssh -vv` both negotiates ML-KEM and gets a key accepted. The container has no key, so it prints the check (`ssh -T git@github.com`), `ssh-keygen -t ed25519` and the settings URL instead.

---

## Run it on a Mac

Apple Silicon and Intel both run a Linux image. The Dockerfile builds static Go binaries and compiles `libqdaymark.so` inside Debian 13, so the image is whatever architecture you ask Docker for. `docker-bake.hcl` lists `linux/amd64` and `linux/arm64`. `linux/arm64` was run on an Apple M4 Pro (Colima 0.8.1, Docker engine 27.4.0) and `linux/amd64` in a Linux network namespace on a cloud VM.

Any Docker engine works: Docker Desktop, OrbStack or Colima (`colima start`). On Apple Silicon, build `linux/arm64`; you don't need Rosetta.

```bash
git clone <this-repo> qday-machine && cd qday-machine
docker buildx build --platform linux/arm64 -t qday-machine --load .
docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW qday-machine        # drill
docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW qday-machine on     # watch only
```

The drill sizes its tmux layout for 180x48. A smaller terminal still works but the panes wrap.

To save the results, drop `--rm`, name the container, and copy the state out. The state directory also holds a generated CA key and tunnel key, so copy only the files you want:

```bash
docker run --name qday-drill -it --cap-add=NET_ADMIN --cap-add=NET_RAW qday-machine
docker cp qday-drill:/var/lib/qday/gate.jsonl .
docker cp qday-drill:/var/lib/qday/spans.jsonl .
docker run --rm -v "$PWD":/var/lib/qday -w /var/lib/qday qday-machine report --state /var/lib/qday   # writes qday-report.png
docker run --rm qday-machine scan
```

### If something fails

| What you see | What to do |
|---|---|
| `nftables redirect failed` or `Operation not permitted` | The container was started without `--cap-add=NET_ADMIN`. Add `--cap-add=NET_RAW` as well. |
| `exec format error` | The image is the other CPU. Rebuild with `--platform linux/arm64` on Apple Silicon, or `linux/amd64` on Intel. |
| `Cannot connect to the Docker daemon` | Docker Desktop, OrbStack or Colima is not running. |
| Build asks to create a builder | Run `docker buildx create --use --name qday` once, then rerun the build. |
| `qday report` prints `0 of 0 connections` | The bind mount is empty. Colima shares only your home directory by default, so run the command from a directory under `~`. |
| `permission denied (publickey)` after pqup | Expected: the container has no GitHub SSH key. See "The fix that works today" for testing your own key from the Mac. |

`qday on --explicit` skips nftables and runs an HTTP CONNECT proxy instead. It answers in the client's HTTP version, so BSD/macOS `nc -X connect` works as an ssh `ProxyCommand`.

## What the gate allows

Codepoints are from the IANA TLS Supported Groups registry (`tls-parameters-8`), retrieved 7 December 2026.

| Group | Codepoint | Verdict |
|---|---|---|
| X25519MLKEM768 | 4588 / 0x11EC | allow |
| SecP256r1MLKEM768 | 4587 / 0x11EB | allow |
| SecP384r1MLKEM1024 | 4589 / 0x11ED | allow |
| MLKEM1024 | 514 / 0x0202 | allow |
| MLKEM512, MLKEM768, and the other current IANA ML-KEM hybrids (4585, 4586, 4590, 4591) | | allow |
| x25519 (29), secp256r1 (23), and the other classical groups | | kill |
| TLS 1.2, or a handshake that does not parse | | kill |

For SSH the gate allows `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, and the legacy wire name `sntrup761x25519-sha512@openssh.com`. OpenSSH's `ext-info-*` and `kex-strict-*` markers are skipped because they are not key exchanges. The negotiated algorithm is the first real one on the client's list that the server also offers (RFC 4253).

The obsolete Kyber draft codepoints (25497, 25498) are not allowed.

## pqup

`pqup` reads the gate log and claims an end-to-end fix only when the bytes on the internet use a post-quantum group.

1. Puts the PQ hybrids this `ssh` supports at the head of OpenSSH's default `KexAlgorithms` (`^` syntax). It does not list the rest of `ssh -Q kex`, because that would re-enable SHA-1 groups OpenSSH turns off by default.
2. Runs `ssh -vv` to github.com and gitlab.com. If the negotiated algorithm is ML-KEM or sntrup and `ssh` actually authenticates, it rewrites `https://github.com/` or `https://gitlab.com/` to SSH. Without a key it prints the check and the setup steps and leaves the remote alone.
3. If system OpenSSL knows `X25519MLKEM768`, writes `OPENSSL_CONF` so curl, git's libcurl and Python offer it. That changes the client only; a server that speaks only X25519 or TLS 1.2 is unchanged. Node 20's bundled OpenSSL cannot offer the group, and pqup says so.
4. Names the hosts that stayed classical. Those vendors are the ones holding the tool back.

`qday pqup --shield-local` is off unless you pass it. It routes those hosts through a loopback TLS hop restricted to `X25519MLKEM768` (Go `crypto/tls`), and the exit then dials the origin. The original TLS is copied, not decrypted. The ledger reports these as a local-hop shield and leaves them out of the post-quantum count.

## The show

`qday show` is the drill: six panes plus a ledger.

| git clone https://github.com/... | npm install | who is holding you back |
| pip install | curl https://api.stripe.com | |
| curl https://api.anthropic.com | curl https://production.cloudflare.docker.com | |

It runs a baseline, then the gate (`qday on --enforce`), then `pqup`, then the same tools again.

`qday report` prints a card and writes `qday-report.png`. The card counts the same connections as the drill ledger (the last phase in `spans.jsonl`) and shows vendor names, groups, the ledger sentence and the date. It has no paths and no addresses; an SSH server shows up as `ssh server (name not on the wire)`.

`qday scan` handshakes the developer endpoint list in `internal/scan/endpoints.go` and prints which endpoints are classical (`--full` prints every result). Concurrency is at most 32, and it sends no application data.

Recordings are asciinema casts. `show/export_frames.py cast frames/ --fps 2` turns one into a PNG sequence plus `manifest.json` for a Remotion `<Img>` composition. It needs `pyte` and `pillow`, uses DejaVu Sans Mono or macOS Menlo, and `QDAY_FONT` overrides the font.

```tsx
import { Img, staticFile, useCurrentFrame } from "remotion";

export const QDay = () => {
  const frame = useCurrentFrame();
  const name = `frames/frame_${String(frame).padStart(5, "0")}.png`;
  return <Img src={staticFile(name)} />;
};
```

Set the composition fps to the `fps` field in `manifest.json`.

## Log line

```json
{"time":"2026-12-07T09:30:00.000Z","dest":"140.82.112.3:443","sni":"github.com","protocol":"tls","group":"x25519","group_id":"0x001D","verdict":"kill","reason":"classical-only key exchange x25519"}
```

`verdict` is `allow`, `kill`, `classical` (observe mode), `error`, `tunnel`, or `labeled-classical`. A line with `protocol` `tunnel-last-hop` is the exit's view of the real server and is not counted as a client connection.

## Tests

```bash
go test ./...
```

The tests run on macOS and Linux. The transparent gate itself, which uses SO_ORIGINAL_DST and SO_MARK, is Linux-only and runs in the container. `internal/tlshello` builds real `crypto/tls` handshakes for X25519, P-256, TLS 1.2, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and MLKEM1024, keeps the server's bytes, and checks the parser against `ConnectionState.CurveID`. Synthetic ServerHellos cover the same groups, including a HelloRetryRequest followed by a real ServerHello. The SSH tests cover ML-KEM, sntrup (both wire names), a classical-only negotiation, and OpenSSH's pseudo-algorithms. The CONNECT tests cover HTTP/1.0 (nc) and HTTP/1.1 (curl) clients.

## Measured runs

**Apple M4 Pro, 7 December 2026:** see [`results/mac-2026-12-07/`](results/mac-2026-12-07/) for the full gate logs, the asciinema recording (`drill.cast`), the report card, the scan, and the git-over-SSH test.

**US cloud VM, 7 December 2026:** two clean passes of `show/drive.sh` in a Linux network namespace with nftables `redirect` (`scripts/run-netns.sh`), using a Debian 13 rootfs with the same OpenSSL 3.5 / OpenSSH 10 packages the Dockerfile installs. Docker was not available on that VM. Run 1's gate log covers `2026-12-07T10:30:22.382981337Z` through `2026-12-07T10:30:28.191034315Z`. Groups, verdicts, reasons and counts matched between the two passes.

```
3 of 8 connections post-quantum end to end; 5 blocked by GitHub, npm, Stripe, Docker
```

The only difference from the Mac run is that npm opened two connections to registry.npmjs.org in the recover phase instead of one, and both were killed. `qday scan`: `35 classical, 97 post-quantum end to end, 1 unreachable` (`recordings/scan.txt`). Files: `recordings/`, with frames at 2 fps in `recordings/frames/`.

## License

MIT. See [LICENSE](LICENSE).

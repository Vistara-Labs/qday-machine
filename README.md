# qday

Stripe's API still answers with classical X25519. On 11 December 2026, 1 of 2 handshakes Node made from this machine was classical; api.anthropic.com negotiated X25519MLKEM768 ([`results/watch-2026-12-11/`](results/watch-2026-12-11/)).

See which connections any command makes, and which of them use post-quantum key exchange.

    qday watch -- npm install

![Receipt from Node on 11 December 2026: 1 of 2 handshakes post-quantum, api.stripe.com classical X25519](docs/watch-receipt.png)

It runs a local proxy, reads the key-exchange group each server picks (visible in the clear in TLS 1.3), and decrypts nothing.

Install, no Docker, no root, no Go:

```bash
curl -fsSL https://raw.githubusercontent.com/Vistara-Labs/qday-machine/main/install.sh | sh
qday watch -- npm install
```

The script downloads a release binary (darwin-arm64, darwin-amd64, linux-amd64, linux-arm64) into `~/.local/bin`. `.goreleaser.yaml` builds those archives. A release has not been published from this change, so the script 404s until a tag is cut. Until then, with Go 1.27: `go build -o qday ./cmd/qday`.

Honest caveats: observation only. No curve is publicly broken. Tools that ignore HTTPS_PROXY show as blind spots, not passes. A classical group means that is what was negotiated; if the client never offered a post-quantum group, the receipt says so, and that is not proof the server would refuse one. A server's choice can't be fixed from your laptop. For GitHub, switching git to SSH negotiates mlkem768x25519-sha256 on OpenSSH 9.9+ (`KexAlgorithms ^mlkem768x25519-sha256` under `Host github.com`). OpenSSH 9.6 on this machine negotiated `sntrup761x25519-sha512@openssh.com` instead, which is also a post-quantum hybrid.

## Scan a project

**Which of your dependencies actually use post-quantum key exchange?**

qday checks from your machine. Point it at a project and it tells you which connections negotiate a post-quantum hybrid key (ML-KEM), which stay classical, and which it couldn't reach. It makes one handshake per endpoint. It does not install packages, log in anywhere, or change your network settings.

![qday fire drill: six developer tools through a post-quantum gate, then git over SSH fixed with one line](docs/demo.gif)

Go 1.27+, macOS or Linux. No Docker, account or API key needed.

```bash
go install github.com/Vistara-Labs/qday-machine/cmd/qday@v1.0.0
qday scan registry.npmjs.org api.stripe.com ssh://github.com
```

If your shell can't find `qday`, it is in `$(go env GOPATH)/bin`.

Then, from a repository you trust:

```bash
qday scan .            # endpoints this project depends on
qday scan . --full     # also list the post-quantum ones, with the file that named each
qday scan . --share    # counts only, safe to post
qday scan --git        # 133 common developer endpoints plus git hosts over SSH
```

From a small test project (`package.json` with `stripe` and `openai`, `requirements.txt` with `anthropic`, a Dockerfile, a GitHub remote), on 7 December 2026:

```
classical     api.stripe.com                    TLS1.3  X25519              <- package.json (stripe)
classical     production.cloudflare.docker.com  TLS1.2  X25519              <- Dockerfile
classical     ssh://github.com                  SSH     ecdh-sha2-nistp256  (server offers ML-KEM; your ssh picks classical)  <- .git/config
post-quantum  api.anthropic.com                 TLS1.3  X25519MLKEM768      <- api/requirements.txt (anthropic)
post-quantum  api.openai.com                    TLS1.3  X25519MLKEM768      <- package.json (openai)
post-quantum  registry.npmjs.org                TLS1.3  X25519MLKEM768      <- package.json
...
3 classical, 7 post-quantum end to end, 0 unreachable
SSH fix: add `KexAlgorithms ^mlkem768x25519-sha256` under that Host in ~/.ssh/config
```

`qday scan .` infers targets from manifests and lockfiles (`package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `.npmrc` and others), Dockerfiles, compose files, git remotes, and the default API hosts of known SDKs (`stripe`, `openai`, `@sentry/*`, `boto3` and more). That is not a complete list of the connections your application makes. It never opens `.env` or key files and skips `node_modules` and `vendor`. It connects to the hosts it finds, so don't run it on a project you don't trust.

### Reading the result

- **TLS, post-quantum:** the handshake from this machine negotiated a hybrid ML-KEM group (Go's TLS client, which offers `X25519MLKEM768`).
- **TLS, classical:** the server chose a classical group, or only speaks TLS 1.2.
- **SSH:** qday reads the server's list of key exchanges (it never logs in), reads what *your* ssh would offer (`ssh -G`, which includes your config and the system's), and applies SSH's rule: the first algorithm on your list that the server also supports wins. Post-quantum only if that is ML-KEM or sntrup. Stock macOS ssh puts classical P-256 first, so GitHub comes out classical until you add the line above. `--ssh-offer` reports instead whether the server offers post-quantum at all.
- **Unreachable:** no conclusion, and not counted either way.

`--share` prints counts only: no hostnames, paths or project names. The other outputs (plain, `--json`, `--markdown`) include hostnames and file paths, which can be internal; review them before posting. `--fail-on-classical` exits 3 when anything is classical.

## The fire drill (in the video)

The drill turns off every classical handshake on a disposable Linux container and runs six everyday developer operations through it: `git clone` over HTTPS, `pip install`, `npm install`, and `curl` to the Anthropic API, the Stripe API and Docker's registry CDN. The two API rows and the Docker row test that a TLS connection succeeds; the Docker row is a CDN connection, not a full image pull. The gate resets any TLS or SSH connection that did not negotiate a post-quantum hybrid. The firewall rules live only inside the container and disappear when it exits. Every verdict on screen comes from the gate's log: "killed" means the gate logged a kill for that server.

```bash
git clone https://github.com/Vistara-Labs/qday-machine && cd qday-machine
docker buildx build --platform linux/arm64 -t qday-machine --load .     # Intel/amd64: linux/amd64
docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW --entrypoint bash qday-machine /opt/qday/show/board.sh
```

The full narrated drill, which then applies the client-side fixes and reruns: `docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW qday-machine` (add `on` at the end for watch-only, nothing killed).

From an Apple M4 Pro on 7 December 2026 ([`results/mac-2026-12-07/`](results/mac-2026-12-07/)):

| UTC | Result |
|---|---|
| 14:29 and 20:30 | `3 of 7 connections post-quantum end to end; 4 blocked by GitHub, npm, Stripe, Docker` |
| 21:09 and 21:51 | `4 of 7 connections post-quantum end to end; 3 blocked by GitHub, Stripe, Docker` |

From this network, npm's registry answered with TLS 1.2 at 20:30 UTC and negotiated `X25519MLKEM768` by 21:05 UTC. That is one vantage point; CDNs can answer differently elsewhere.

A server's choice of key exchange is the server's. No client setting turns a classical server into a post-quantum one; the only client-side fix is when the server already offers post-quantum and the client isn't picking it, which is the SSH case below.

## Caveats

- **This is a simulation.** It shows what a machine would look like if classical key exchange stopped being acceptable. It does not show that X25519, P-256 or any other curve is broken. **No elliptic curve is publicly known to be broken.**
- **Key exchange only.** Post-quantum here means the session keys were agreed with ML-KEM, which is what protects recorded traffic from later decryption ("harvest now, decrypt later"). Certificates, SSH host keys and signatures are still classical on every endpoint tested.
- The gate is a policy filter and decrypts nothing. It reads the key-exchange group that TLS 1.3 (ServerHello `key_share`) and SSH (both KEXINITs) send in the clear, then splices the connection or resets it.
- A connection counts as post-quantum only if ML-KEM (or sntrup for SSH) was negotiated on the real end-to-end connection. `pqup --shield-local` wraps a connection in a loopback ML-KEM hop, but the last hop stays classical, so those connections are labeled and not counted.
- Results depend on the network and the day. Only TCP is gated; UDP 443 is rejected so QUIC falls back to TCP.
- Experimental, not yet running: a GitHub Action (`action.yml`), a daily scoreboard (`scoreboard/`) and a prebuilt image. Use the commands above.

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

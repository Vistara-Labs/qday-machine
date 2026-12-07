# Mac run, 7 December 2026

Second vantage point for the cloud run described in the top-level README. Same drill and the same endpoint list, run from a different network.

## Setup

- Apple M4 Pro, macOS 15.5. Docker engine 27.4.0 in Colima 0.8.1, `linux/arm64` (no Rosetta, no emulation).
- Image built with `docker buildx build --platform linux/arm64 -t qday-machine --load .`
- Clients inside the image: Debian 13, OpenSSL 3.5.10, OpenSSH 10.0p2, git 2.47.3, curl 8.14.1, Node 20.19.2 / npm 9.2.0, Python 3.13.5. The cloud run used OpenSSL 3.5.9; the Debian package moved between runs.
- Drill gate log: `2026-12-07T14:29:06.662526282Z` through `2026-12-07T14:29:16.971636268Z`.

## Final ledger line

```
3 of 7 connections post-quantum end to end; 4 blocked by GitHub, npm, Stripe, Docker
```

Enforce and recover phases printed the same line.

## Compared with the cloud run

| | Cloud VM | This Mac |
|---|---|---|
| Drill, after pqup | 3 of 8 PQ end to end; 5 blocked by GitHub, npm, Stripe, Docker | 3 of 7 PQ end to end; 4 blocked by GitHub, npm, Stripe, Docker |
| Drill, enforce phase | 7 client connections, 3 PQ, 4 blocked | 7 client connections, 3 PQ, 4 blocked |
| `qday scan` | 35 classical, 97 post-quantum end to end, 1 unreachable | 34 classical, 98 post-quantum end to end, 1 unreachable |

What changed:

- **Drill:** the only difference is npm. In the cloud recover phase, `npm install` opened two connections to registry.npmjs.org (both TLS 1.2, both killed). Here it opened one (TLS 1.2, killed). Every other host, group and verdict is the same: github.com secp256r1 killed, api.stripe.com x25519 killed, production.cloudflare.docker.com TLS 1.2 killed, and pypi.org, files.pythonhosted.org and api.anthropic.com X25519MLKEM768 allowed.
- **Scan:** one host moved. `api.fly.io` was `classical TLS1.3 X25519` from the cloud VM and is `post-quantum TLS1.3 X25519MLKEM768` from here. Three separate `openssl s_client` probes from the image also negotiated X25519MLKEM768. No host went from post-quantum to classical, and no classical host changed its group.
- **Unreachable:** here it was `api.neon.tech`. The cloud run saved only its classical list (`recordings/scan.txt`), so its unreachable host is not on record and is not compared.

## git over SSH: the fix, tested from this Mac

`git-over-ssh/` shows the Mac's own `/usr/bin/ssh` (OpenSSH 9.9p2) going through the gate in enforce mode. The gate ran as a CONNECT proxy on 127.0.0.1, so the private key stayed in the Mac's agent.

| Run | Negotiated | Gate |
|---|---|---|
| Stock macOS `ssh -T git@github.com` | ecdh-sha2-nistp256 | kill |
| `ssh -o KexAlgorithms=^mlkem768x25519-sha256 -T git@github.com` | mlkem768x25519-sha256 | allow, key accepted |
| `git clone git@github.com:octocat/Hello-World.git` with the same option | mlkem768x25519-sha256 | allow, clone succeeded |

Stock macOS is classical because `/etc/ssh/crypto.conf` (Apple's file) sets `KexAlgorithms ^ecdh-sha2-nistp256`. The fix is client config only. See the top-level README.

Inside the container, pqup still prints `ssh-needs-key` because the container has no key. That is expected.

## Update, same day: npm switched to post-quantum

At 21:09 UTC the one-screen drill (`drill-simple-2.cast`) gave `4 of 7 connections post-quantum end to end; 3 blocked by GitHub, Stripe, Docker`. The change was registry.npmjs.org. From this network it answered with TLS 1.2 in every measurement up to the 20:30 UTC recording (`drill-simple.cast`). By 21:05 UTC it negotiated TLS 1.3 with X25519MLKEM768: 6 of 6 `openssl s_client` probes and 3 of 3 `qday scan` probes after that agreed. `registry.yarnpkg.com` went from TLS 1.2 (14:30 UTC scan) to X25519MLKEM768 (21:07 UTC scan); it was not checked in between. Both snapshots are in `scoreboard/data/`.

## Files

| Path | What |
|---|---|
| `drill.cast` | asciinema recording of `docker run --rm -it --cap-add=NET_ADMIN --cap-add=NET_RAW qday-machine`, 180x48 |
| `drill-simple.cast` | one-screen version of the drill for video (`show/simple.sh`, same six tools through the gate in enforce mode, no pqup). Re-run the next day, same result: 3 of 7 connections post-quantum end to end; 4 blocked by GitHub, npm, Stripe, Docker |
| `ssh-fix.cast` | `show/ssh-fix-demo.sh`: the Mac's ssh to GitHub through the gate, before and after the one-line fix |
| `board.cast` | `show/board.sh`: the six tools in parallel through the gate, one screen, recorded 21:51 UTC: 4 of 7 connections post-quantum end to end; 3 blocked by GitHub, Docker, Stripe. `video/qday-launch.mp4` is this followed by the SSH fix (21 s) |
| `drill-simple-2.cast` | the same, recorded at 21:09 UTC, after npm switched |
| `video/qday-demo.mp4` | `drill-simple-2` followed by `ssh-fix`, 52 s. Also each clip alone, the 20:30 clip (`drill-simple.mp4`), and `drill.mp4` (the full six-pane drill) |
| `ledger.txt` | final ledger line |
| `drill/gate.jsonl` | full gate log for the drill (enforce, pqup SSH probes, recover) |
| `drill/spans.jsonl`, `drill/summary-*.txt/json`, `drill/pqup.out`, `drill/driver.log`, `drill/gate.err` | drill state, without the generated CA and tunnel keys |
| `watch-only/` | the same files for `docker run ... qday-machine on` (observe mode: nothing killed) |
| `qday-report.txt`, `qday-report.png` | `qday report` on the drill log |
| `qday-scan.txt` | `qday scan` |
| `qday-scan-full.txt` | `qday scan --full`, a separate run with the same counts, which also lists PQ and unreachable hosts |
| `git-over-ssh/gate.jsonl`, `git-over-ssh/ssh-transcript.txt` | the SSH test. The transcript keeps only version, kex, auth-result and close lines, and the GitHub username is redacted |

`dest` addresses in the gate logs are the public servers' addresses. The report card has none.

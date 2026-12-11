# qday watch, 11 December 2026

One Linux machine (x86_64). Receipts below are the program's stdout, starting at `qday watch`. Tool output that contained a local path is not included. No addresses are in these files.

Client libraries on this machine:

| Tool | TLS stack | Offers X25519MLKEM768? |
|---|---|---|
| curl 8.5.0, git's libcurl, pip / Python 3.12 | OpenSSL 3.0.13 | no |
| npm 10.9.9 and Node v22.24.0 | OpenSSL 3.5.10 | yes |
| OpenSSH 9.6p1 | SSH kex | `sntrup761x25519-sha512@openssh.com`, not `mlkem768x25519-sha256` (that name is OpenSSH 9.9+) |

A classical group from curl, git, or pip means the negotiated group was classical. It does not mean the server would refuse a post-quantum group. The receipt says when the client did not offer one. Node did offer one: api.anthropic.com then negotiated X25519MLKEM768, and api.stripe.com still chose X25519.

## What used the proxy

`qday watch` sets `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` (and the lowercase names), `npm_config_https_proxy`, git `http.proxy` / `https.proxy` for that process only, and `NODE_USE_ENV_PROXY=1`. It removes `NO_PROXY` for the child. It does not install a CA and does not decrypt.

| Command | Through the proxy? | How that was checked |
|---|---|---|
| curl | yes | Receipt shows the handshakes. Pointing `HTTPS_PROXY` at a closed local port makes curl fail to connect. |
| git https | yes | `git clone https://github.com/octocat/Hello-World.git` produced a github.com handshake. Pointing `http.proxy` at a closed local port makes git fail to connect. |
| pip install | yes | `pip3 install six` produced handshakes to pypi.org and files.pythonhosted.org. |
| npm install | yes | npm 10.9.9 honors `HTTPS_PROXY` on its own: an uncached `npm view` against a closed local port failed to connect. `npm install` under qday watch showed registry.npmjs.org. |
| node `https.get` and `fetch` | only if `NODE_USE_ENV_PROXY=1` | Without that variable, Node v22.24.0 returned HTTP 200 while `HTTPS_PROXY` pointed at a closed local port, so it ignored the proxy. With the variable, the same request failed to connect. `qday watch` sets the variable, and the Node receipt is the handshakes that then appeared. A custom agent can still bypass it. |
| ssh | no, not via `HTTPS_PROXY` | OpenSSH does not read it. The real `qday` binary adds a `ProxyCommand` (`qday connect-stdio`) for a top-level `ssh`, and sets `GIT_SSH_COMMAND` the same way, unless ssh already has a ProxyCommand. |
| Claude Code | not run | `claude` is not installed here. The docs at https://code.claude.com/docs/en/network-config say Claude Code reads `HTTPS_PROXY` (lowercase `https_proxy` first) and does not support SOCKS. A value in the Claude settings `env` block replaces the shell, which can bypass this proxy; the receipt says so when the command is `claude` and that key is present, without printing the file or the URL. WebSocket connections to localhost are not proxied. That behavior is from the docs, not from running the binary. |

## Receipts

`node check.js` fetched https://api.anthropic.com and https://api.stripe.com with Node's `https.get`. This is the run in the README card.

```
qday watch - node check.js
  post-quantum   TLS1.3  X25519MLKEM768          api.anthropic.com
  classical      TLS1.3  X25519                  api.stripe.com

api.stripe.com: the server chose X25519. No laptop setting changes a server's choice.
```

`curl` to the same two URLs, OpenSSL 3.0.13. Both classical, and the receipt says the client did not offer a post-quantum group. See `curl.txt`.

`git clone --depth 1 https://github.com/octocat/Hello-World.git` negotiated TLS 1.3 secp256r1 with github.com. Advice on the receipt: switch the remote to SSH, which negotiates mlkem768x25519-sha256 on OpenSSH 9.9+. See `git.txt`.

`npm install` of `ms` negotiated TLS 1.3 X25519MLKEM768 with registry.npmjs.org. A cold install earlier the same day opened two connections, both that group; the saved `npm.txt` is a later install with one connection, same group.

`pip3 install six` negotiated TLS 1.3 X25519 with pypi.org and files.pythonhosted.org, and the client did not offer a post-quantum group. See `pip.txt`.

`ssh -T git@github.com`, routed through the local proxy, negotiated `sntrup761x25519-sha512@openssh.com` (post-quantum). Host-key verification then failed (no ED25519 host key known), which is after the key exchange. See `ssh.txt`. This environment rewrites GitHub SSH URLs to HTTPS inside git, so a `git` SSH URL here is observed as TLS, not as this SSH handshake.

Full text: `node.txt`, `curl.txt`, `git.txt`, `npm.txt`, `pip.txt`, `ssh.txt`.

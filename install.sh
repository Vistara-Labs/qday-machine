#!/bin/sh
# Install qday into ~/.local/bin (or $QDAY_INSTALL_DIR) without root.
# The binary is a GitHub release asset built by goreleaser. This script does
# not build from source and does not need Go.
set -eu

repo="${QDAY_REPO:-Vistara-Labs/qday-machine}"
dest="${QDAY_INSTALL_DIR:-$HOME/.local/bin}"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
case "$os" in
  linux|darwin) ;;
  *) echo "qday: unsupported OS $os" >&2; exit 1 ;;
esac
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) echo "qday: unsupported architecture $arch" >&2; exit 1 ;;
esac

name="qday_${os}_${arch}.tar.gz"
url="https://github.com/${repo}/releases/latest/download/${name}"
sum_url="https://github.com/${repo}/releases/latest/download/checksums.txt"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "qday: downloading ${name}" >&2
curl -fsSL "$url" -o "$tmp/$name"
curl -fsSL "$sum_url" -o "$tmp/checksums.txt"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$tmp" && sha256sum -c --ignore-missing checksums.txt)
elif command -v shasum >/dev/null 2>&1; then
  want=$(awk -v f="$name" '$2 == f { print $1 }' "$tmp/checksums.txt")
  got=$(shasum -a 256 "$tmp/$name" | awk '{ print $1 }')
  if [ -z "$want" ] || [ "$want" != "$got" ]; then
    echo "qday: checksum mismatch" >&2
    exit 1
  fi
else
  echo "qday: need sha256sum or shasum to verify the download" >&2
  exit 1
fi

tar -xzf "$tmp/$name" -C "$tmp"
if [ ! -f "$tmp/qday" ]; then
  echo "qday: archive did not contain a qday binary" >&2
  exit 1
fi

mkdir -p "$dest"
if command -v install >/dev/null 2>&1; then
  install -m 755 "$tmp/qday" "$dest/qday"
else
  cp "$tmp/qday" "$dest/qday"
  chmod 755 "$dest/qday"
fi

echo "qday: installed $dest/qday" >&2
case ":$PATH:" in
  *":$dest:"*) ;;
  *) echo "qday: add $dest to PATH if your shell cannot find qday" >&2 ;;
esac
"$dest/qday" watch --help >/dev/null 2>&1 || true

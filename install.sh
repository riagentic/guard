#!/bin/sh
# Install guard from a release tarball.
#
# One line:
#   curl -fsSL https://raw.githubusercontent.com/riagentic/guard/main/install.sh | sh
#
# Environment:
#   GUARD_VERSION       release tag or version (default: latest release)
#   GUARD_INSTALL_DIR   where to put the binary (default: ~/.local/bin)
#   GUARD_REPO          GitHub owner/name (default: riagentic/guard)
#   GUARD_DOWNLOAD_BASE override the release download folder (for mirrors/tests)
#   GUARD_BIN           prebuilt binary to package locally instead of downloading
set -eu

REPO="${GUARD_REPO:-riagentic/guard}"
INSTALL_DIR="${GUARD_INSTALL_DIR:-${HOME}/.local/bin}"
VERSION="${GUARD_VERSION:-}"

say() {
    printf 'guard install: %s\n' "$*" >&2
}

fail() {
    say "$*"
    exit 1
}

command -v uname >/dev/null 2>&1 || fail "uname is required"
os=$(uname -s 2>/dev/null || true)
case "$os" in
    Linux) target_suffix="unknown-linux-gnu" ;;
    Darwin) target_suffix="apple-darwin" ;;
    *) fail "guard supports Linux and macOS (found: ${os:-unknown})" ;;
esac
machine=$(uname -m 2>/dev/null || true)
case "$machine" in
    x86_64|amd64) arch="x86_64" ;;
    aarch64|arm64) arch="aarch64" ;;
    *) fail "unsupported CPU: ${machine:-unknown} (need x86_64 or aarch64)" ;;
esac

if [ -n "${GUARD_BIN:-}" ] && [ -z "$VERSION" ]; then
    [ -x "$GUARD_BIN" ] || fail "GUARD_BIN is not executable: $GUARD_BIN"
    VERSION=$("$GUARD_BIN" --version 2>/dev/null | awk '{ print $2 }' || true)
    [ -n "$VERSION" ] || fail "cannot read version from GUARD_BIN: $GUARD_BIN"
fi

if [ -z "$VERSION" ]; then
    command -v curl >/dev/null 2>&1 || fail "curl or wget is required to find the latest release"
    latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)
    VERSION="${latest##*/}"
    case "$VERSION" in
        v[0-9]*) ;;
        *) fail "could not find the latest release for ${REPO}; set GUARD_VERSION=vX.Y.Z" ;;
    esac
fi

case "$VERSION" in
    v*) tag="$VERSION"; num="${VERSION#v}" ;;
    *) num="$VERSION"; tag="v${VERSION}" ;;
esac
asset="guard-${num}-${arch}-${target_suffix}.tar.gz"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/guard-install.XXXXXX") || fail "cannot make a temporary folder"
trap 'rm -rf "$TMP"' 0 1 2 15

fetch() {
    src="$1"
    dst="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$src" -o "$dst"
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$src" -O "$dst"
    else
        fail "curl or wget is required"
    fi
}

if [ -n "${GUARD_BIN:-}" ]; then
    [ -x "$GUARD_BIN" ] || fail "GUARD_BIN is not executable: $GUARD_BIN"
    mkdir -p "$TMP/package"
    cp "$GUARD_BIN" "$TMP/package/guard"
    chmod 0755 "$TMP/package/guard"
    tar -czf "$TMP/asset" -C "$TMP/package" guard || fail "cannot package $GUARD_BIN"
else
    base="${GUARD_DOWNLOAD_BASE:-https://github.com/${REPO}/releases/download/${tag}}"
    base="${base%/}"
    say "downloading guard ${num} for ${arch}"
    fetch "${base}/${asset}" "$TMP/asset" || fail "download failed: ${base}/${asset}"
    fetch "${base}/${asset}.sha256" "$TMP/asset.sha256" || fail "checksum download failed: ${base}/${asset}.sha256"
    expected=$(awk 'NR == 1 { print $1 }' "$TMP/asset.sha256")
    [ -n "$expected" ] || fail "empty checksum file"
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$TMP/asset" | awk '{ print $1 }')
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$TMP/asset" | awk '{ print $1 }')
    else
        fail "sha256sum or shasum is required"
    fi
    [ "$actual" = "$expected" ] || fail "checksum mismatch for ${asset}"
fi

mkdir -p "$TMP/unpack"
tar -xzf "$TMP/asset" -C "$TMP/unpack" || fail "cannot unpack ${asset}"
bin=$(find "$TMP/unpack" -type f -name guard 2>/dev/null | head -n 1 || true)
[ -n "$bin" ] || fail "no guard binary in ${asset}"
[ -x "$bin" ] || chmod 0755 "$bin"
got=$("$bin" --version 2>/dev/null || true)
case "$got" in
    "guard ${num}"*) ;;
    *) fail "binary reports '${got:-no version}', expected 'guard ${num}'" ;;
esac

mkdir -p "$INSTALL_DIR" || fail "cannot create install folder: ${INSTALL_DIR}"
[ -w "$INSTALL_DIR" ] || fail "install folder is not writable: ${INSTALL_DIR} (set GUARD_INSTALL_DIR)"
new="$INSTALL_DIR/.guard.new.$$"
cp "$bin" "$new" || fail "cannot copy binary into ${INSTALL_DIR}"
chmod 0755 "$new" || { rm -f "$new"; fail "cannot set permissions"; }
mv -f "$new" "$INSTALL_DIR/guard" || { rm -f "$new"; fail "cannot install into ${INSTALL_DIR}"; }

printf 'installed guard %s to %s/guard\n' "$num" "$INSTALL_DIR"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) printf 'add it to PATH: export PATH="%s:$PATH"\n' "$INSTALL_DIR" ;;
esac

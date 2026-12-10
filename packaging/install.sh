#!/bin/sh
# Genroks agent installer for Linux and macOS.
#
#   curl -fsSL https://<server>/agent/v1/install.sh | sudo sh -s -- --server https://<server> --token gae_...
#
# Downloads the agent for this computer from the Genroks server, checks its
# SHA-256 checksum, and runs "genroks-agent install", which connects the
# computer to Genroks and schedules a daily check. The agent only reads
# security settings: https://github.com/Genroks/genroks-agents
set -eu

SERVER=""
TOKEN=""
BINARY=""
ALLOW_HTTP=""
REENROLL=""

usage() {
	cat <<'EOF'
Usage: install.sh --server URL --token TOKEN [--binary PATH] [--allow-insecure-http] [--reenroll]

  --server URL           Genroks server address (from the install command in Genroks)
  --token TOKEN          one-time enrollment token (starts with gae_)
  --binary PATH          install this agent file instead of downloading it
  --allow-insecure-http  allow a plain http server (local test servers only)
  --reenroll             replace an existing connection with a new one
EOF
}

fail() {
	printf 'genroks install: %s\n' "$1" >&2
	exit 1
}

while [ $# -gt 0 ]; do
	case "$1" in
	--server)
		[ $# -ge 2 ] || fail "--server needs a value"
		SERVER=$2
		shift 2
		;;
	--token)
		[ $# -ge 2 ] || fail "--token needs a value"
		TOKEN=$2
		shift 2
		;;
	--binary)
		[ $# -ge 2 ] || fail "--binary needs a value"
		BINARY=$2
		shift 2
		;;
	--allow-insecure-http)
		ALLOW_HTTP=1
		shift
		;;
	--reenroll)
		REENROLL=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage >&2
		fail "unknown option: $1"
		;;
	esac
done

[ -n "$SERVER" ] || fail "--server is required"
[ -n "$TOKEN" ] || fail "--token is required"
[ "$(id -u)" -eq 0 ] || fail "run this as root, for example: curl -fsSL ... | sudo sh -s -- --server ... --token ..."

case "$SERVER" in
https://*) ;;
http://*)
	[ -n "$ALLOW_HTTP" ] || fail "the server address must use https (--allow-insecure-http is for local test servers only)"
	;;
*) fail "the server address must start with https://" ;;
esac
SERVER=${SERVER%/}

case "$(uname -s)" in
Linux) OS=linux ;;
Darwin) OS=darwin ;;
*) fail "unsupported operating system: $(uname -s)" ;;
esac
case "$(uname -m)" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) fail "unsupported processor: $(uname -m)" ;;
esac
# A shell running under Rosetta on Apple silicon reports x86_64. Use the native build.
if [ "$OS" = darwin ] && [ "$ARCH" = amd64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then
	ARCH=arm64
fi

NAME="genroks-agent-$OS-$ARCH"
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t genroks)
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' INT TERM

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

if [ -n "$BINARY" ]; then
	[ -f "$BINARY" ] || fail "file not found: $BINARY"
	cp "$BINARY" "$WORK/genroks-agent"
else
	command -v curl >/dev/null 2>&1 || fail "curl is required"
	PROTO="=https"
	if [ -n "$ALLOW_HTTP" ]; then
		PROTO="=http,https"
	fi
	echo "Downloading the Genroks agent for $OS/$ARCH..."
	# Redirects (e.g. to a release download page) must not downgrade the protocol either.
	curl -fsSL --proto "$PROTO" --proto-redir "$PROTO" --retry 3 -o "$WORK/genroks-agent" "$SERVER/agent/v1/download/$NAME" ||
		fail "download failed from $SERVER"
	curl -fsSL --proto "$PROTO" --proto-redir "$PROTO" --retry 3 -o "$WORK/SHA256SUMS" "$SERVER/agent/v1/download/SHA256SUMS" ||
		fail "could not download the checksums"
	EXPECTED=$(awk -v n="$NAME" '$2 == n || $2 == "*" n {print $1}' "$WORK/SHA256SUMS")
	[ -n "$EXPECTED" ] || fail "no checksum is published for $NAME"
	ACTUAL=$(sha256 "$WORK/genroks-agent")
	[ "$EXPECTED" = "$ACTUAL" ] || fail "checksum mismatch for $NAME, refusing to install"
fi
chmod 0755 "$WORK/genroks-agent"

set -- install --server "$SERVER" --token "$TOKEN"
if [ -n "$ALLOW_HTTP" ]; then
	set -- "$@" --allow-insecure-http
fi
if [ -n "$REENROLL" ]; then
	set -- "$@" --reenroll
fi
"$WORK/genroks-agent" "$@"

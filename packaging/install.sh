#!/bin/sh
# Genroks agent installer for Linux and macOS.
#
#   curl -fsSL https://<server>/agent/v1/install.sh | sudo sh -s -- --server https://<server> --token gae_...
#
# Downloads the agent for this computer from the Genroks server, checks its
# SHA-256 checksum (and the signature of the checksums when the release is
# signed), and runs "genroks-agent install", which connects the computer to
# Genroks and schedules a daily check. The agent only reads security settings:
# https://github.com/Genroks/genroks-agents
set -eu

# Release key that signs SHA256SUMS: ECDSA P-256, base64 of the DER public key. install.ps1 pins the
# same key. Empty until the first signed release (docs/release-and-signing.md).
SUMS_PUBLIC_KEY=''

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
	printf '  %s%s%s %s\n' "$RED" "$CROSS" "$RESET" "$1" >&2
	exit 1
}

# Same look as the agent: color and symbols on a terminal with a UTF-8 locale, plain text otherwise.
RED="" GREEN="" YELLOW="" BRAND="" DIM="" RESET="" CHECK="+" CROSS="x" MARK="*"
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]; then
	ESC=$(printf '\033')
	RED="${ESC}[31m" GREEN="${ESC}[32m" YELLOW="${ESC}[33m" BRAND="${ESC}[1;38;5;33m" DIM="${ESC}[2m" RESET="${ESC}[0m"
	case "${LC_ALL:-${LC_CTYPE:-${LANG:-UTF-8}}}" in
	*UTF-8* | *utf-8* | *UTF8* | *utf8*) CHECK="✓" CROSS="✗" MARK="◆" ;;
	esac
fi

done_step() {
	printf '  %s%s%s %-34s%s%s%s\n' "$GREEN" "$CHECK" "$RESET" "$1" "$DIM" "$2" "$RESET"
}

notice() {
	printf '  %s!%s %s\n' "$YELLOW" "$RESET" "$1"
}

# verify_signature KEY FILE SIGNATURE: succeeds when SIGNATURE (DER, as written by
# "openssl dgst -sha256 -sign") is a valid ECDSA P-256 signature over SHA-256 of FILE by KEY.
verify_signature() {
	{
		echo '-----BEGIN PUBLIC KEY-----'
		printf '%s\n' "$1" | fold -w 64
		echo '-----END PUBLIC KEY-----'
	} >"$WORK/sums-key.pem"
	openssl dgst -sha256 -verify "$WORK/sums-key.pem" -signature "$3" "$2" >/dev/null 2>&1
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

if [ -z "$BINARY" ]; then
	printf '\n  %s%s Genroks Agent%s\n    %sRead-only security checks for Genroks%s\n\n' "$BRAND" "$MARK" "$RESET" "$DIM" "$RESET"
fi
[ "$(id -u)" -eq 0 ] || fail "Administrator rights needed: run it as curl -fsSL ... | sudo sh -s -- --server ... --token ..."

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
case "$OS-$ARCH" in
darwin-arm64) PLATFORM="macOS, Apple silicon" ;;
darwin-amd64) PLATFORM="macOS, Intel" ;;
linux-amd64) PLATFORM="Linux, x86-64" ;;
*) PLATFORM="Linux, ARM64" ;;
esac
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
	printf '  %sDownloading the agent for %s...%s' "$DIM" "$PLATFORM" "$RESET"
	# Redirects (e.g. to a release download page) must not downgrade the protocol either.
	curl -fsSL --proto "$PROTO" --proto-redir "$PROTO" --retry 3 -o "$WORK/genroks-agent" "$SERVER/agent/v1/download/$NAME" ||
		{ printf '\n'; fail "download failed from $SERVER"; }
	curl -fsSL --proto "$PROTO" --proto-redir "$PROTO" --retry 3 -o "$WORK/SHA256SUMS" "$SERVER/agent/v1/download/SHA256SUMS" ||
		{ printf '\n'; fail "could not download the checksums"; }
	SIGNED=""
	if [ -n "$SUMS_PUBLIC_KEY" ]; then
		# An unsigned release answers 404. Any other answer that is not a valid signature stops the install.
		SIG_STATUS=$(curl -sSL --proto "$PROTO" --proto-redir "$PROTO" --retry 3 -o "$WORK/SHA256SUMS.sig" -w '%{http_code}' "$SERVER/agent/v1/download/SHA256SUMS.sig") ||
			SIG_STATUS=000
		case "$SIG_STATUS" in
		200)
			command -v openssl >/dev/null 2>&1 || { printf '\n'; fail "openssl is needed to check the release signature"; }
			verify_signature "$SUMS_PUBLIC_KEY" "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" ||
				{ printf '\n'; fail "the release signature does not match SHA256SUMS, refusing to install"; }
			SIGNED=1
			;;
		404) ;;
		*)
			printf '\n'
			fail "could not download the release signature (HTTP $SIG_STATUS)"
			;;
		esac
	fi
	EXPECTED=$(awk -v n="$NAME" '$2 == n || $2 == "*" n {print $1}' "$WORK/SHA256SUMS")
	[ -n "$EXPECTED" ] || { printf '\n'; fail "no checksum is published for $NAME"; }
	ACTUAL=$(sha256 "$WORK/genroks-agent")
	[ "$EXPECTED" = "$ACTUAL" ] || { printf '\n'; fail "checksum mismatch for $NAME, refusing to install"; }
	if [ -t 1 ]; then printf '\r\033[2K'; else printf '\n'; fi
	if [ -n "$SIGNED" ]; then
		done_step "Downloaded and verified" "$PLATFORM, signature and SHA-256 checked"
	else
		done_step "Downloaded and verified" "$PLATFORM, SHA-256 checked"
		notice "Unsigned release: only the SHA-256 checksum was checked"
	fi
fi
chmod 0755 "$WORK/genroks-agent"

set -- install --server "$SERVER" --token "$TOKEN"
# The banner was printed above; a file passed with --binary prints its own.
if [ -z "$BINARY" ]; then
	set -- "$@" --no-banner
fi
if [ -n "$ALLOW_HTTP" ]; then
	set -- "$@" --allow-insecure-http
fi
if [ -n "$REENROLL" ]; then
	set -- "$@" --reenroll
fi
"$WORK/genroks-agent" "$@"

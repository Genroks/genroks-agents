#!/bin/sh
# Checks the release signature check of install.sh (its verify_signature function) against
# signature-vectors.txt with every openssl found here (on macOS also the system LibreSSL), and that
# install.sh and install.ps1 pin the same release key. signature_test.ps1 runs the same cases
# against install.ps1.
#
#   sh packaging/test/signature_test.sh
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
PACKAGING=$(dirname "$HERE")
WORK=$(mktemp -d 2>/dev/null || mktemp -d -t genroks-test)
trap 'rm -rf "$WORK"' EXIT

fail() {
	echo "signature test: $1" >&2
	exit 1
}

OPENSSLS=""
for candidate in /usr/bin/openssl "$(command -v openssl || true)"; do
	if [ -z "$candidate" ] || [ ! -x "$candidate" ]; then
		continue
	fi
	case " $OPENSSLS " in
	*" $candidate "*) ;;
	*) OPENSSLS="$OPENSSLS $candidate" ;;
	esac
done
[ -n "$OPENSSLS" ] || fail "openssl is needed"

# Both scripts pin the same key: empty, or an ECDSA P-256 public key.
[ "$(grep -c "^SUMS_PUBLIC_KEY='" "$PACKAGING/install.sh")" = 1 ] || fail "install.sh must set SUMS_PUBLIC_KEY once"
[ "$(grep -c "^\$SumsPublicKey = '" "$PACKAGING/install.ps1")" = 1 ] || fail "install.ps1 must set \$SumsPublicKey once"
KEY_SH=$(sed -n "s|^SUMS_PUBLIC_KEY='\(.*\)'\$|\1|p" "$PACKAGING/install.sh")
KEY_PS=$(sed -n "s|^\$SumsPublicKey = '\(.*\)'\$|\1|p" "$PACKAGING/install.ps1")
[ "$KEY_SH" = "$KEY_PS" ] || fail "install.sh and install.ps1 pin different release keys"
if [ -n "$KEY_SH" ]; then
	case "$KEY_SH" in
	MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE*) ;;
	*) fail "the pinned release key is not an ECDSA P-256 public key" ;;
	esac
	[ ${#KEY_SH} -eq 124 ] || fail "the pinned release key is not an ECDSA P-256 public key"
	printf '%s' "$KEY_SH" | openssl base64 -d -A | openssl pkey -pubin -inform DER -noout ||
		fail "the pinned release key does not parse"
fi

sed -n '/^verify_signature() {$/,/^}$/p' "$PACKAGING/install.sh" >"$WORK/verify_signature.sh"
grep -q '^verify_signature() {$' "$WORK/verify_signature.sh" || fail "verify_signature not found in install.sh"
# shellcheck source=/dev/null
. "$WORK/verify_signature.sh"

# decode FIELD FILE: the base64 FIELD into FILE, "-" for an empty file.
decode() {
	if [ "$1" = - ]; then
		: >"$2"
	else
		printf '%s' "$1" | openssl base64 -d -A >"$2"
	fi
}

mkdir "$WORK/bin"
PATH="$WORK/bin:$PATH"
export PATH
for candidate in $OPENSSLS; do
	ln -sf "$candidate" "$WORK/bin/openssl"
	VERSION=$(openssl version)
	COUNT=0 KEY="" MESSAGE=""
	while read -r kind result name signature message; do
		case "$kind" in
		key) KEY=$result ;;
		message) MESSAGE=$result ;;
		case)
			COUNT=$((COUNT + 1))
			decode "${message:-$MESSAGE}" "$WORK/message"
			decode "$signature" "$WORK/signature"
			if verify_signature "$KEY" "$WORK/message" "$WORK/signature"; then GOT=valid; else GOT=invalid; fi
			[ "$GOT" = "$result" ] || fail "$name with $VERSION: expected $result, got $GOT"
			;;
		esac
	done <"$HERE/signature-vectors.txt"
	[ "$COUNT" -gt 0 ] || fail "no cases in signature-vectors.txt"
	echo "install.sh signature check: $COUNT cases passed with $VERSION"
done

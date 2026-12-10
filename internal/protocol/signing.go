package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Request signing (ADR 0006). Every call except enrollment is signed with the
// device key. The server recomputes the canonical string, verifies the
// signature with the public key registered at enrollment, and derives the
// company from the device record.

// Endpoint paths, relative to the server base URL. The signature covers these
// logical paths, so a reverse proxy that adds or strips a URL prefix does not
// break verification.
const (
	PathEnroll    = "/agent/v1/enroll"
	PathReport    = "/agent/v1/report"
	PathHeartbeat = "/agent/v1/heartbeat"
	PathUnenroll  = "/agent/v1/unenroll"
)

// Signature headers.
const (
	HeaderDevice    = "Genroks-Device"
	HeaderTimestamp = "Genroks-Timestamp"
	HeaderNonce     = "Genroks-Nonce"
	HeaderSignature = "Genroks-Signature"
)

// SignaturePrefix separates these signatures from any other use of the key.
const SignaturePrefix = "GENROKS-AGENT-SIG-V1"

// MaxClockSkewSeconds is the accepted difference between device and server time.
const MaxClockSkewSeconds = 300

// BodyHash returns the lowercase hex SHA-256 of a request body.
func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// CanonicalString is the exact text that is signed: seven lines joined by
// "\n", without a trailing newline.
//
//	GENROKS-AGENT-SIG-V1
//	<METHOD>          for example POST
//	<PATH>            logical path, for example /agent/v1/report
//	<TIMESTAMP>       unix seconds
//	<NONCE>           value of the nonce header
//	<DEVICE_ID>       value of the device header
//	<BODY_SHA256>     lowercase hex SHA-256 of the raw body
func CanonicalString(method, path, timestamp, nonce, deviceID, bodyHash string) string {
	return strings.Join([]string{SignaturePrefix, strings.ToUpper(method), path, timestamp, nonce, deviceID, bodyHash}, "\n")
}

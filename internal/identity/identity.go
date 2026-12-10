// Package identity manages the device key pair that signs every request
// after enrollment (ADR 0006).
//
// The key is ECDSA P-256. It is generated on the device and the private key
// never leaves it. Signatures are ASN.1 DER over the SHA-256 of the canonical
// string, sent base64 encoded (standard alphabet, with padding).
package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
)

// Key is a device key pair.
type Key struct {
	priv *ecdsa.PrivateKey
}

// Generate creates a new device key pair.
func Generate() (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return &Key{priv: priv}, nil
}

// ParsePrivateKeyPEM loads a key written by PrivateKeyPEM.
func ParsePrivateKeyPEM(data []byte) (*Key, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("device key: not a PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("device key: %w", err)
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		return nil, errors.New("device key: not an ECDSA P-256 key")
	}
	return &Key{priv: priv}, nil
}

// PrivateKeyPEM encodes the private key as PKCS#8 PEM, for storage on the device only.
func (k *Key) PrivateKeyPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// PublicKeyPEM encodes the public key as PKIX PEM, as sent at enrollment.
func (k *Key) PublicKeyPEM() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&k.priv.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// Sign signs the canonical string and returns the base64 signature.
func (k *Key) Sign(canonical string) (string, error) {
	digest := sha256.Sum256([]byte(canonical))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// Verify checks a signature against a PEM public key. The agent never needs
// this; it exists for tests and for the shared test vector.
func Verify(publicKeyPEM, canonical, signature string) error {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return errors.New("verify: not a PEM public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("verify: not an ECDSA public key")
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	digest := sha256.Sum256([]byte(canonical))
	if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
		return errors.New("verify: signature does not match")
	}
	return nil
}

// NewNonce returns 16 random bytes, base64url encoded without padding (22 characters).
func NewNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("identity: no secure randomness available: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

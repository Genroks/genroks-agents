package identity

import (
	"strings"
	"testing"
)

func TestRoundTripSignVerify(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	pemKey, err := k.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := ParsePrivateKeyPEM(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := loaded.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("unexpected public key: %q", pub)
	}
	sig, err := loaded.Sign("hello")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, "hello", sig); err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, "hello!", sig); err == nil {
		t.Fatal("signature verified for different content")
	}
}

func TestRejectsWrongKeyTypes(t *testing.T) {
	if _, err := ParsePrivateKeyPEM([]byte("not a key")); err == nil {
		t.Fatal("accepted garbage")
	}
}

func TestNonceShape(t *testing.T) {
	a, b := NewNonce(), NewNonce()
	if len(a) != 22 || a == b {
		t.Fatalf("bad nonces %q %q", a, b)
	}
}

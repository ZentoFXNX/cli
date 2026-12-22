package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestSignAndVerify(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	claims := Claims{
		Issuer: "issuer", Audience: "resource", SessionID: "session",
		Subject: "user", Roles: []string{"reader"},
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Minute).Unix(),
		JTI: "jti",
	}
	token, err := Sign(claims, "key-1", privateKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(token, "key-1", publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != claims.Subject || got.JTI != claims.JTI {
		t.Fatalf("unexpected claims: %+v", got)
	}
	replaced := token[:strings.LastIndex(token, ".")+1] + "AAAA"
	if _, err := Verify(replaced, "key-1", publicKey); err == nil {
		t.Fatal("invalid signature accepted")
	}
}

package chunkedjwt

import (
	"crypto/mldsa"
	"testing"
	"time"
)

func TestSignVerifyAndChunkRoundTrip(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	claims := Claims{
		Issuer: "issuer", Audience: "resource", Subject: "user",
		Roles: []string{"reader"}, SessionID: "sid", JWTID: "jti",
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Minute).Unix(),
	}
	token, err := Sign(claims, "pq-1", privateKey)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := Split(token, 3500)
	if err != nil {
		t.Fatal(err)
	}
	parts := make(map[int]string, len(chunks))
	for i, chunk := range chunks {
		parts[i] = chunk
	}
	joined, err := Join(parts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(joined, "pq-1", privateKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != claims.Subject || got.Audience != claims.Audience {
		t.Fatalf("unexpected claims: %+v", got)
	}
}

func TestJoinRejectsMissingAndNonContiguousChunks(t *testing.T) {
	if _, err := Join(map[int]string{0: "first", 2: "last"}); err == nil {
		t.Fatal("accepted non-contiguous cookie chunks")
	}
	if _, err := Join(nil); err == nil {
		t.Fatal("accepted empty chunk set")
	}
}

func TestVerifyRejectsTamperedJWT(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	token, err := Sign(Claims{Subject: "user", IssuedAt: 1, ExpiresAt: 2}, "pq-1", privateKey)
	if err != nil {
		t.Fatal(err)
	}
	tampered := token[:len(token)-1] + "A"
	if _, err := Verify(tampered, "pq-1", privateKey.PublicKey()); err == nil {
		t.Fatal("accepted tampered signature")
	}
}

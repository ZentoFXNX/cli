package service

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"split-token/internal/protocol"
	"split-token/internal/store"
)

func TestAuthenticateRejectsReplayedProof(t *testing.T) {
	fixture := newFixture(t)
	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := fixture.auth.Issue(context.Background(), "user-1", []string{"reader"}, clientPublic)
	if err != nil {
		t.Fatal(err)
	}
	proof := fixture.proof(t, clientPrivate, "GET", "/resource", issued.CT)

	claims, err := fixture.auth.Authenticate(context.Background(), issued.CT, proof, "GET", fixture.auth.PublicURI("/resource"))
	if err != nil {
		t.Fatalf("first request rejected: %v", err)
	}
	if claims.Subject != "user-1" || len(claims.Roles) != 1 || claims.Roles[0] != "reader" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if _, err := fixture.auth.Authenticate(context.Background(), issued.CT, proof, "GET", fixture.auth.PublicURI("/resource")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("replayed proof error = %v, want unauthorized", err)
	}
}

func TestEd25519KeyCompromiseCannotRebindPoPKey(t *testing.T) {
	fixture := newFixture(t)
	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := fixture.auth.Issue(context.Background(), "victim", []string{"admin"}, clientPublic)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := protocol.VerifyCT(issued.CT, fixture.ctKeyID, fixture.ctPublic)
	if err != nil {
		t.Fatal(err)
	}

	attackerPublic, attackerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	claims.CNF, err = protocol.Thumbprint(attackerPublic)
	if err != nil {
		t.Fatal(err)
	}
	forgedCT, err := protocol.SignCT(claims, fixture.ctKeyID, fixture.ctPrivate)
	if err != nil {
		t.Fatal(err)
	}
	proof := fixture.proof(t, attackerPrivate, "GET", "/resource", forgedCT)
	if _, err := fixture.auth.Authenticate(context.Background(), forgedCT, proof, "GET", fixture.auth.PublicURI("/resource")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("forged PoP binding error = %v, want unauthorized", err)
	}

	claims, err = protocol.VerifyCT(issued.CT, fixture.ctKeyID, fixture.ctPublic)
	if err != nil {
		t.Fatal(err)
	}
	claims.IssuedAt--
	forgedCT, err = protocol.SignCT(claims, fixture.ctKeyID, fixture.ctPrivate)
	if err != nil {
		t.Fatal(err)
	}
	proof = fixture.proof(t, clientPrivate, "GET", "/resource", forgedCT)
	if _, err := fixture.auth.Authenticate(context.Background(), forgedCT, proof, "GET", fixture.auth.PublicURI("/resource")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("modified CT error = %v, want unauthorized", err)
	}
}

func TestRefreshRotationAndReuseDetection(t *testing.T) {
	fixture := newFixture(t)
	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := fixture.auth.Issue(context.Background(), "user-2", []string{"reader"}, clientPublic)
	if err != nil {
		t.Fatal(err)
	}
	refreshURI := fixture.auth.PublicURI("/refresh")
	refreshProof := fixture.proof(t, clientPrivate, "POST", "/refresh", issued.Refresh)
	rotated, err := fixture.auth.Refresh(context.Background(), issued.Refresh, refreshProof, "POST", refreshURI)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if rotated.CT == issued.CT || rotated.Refresh == issued.Refresh {
		t.Fatal("refresh did not rotate both client tokens")
	}

	if _, err := fixture.auth.Refresh(context.Background(), issued.Refresh, refreshProof, "POST", refreshURI); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("refresh reuse error = %v, want unauthorized", err)
	}
	resourceProof := fixture.proof(t, clientPrivate, "GET", "/resource", rotated.CT)
	if _, err := fixture.auth.Authenticate(context.Background(), rotated.CT, resourceProof, "GET", fixture.auth.PublicURI("/resource")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("rotated token after reuse error = %v, want unauthorized", err)
	}
}

func TestLogoutRevokesPQTImmediately(t *testing.T) {
	fixture := newFixture(t)
	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := fixture.auth.Issue(context.Background(), "user-3", nil, clientPublic)
	if err != nil {
		t.Fatal(err)
	}
	logoutProof := fixture.proof(t, clientPrivate, "POST", "/logout", issued.CT)
	if err := fixture.auth.Logout(context.Background(), issued.CT, logoutProof, "POST", fixture.auth.PublicURI("/logout")); err != nil {
		t.Fatalf("logout failed: %v", err)
	}
	nextProof := fixture.proof(t, clientPrivate, "GET", "/resource", issued.CT)
	if _, err := fixture.auth.Authenticate(context.Background(), issued.CT, nextProof, "GET", fixture.auth.PublicURI("/resource")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("request after logout error = %v, want unauthorized", err)
	}
}

func TestResumeRotatesOldSessionAfterInputValidation(t *testing.T) {
	fixture := newFixture(t)
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old, err := fixture.auth.Issue(context.Background(), "user-5", []string{"reader"}, oldPublic)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.auth.Resume(context.Background(), old.Refresh, "", []string{"reader"}, newPublic); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid resume error = %v, want invalid input", err)
	}
	oldProof := fixture.proof(t, oldPrivate, "GET", "/resource", old.CT)
	if _, err := fixture.auth.Authenticate(context.Background(), old.CT, oldProof, "GET", fixture.auth.PublicURI("/resource")); err != nil {
		t.Fatalf("invalid resume revoked old session: %v", err)
	}

	resumed, err := fixture.auth.Resume(context.Background(), old.Refresh, "user-5", []string{"reader"}, newPublic)
	if err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	oldProof = fixture.proof(t, oldPrivate, "GET", "/resource", old.CT)
	if _, err := fixture.auth.Authenticate(context.Background(), old.CT, oldProof, "GET", fixture.auth.PublicURI("/resource")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old session after resume error = %v, want unauthorized", err)
	}
	newProof := fixture.proof(t, newPrivate, "GET", "/resource", resumed.CT)
	if _, err := fixture.auth.Authenticate(context.Background(), resumed.CT, newProof, "GET", fixture.auth.PublicURI("/resource")); err != nil {
		t.Fatalf("resumed session rejected: %v", err)
	}
}

func TestClientTokenFitsCookieBudget(t *testing.T) {
	fixture := newFixture(t)
	clientPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := fixture.auth.Issue(context.Background(), "user-4", []string{"reader"}, clientPublic)
	if err != nil {
		t.Fatal(err)
	}
	if size := len("__Host-ct=") + len(issued.CT); size >= 4096 {
		t.Fatalf("CT cookie size = %d bytes, want < 4096", size)
	}
}

func TestValkeyBackedProtocolFlow(t *testing.T) {
	if os.Getenv("TEST_VALKEY") != "1" {
		t.Skip("set TEST_VALKEY=1 to run against a local Valkey instance")
	}
	address := os.Getenv("VALKEY_ADDR")
	if address == "" {
		address = "127.0.0.1:6379"
	}
	state, err := store.NewValkey(address)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := state.Ping(ctx); err != nil {
		state.Close()
		t.Fatal(err)
	}
	fixture := newFixtureWithStore(t, state)
	sessionID := ""
	t.Cleanup(func() {
		if sessionID != "" {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Second)
			defer cleanupCancel()
			if err := state.Revoke(cleanupCtx, sessionID); err != nil {
				t.Errorf("cleanup session: %v", err)
			}
		}
	})

	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := fixture.auth.Issue(ctx, "valkey-user", []string{"reader"}, clientPublic)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := protocol.VerifyCT(issued.CT, fixture.ctKeyID, fixture.ctPublic)
	if err != nil {
		t.Fatal(err)
	}
	sessionID = claims.SessionID

	resourceProof := fixture.proof(t, clientPrivate, "GET", "/resource", issued.CT)
	if _, err := fixture.auth.Authenticate(ctx, issued.CT, resourceProof, "GET", fixture.auth.PublicURI("/resource")); err != nil {
		t.Fatalf("Valkey-backed access rejected: %v", err)
	}
	refreshProof := fixture.proof(t, clientPrivate, "POST", "/refresh", issued.Refresh)
	rotated, err := fixture.auth.Refresh(ctx, issued.Refresh, refreshProof, "POST", fixture.auth.PublicURI("/refresh"))
	if err != nil {
		t.Fatalf("Valkey-backed refresh failed: %v", err)
	}
	rotatedProof := fixture.proof(t, clientPrivate, "GET", "/resource", rotated.CT)
	if _, err := fixture.auth.Authenticate(ctx, rotated.CT, rotatedProof, "GET", fixture.auth.PublicURI("/resource")); err != nil {
		t.Fatalf("Valkey-backed rotated access rejected: %v", err)
	}
	if _, err := fixture.auth.Refresh(ctx, issued.Refresh, refreshProof, "POST", fixture.auth.PublicURI("/refresh")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Valkey-backed refresh reuse error = %v, want unauthorized", err)
	}
	finalProof := fixture.proof(t, clientPrivate, "GET", "/resource", rotated.CT)
	if _, err := fixture.auth.Authenticate(ctx, rotated.CT, finalProof, "GET", fixture.auth.PublicURI("/resource")); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Valkey-backed access after reuse error = %v, want unauthorized", err)
	}
}

type fixture struct {
	auth      *Service
	ctPrivate ed25519.PrivateKey
	ctPublic  ed25519.PublicKey
	ctKeyID   string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	return newFixtureWithStore(t, store.NewMemory())
}

func newFixtureWithStore(t *testing.T, state store.Store) fixture {
	t.Helper()
	ctPublic, ctPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqPrivate, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := New(Config{
		Store:         state,
		IssuerToken:   "issuer-test-secret",
		Issuer:        "issuer.test",
		Audience:      "resource.test",
		PublicBaseURL: "https://resource.test",
		CTKeyID:       "ct-test-key",
		PQKeyID:       "pq-test-key",
		CTPrivateKey:  ctPrivate,
		CTPublicKey:   ctPublic,
		PQPrivateKey:  pqPrivate,
		PQPublicKey:   pqPrivate.PublicKey(),
		CTTTL:         2 * time.Minute,
		SessionTTL:    10 * time.Minute,
		ProofMaxAge:   30 * time.Second,
		CookieSecure:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(state.Close)
	return fixture{auth: auth, ctPrivate: ctPrivate, ctPublic: ctPublic, ctKeyID: "ct-test-key"}
}

func (f fixture) proof(t *testing.T, privateKey ed25519.PrivateKey, method, path, token string) string {
	t.Helper()
	jti, err := protocol.NewID()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := protocol.SignDPoP(protocol.DPoPClaims{
		Method:   method,
		URI:      f.auth.PublicURI(path),
		IssuedAt: time.Now().Unix(),
		JTI:      jti,
		AccessTH: protocol.AccessTokenHash(token),
	}, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

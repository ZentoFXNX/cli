package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"split-token/internal/protocol"
)

func TestValkeySessionLifecycle(t *testing.T) {
	if os.Getenv("TEST_VALKEY") != "1" {
		t.Skip("set TEST_VALKEY=1 to run against a local Valkey instance")
	}
	address := os.Getenv("VALKEY_ADDR")
	if address == "" {
		address = "127.0.0.1:6379"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state, err := NewValkey(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	sessionID := testID(t)
	pqtHash := testID(t)
	ctJTI := testID(t)
	ctHash := testID(t)
	refreshHash := testID(t)
	session := Session{
		ID:          sessionID,
		PQTHash:     pqtHash,
		CNF:         "test-thumbprint",
		RefreshHash: refreshHash,
		CTJTI:       ctJTI,
		CTHash:      ctHash,
		ExpiresAt:   time.Now().Add(2 * time.Minute).Unix(),
	}
	if err := state.Create(ctx, session, "test-pqt", 2*time.Minute, time.Minute); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Second)
		defer cleanupCancel()
		if err := state.Revoke(cleanupCtx, sessionID); err != nil {
			t.Errorf("cleanup session: %v", err)
		}
		state.Close()
	})

	loaded, err := state.GetSession(ctx, sessionID)
	if err != nil || loaded.CTHash != ctHash || loaded.RefreshHash != refreshHash {
		t.Fatalf("loaded session = %+v, error = %v", loaded, err)
	}
	if pqt, err := state.GetPQT(ctx, pqtHash); err != nil || pqt != "test-pqt" {
		t.Fatalf("loaded PQT = %q, error = %v", pqt, err)
	}

	accepted, err := state.Authorize(ctx, sessionID, pqtHash, ctJTI, ctHash, "proof-jti", time.Minute)
	if err != nil || !accepted {
		t.Fatalf("first proof acceptance = %v, error = %v", accepted, err)
	}
	accepted, err = state.Authorize(ctx, sessionID, pqtHash, ctJTI, ctHash, "proof-jti", time.Minute)
	if err != nil || accepted {
		t.Fatalf("replayed proof acceptance = %v, error = %v", accepted, err)
	}

	newRefreshHash := testID(t)
	newCTJTI := testID(t)
	newCTHash := testID(t)
	result, err := state.RotateRefresh(ctx, sessionID, refreshHash, newRefreshHash, newCTJTI, newCTHash, "refresh-proof-jti", time.Minute, 2*time.Minute, time.Minute)
	if err != nil || result != RefreshRotated {
		t.Fatalf("refresh rotation = %v, error = %v", result, err)
	}
	if _, err := state.GetSessionIDForCT(ctx, ctJTI); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old CT JTI lookup error = %v, want not found", err)
	}
	if got, err := state.GetSessionIDForCT(ctx, newCTJTI); err != nil || got != sessionID {
		t.Fatalf("new CT JTI lookup = %q, error = %v", got, err)
	}
	rotatedSession, err := state.GetSession(ctx, sessionID)
	if err != nil || rotatedSession.CTHash != newCTHash {
		t.Fatalf("rotated CT hash = %q, error = %v", rotatedSession.CTHash, err)
	}

	result, err = state.RotateRefresh(ctx, sessionID, refreshHash, testID(t), testID(t), testID(t), "refresh-proof-jti", time.Minute, time.Minute, time.Minute)
	if err != nil || result != RefreshReused {
		t.Fatalf("refresh reuse result = %v, error = %v", result, err)
	}
	if _, err := state.GetSession(ctx, sessionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session after reuse error = %v, want not found", err)
	}
	if _, err := state.GetPQT(ctx, pqtHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PQT after reuse error = %v, want not found", err)
	}
}

func testID(t *testing.T) string {
	t.Helper()
	id, err := protocol.NewID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

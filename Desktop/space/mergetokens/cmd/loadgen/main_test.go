package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"split-token/internal/httpapi"
	"split-token/internal/service"
	"split-token/internal/store"
)

func TestPercentileUsesNearestRank(t *testing.T) {
	values := []time.Duration{
		10 * time.Millisecond,
		20 * time.Millisecond,
		30 * time.Millisecond,
		40 * time.Millisecond,
	}

	if got := percentileMS(values, 0.50); got != 20 {
		t.Fatalf("p50 = %vms, want 20ms", got)
	}
	if got := percentileMS(values, 0.95); got != 40 {
		t.Fatalf("p95 = %vms, want 40ms", got)
	}
}

func TestLoadGeneratorSmokeRun(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + listener.Addr().String()
	ctPublic, ctPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqPrivate, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	var state store.Store = store.NewMemory()
	if os.Getenv("TEST_VALKEY") == "1" {
		address := os.Getenv("VALKEY_ADDR")
		if address == "" {
			address = "127.0.0.1:6379"
		}
		valkeyState, err := store.NewValkey(address)
		if err != nil {
			t.Fatal(err)
		}
		state = valkeyState
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := state.Ping(ctx); err != nil {
			state.Close()
			t.Fatal(err)
		}
	}
	auth, err := service.New(service.Config{
		Store:         state,
		IssuerToken:   "issuer-test-secret",
		Issuer:        "issuer.test",
		Audience:      "resource.test",
		PublicBaseURL: baseURL,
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
	server := &http.Server{Handler: httpapi.New(auth)}
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Errorf("shut down test server: %v", err)
		}
		state.Close()
	})
	t.Setenv("API_BASE_URL", baseURL)
	t.Setenv("ISSUER_TOKEN", "issuer-test-secret")
	t.Setenv("LOAD_RPS", "20")
	t.Setenv("LOAD_WORKERS", "8")
	t.Setenv("LOAD_DURATION", "1s")

	var output bytes.Buffer
	if err := runWithOutput(&output); err != nil {
		t.Fatalf("load generator failed: %v", err)
	}
	var measured report
	if err := json.Unmarshal(output.Bytes(), &measured); err != nil {
		t.Fatalf("decode load report: %v; output=%s", err, output.String())
	}
	if measured.Successful == 0 || measured.Successful != measured.Completed {
		t.Fatalf("unexpected load report: %+v", measured)
	}
	if measured.StatusCounts[http.StatusOK] != measured.Successful {
		t.Fatalf("status counts do not match successful requests: %+v", measured)
	}
}

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"net"
	"net/http"
	"testing"
	"time"

	"split-token/internal/httpapi"
	"split-token/internal/service"
	"split-token/internal/store"
)

func TestLabClientEndToEnd(t *testing.T) {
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
	state := store.NewMemory()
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

	if err := run(); err != nil {
		t.Fatalf("lab client failed: %v", err)
	}
}

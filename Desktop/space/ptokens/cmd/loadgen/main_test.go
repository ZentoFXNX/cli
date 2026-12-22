package main

import (
	"crypto/mldsa"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ptokens/internal/chunkedapi"
)

func TestChunkedLoadGeneratorSmokeRun(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	handler, err := chunkedapi.New(chunkedapi.Config{
		IssuerToken: "issuer-test-secret", Issuer: "issuer.test",
		Audience: "resource.test", KeyID: "pq-test-key",
		PrivateKey: privateKey, PublicKey: privateKey.PublicKey(),
		TokenTTL: 2 * time.Minute, ChunkBytes: 3500,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()

	t.Setenv("API_BASE_URL", server.URL)
	t.Setenv("ISSUER_TOKEN", "issuer-test-secret")
	t.Setenv("LOAD_RPS", "20")
	t.Setenv("LOAD_WORKERS", "8")
	t.Setenv("LOAD_DURATION", "1s")

	var output strings.Builder
	if err := runWithOutput(&output); err != nil {
		t.Fatalf("load generator failed: %v", err)
	}
	var measured report
	if err := json.Unmarshal([]byte(output.String()), &measured); err != nil {
		t.Fatalf("decode load report: %v; output=%s", err, output.String())
	}
	if measured.Successful == 0 || measured.Successful != measured.Completed {
		t.Fatalf("unexpected load report: %+v", measured)
	}
	if measured.CookieChunks < 2 || measured.JWTTokenBytes <= 3500 ||
		measured.CookieHeaderBytes <= measured.JWTTokenBytes {
		t.Fatalf("unexpected chunked token measurements: %+v", measured)
	}
	if measured.StatusCounts[200] != measured.Successful {
		t.Fatalf("unexpected status counts: %+v", measured.StatusCounts)
	}
}

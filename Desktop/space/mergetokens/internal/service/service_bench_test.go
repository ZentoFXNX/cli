package service

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"sort"
	"testing"
	"time"

	"split-token/internal/store"
)

func BenchmarkAccountIssue(b *testing.B) {
	_, ctPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	clientPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	pqPrivate, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		b.Fatal(err)
	}
	state := store.NewMemory()
	auth, err := New(Config{
		Store: state, IssuerToken: "benchmark-issuer-token",
		Issuer: "benchmark-issuer", Audience: "benchmark-resource",
		PublicBaseURL: "https://benchmark.invalid",
		CTKeyID:       "benchmark-ct", PQKeyID: "benchmark-pq",
		CTPrivateKey: ctPrivate, CTPublicKey: ctPrivate.Public().(ed25519.PublicKey),
		PQPrivateKey: pqPrivate, PQPublicKey: pqPrivate.PublicKey(),
		CTTTL: 2 * time.Minute, SessionTTL: 10 * time.Minute,
		ProofMaxAge: 30 * time.Second, CookieSecure: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(state.Close)

	ctx := context.Background()
	roles := []string{"reader"}
	latencies := make([]time.Duration, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		started := time.Now()
		if _, err := auth.Issue(ctx, "synthetic-account", roles, clientPublic); err != nil {
			b.Fatal(err)
		}
		latencies[i] = time.Since(started)
	}

	b.StopTimer()
	elapsed := b.Elapsed()
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	median := latencies[len(latencies)/2]
	if len(latencies)%2 == 0 {
		middle := len(latencies) / 2
		median = latencies[middle-1] + (latencies[middle]-latencies[middle-1])/2
	}
	b.ReportMetric(float64(b.N)/elapsed.Seconds(), "accounts/s")
	b.ReportMetric(float64(elapsed.Nanoseconds())/float64(b.N), "avg-ns/account")
	b.ReportMetric(float64(median.Nanoseconds()), "p50-ns/account")
	b.ReportMetric(float64(latencies[len(latencies)-1].Nanoseconds()), "worst-ns/account")
}

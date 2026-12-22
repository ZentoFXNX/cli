package chunkedjwt

import (
	"crypto/mldsa"
	"sort"
	"testing"
	"time"
)

func BenchmarkAccountIssue(b *testing.B) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		b.Fatal(err)
	}

	claims := Claims{
		Issuer: "benchmark-issuer", Audience: "benchmark-resource",
		Subject: "synthetic-account", Roles: []string{"reader"},
	}
	latencies := make([]time.Duration, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		started := time.Now()
		claims.SessionID, err = NewID()
		if err != nil {
			b.Fatal(err)
		}
		claims.JWTID, err = NewID()
		if err != nil {
			b.Fatal(err)
		}
		now := time.Now().UTC()
		claims.IssuedAt = now.Unix()
		claims.ExpiresAt = now.Add(2 * time.Minute).Unix()
		token, err := Sign(claims, "benchmark-mldsa65", privateKey)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := Split(token, 3500); err != nil {
			b.Fatal(err)
		}
		latencies[i] = time.Since(started)
	}
	reportAccountMetrics(b, latencies)
}

func reportAccountMetrics(b *testing.B, latencies []time.Duration) {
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

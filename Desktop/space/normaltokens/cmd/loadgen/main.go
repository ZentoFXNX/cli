package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const cookieName = "__Host-jwt"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	baseURL := strings.TrimSuffix(env("API_BASE_URL", "http://localhost:8080"), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return fmt.Errorf("API_BASE_URL must be an origin")
	}
	issuerToken := os.Getenv("ISSUER_TOKEN")
	if issuerToken == "" {
		return fmt.Errorf("ISSUER_TOKEN is required")
	}
	rps, err := integerEnv("LOAD_RPS", 500)
	if err != nil || rps < 1 {
		return fmt.Errorf("LOAD_RPS must be a positive integer")
	}
	duration, err := time.ParseDuration(env("LOAD_DURATION", "5m"))
	if err != nil || duration <= 0 {
		return fmt.Errorf("LOAD_DURATION must be a positive Go duration")
	}
	workers, err := integerEnv("LOAD_WORKERS", 256)
	if err != nil || workers < 1 {
		return fmt.Errorf("LOAD_WORKERS must be a positive integer")
	}
	if workers > rps {
		workers = rps
	}

	client := &http.Client{Timeout: 10 * time.Second}
	body := []byte(`{"sub":"load-user","roles":["reader"]}`)
	req, err := http.NewRequest(http.MethodPost, baseURL+"/sessions", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+issuerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("issue session: HTTP %d: %s", resp.StatusCode, raw)
	}
	token := ""
	for _, cookie := range resp.Cookies() {
		if cookie.Name == cookieName {
			token = cookie.Value
		}
	}
	if token == "" {
		return fmt.Errorf("JWT cookie not found")
	}

	jobs := make(chan time.Time, workers*4)
	results := make(chan sample, workers*4)
	var dropped atomic.Int64
	var wg sync.WaitGroup
	samples := make([]sample, 0)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for result := range results {
			samples = append(samples, result)
		}
	}()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for scheduled := range jobs {
				started := time.Now()
				req, err := http.NewRequest(http.MethodGet, baseURL+"/resource", nil)
				if err != nil {
					results <- sample{failed: true, latency: time.Since(started), queued: started.Sub(scheduled)}
					continue
				}
				req.Header.Set("Cookie", cookieName+"="+token)
				resp, err := client.Do(req)
				status := 0
				if resp != nil {
					status = resp.StatusCode
					resp.Body.Close()
				}
				results <- sample{status: status, latency: time.Since(started), queued: started.Sub(scheduled), failed: err != nil}
			}
		}()
	}

	interval := time.Second / time.Duration(rps)
	ticker := time.NewTicker(interval)
	deadline := time.NewTimer(duration)
	startedAt := time.Now()
	scheduledCount := int64(0)
	for {
		select {
		case scheduled := <-ticker.C:
			select {
			case jobs <- scheduled:
				scheduledCount++
			default:
				dropped.Add(1)
			}
		case <-deadline.C:
			ticker.Stop()
			close(jobs)
			wg.Wait()
			close(results)
			<-done
			elapsed := time.Since(startedAt)
			report := summarize(samples, elapsed, rps, duration, scheduledCount, dropped.Load())
			encoded, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(encoded))
			return nil
		}
	}
}

type sample struct {
	status  int
	latency time.Duration
	queued  time.Duration
	failed  bool
}

type report struct {
	Profile        string             `json:"profile"`
	TargetRPS      int                `json:"target_rps"`
	Duration       string             `json:"duration"`
	ElapsedSeconds float64            `json:"elapsed_seconds"`
	Scheduled      int64              `json:"scheduled"`
	DroppedByGen   int64              `json:"dropped_by_generator"`
	Completed      int                `json:"completed"`
	Failed         int                `json:"failed"`
	StatusCounts   map[string]int     `json:"http_status_counts"`
	LatencyMillis  map[string]float64 `json:"latency_ms"`
	QueueMillis    map[string]float64 `json:"queue_ms"`
}

func summarize(samples []sample, elapsed time.Duration, rps int, duration time.Duration, scheduled, dropped int64) report {
	latencies := make([]time.Duration, 0, len(samples))
	queues := make([]time.Duration, 0, len(samples))
	statuses := make(map[string]int)
	failed := 0
	for _, sample := range samples {
		latencies = append(latencies, sample.latency)
		queues = append(queues, sample.queued)
		statuses[strconv.Itoa(sample.status)]++
		if sample.failed {
			failed++
		}
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	sort.Slice(queues, func(i, j int) bool { return queues[i] < queues[j] })
	percentile := func(values []time.Duration, p float64) float64 {
		if len(values) == 0 {
			return 0
		}
		index := int(float64(len(values)-1) * p)
		return float64(values[index]) / float64(time.Millisecond)
	}
	return report{
		Profile: "classic-ed25519-jwt-stateless", TargetRPS: rps,
		Duration: duration.String(), ElapsedSeconds: elapsed.Seconds(),
		Scheduled: scheduled, DroppedByGen: dropped, Completed: len(samples),
		Failed: failed, StatusCounts: statuses,
		LatencyMillis: map[string]float64{"p50": percentile(latencies, .50), "p95": percentile(latencies, .95), "p99": percentile(latencies, .99)},
		QueueMillis:   map[string]float64{"p50": percentile(queues, .50), "p95": percentile(queues, .95), "p99": percentile(queues, .99)},
	}
}

func integerEnv(name string, fallback int) (int, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	return strconv.Atoi(value)
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

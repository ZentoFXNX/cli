package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"split-token/internal/httpapi"
	"split-token/internal/protocol"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	return runWithOutput(os.Stdout)
}

func runWithOutput(output io.Writer) error {
	baseURL := strings.TrimSuffix(environment("API_BASE_URL", "http://localhost:8080"), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("API_BASE_URL must be an origin such as http://localhost:8080")
	}
	issuerToken := os.Getenv("ISSUER_TOKEN")
	if issuerToken == "" {
		return errors.New("ISSUER_TOKEN is required")
	}
	rps, err := integerEnvironment("LOAD_RPS", 500)
	if err != nil || rps < 1 || rps > 100_000 {
		return errors.New("LOAD_RPS must be an integer between 1 and 100000")
	}
	workers, err := integerEnvironment("LOAD_WORKERS", 256)
	if err != nil || workers < 1 || workers > 10_000 {
		return errors.New("LOAD_WORKERS must be an integer between 1 and 10000")
	}
	duration, err := durationEnvironment("LOAD_DURATION", 5*time.Minute)
	if err != nil || duration <= 0 {
		return errors.New("LOAD_DURATION must be a positive Go duration")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate PoP key: %w", err)
	}
	issued, err := createLoadSession(client, baseURL, issuerToken, publicKey)
	if err != nil {
		return err
	}
	defer func() {
		logoutURL := baseURL + "/logout"
		proof, proofErr := signProof(privateKey, http.MethodPost, logoutURL, issued.CTHash)
		if proofErr == nil {
			_, requestErr := doRequest(client, http.MethodPost, logoutURL, nil, map[string]string{
				"Cookie": httpapi.CTCookieName() + "=" + issued.CT,
				"DPoP":   proof,
			})
			if requestErr != nil {
				log.Printf("failed to clean up load-test session: %v", requestErr)
			}
		} else {
			log.Printf("failed to create logout proof for load-test session: %v", proofErr)
		}
	}()

	workersCount := workers
	if workersCount > rps {
		workersCount = rps
	}
	jobs := make(chan time.Time, workersCount*4)
	results := make(chan sample, workersCount*4)
	var dropped atomic.Int64
	var wg sync.WaitGroup
	samples := make([]sample, 0)
	collectorDone := make(chan struct{})
	go func() {
		defer close(collectorDone)
		for result := range results {
			samples = append(samples, result)
		}
	}()
	for i := 0; i < workersCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for scheduled := range jobs {
				proofStarted := time.Now()
				proof, err := signProof(privateKey, http.MethodGet, baseURL+"/resource", issued.CTHash)
				if err != nil {
					results <- sample{status: 0, latency: time.Since(proofStarted), failed: true}
					continue
				}
				started := time.Now()
				response, err := doRequest(client, http.MethodGet, baseURL+"/resource", nil, map[string]string{
					"Cookie": httpapi.CTCookieName() + "=" + issued.CT,
					"DPoP":   proof,
				})
				results <- sample{status: response.status, latency: time.Since(started), queued: started.Sub(scheduled), failed: err != nil}
			}
		}()
	}

	interval := time.Second / time.Duration(rps)
	ticker := time.NewTicker(interval)
	deadline := time.NewTimer(duration)
	startedAt := time.Now()
	var scheduledCount atomic.Int64
	scheduling := true
	for scheduling {
		select {
		case scheduled := <-ticker.C:
			select {
			case jobs <- scheduled:
				scheduledCount.Add(1)
			default:
				dropped.Add(1)
			}
		case <-deadline.C:
			scheduling = false
		}
	}
	ticker.Stop()
	close(jobs)
	wg.Wait()
	close(results)
	<-collectorDone
	elapsed := time.Since(startedAt)
	report := summarize(samples, elapsed, rps, duration, scheduledCount.Load(), dropped.Load())
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, string(encoded)); err != nil {
		return fmt.Errorf("write load report: %w", err)
	}
	return nil
}

type tokenData struct {
	CTHash string `json:"ct_hash"`
}

type issuedSession struct {
	CT     string
	CTHash string
}

type sample struct {
	status  int
	latency time.Duration
	queued  time.Duration
	failed  bool
}

type report struct {
	TargetRPS       int         `json:"target_rps"`
	Duration        string      `json:"duration"`
	ElapsedSeconds  float64     `json:"elapsed_seconds"`
	Scheduled       int64       `json:"scheduled"`
	DroppedByGen    int64       `json:"dropped_by_generator"`
	Completed       int         `json:"completed"`
	Successful      int         `json:"successful"`
	TransportErrors int         `json:"transport_errors"`
	ObservedRPS     float64     `json:"observed_successful_rps"`
	LatencyP50MS    float64     `json:"latency_p50_ms"`
	LatencyP95MS    float64     `json:"latency_p95_ms"`
	LatencyP99MS    float64     `json:"latency_p99_ms"`
	QueueP95MS      float64     `json:"queue_p95_ms"`
	StatusCounts    map[int]int `json:"status_counts"`
}

func createLoadSession(client *http.Client, baseURL, issuerToken string, publicKey ed25519.PublicKey) (issuedSession, error) {
	body, err := json.Marshal(map[string]any{
		"sub":             "load-test",
		"roles":           []string{"reader"},
		"dpop_public_key": base64.RawURLEncoding.EncodeToString(publicKey),
	})
	if err != nil {
		return issuedSession{}, err
	}
	response, err := doRequest(client, http.MethodPost, baseURL+"/sessions", body, map[string]string{
		"Authorization": "Bearer " + issuerToken,
	})
	if err != nil {
		return issuedSession{}, err
	}
	if response.status != http.StatusCreated {
		return issuedSession{}, fmt.Errorf("issue load-test session: HTTP %d: %s", response.status, response.body)
	}
	var data tokenData
	if err := json.Unmarshal([]byte(response.body), &data); err != nil {
		return issuedSession{}, err
	}
	for _, cookie := range response.cookies {
		if cookie.Name == httpapi.CTCookieName() && cookie.Value != "" {
			return issuedSession{CT: cookie.Value, CTHash: data.CTHash}, nil
		}
	}
	return issuedSession{}, errors.New("server did not return CT cookie")
}

type httpResult struct {
	status  int
	body    string
	cookies []*http.Cookie
}

func doRequest(client *http.Client, method, target string, body []byte, headers map[string]string) (httpResult, error) {
	request, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		return httpResult{}, err
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		return httpResult{}, err
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 16*1024))
	if err != nil {
		return httpResult{}, err
	}
	return httpResult{status: response.StatusCode, body: string(responseBody), cookies: response.Cookies()}, nil
}

func signProof(privateKey ed25519.PrivateKey, method, target, accessTokenHash string) (string, error) {
	jti, err := protocol.NewID()
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	uri := parsed.Scheme + "://" + parsed.Host + parsed.EscapedPath()
	return protocol.SignDPoP(protocol.DPoPClaims{
		Method:   method,
		URI:      uri,
		IssuedAt: time.Now().Unix(),
		JTI:      jti,
		AccessTH: accessTokenHash,
	}, privateKey)
}

func summarize(samples []sample, elapsed time.Duration, rps int, planned time.Duration, scheduled, dropped int64) report {
	latencies := make([]time.Duration, 0, len(samples))
	queueTimes := make([]time.Duration, 0, len(samples))
	statusCounts := make(map[int]int)
	successful, transportErrors := 0, 0
	for _, item := range samples {
		latencies = append(latencies, item.latency)
		queueTimes = append(queueTimes, item.queued)
		statusCounts[item.status]++
		if item.status >= 200 && item.status < 300 && !item.failed {
			successful++
		}
		if item.failed || item.status == 0 {
			transportErrors++
		}
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	sort.Slice(queueTimes, func(i, j int) bool { return queueTimes[i] < queueTimes[j] })
	elapsedSeconds := elapsed.Seconds()
	if elapsedSeconds <= 0 {
		elapsedSeconds = planned.Seconds()
	}
	return report{
		TargetRPS:       rps,
		Duration:        planned.String(),
		ElapsedSeconds:  elapsedSeconds,
		Scheduled:       scheduled,
		DroppedByGen:    dropped,
		Completed:       len(samples),
		Successful:      successful,
		TransportErrors: transportErrors,
		ObservedRPS:     float64(successful) / elapsedSeconds,
		LatencyP50MS:    percentileMS(latencies, 0.50),
		LatencyP95MS:    percentileMS(latencies, 0.95),
		LatencyP99MS:    percentileMS(latencies, 0.99),
		QueueP95MS:      percentileMS(queueTimes, 0.95),
		StatusCounts:    statusCounts,
	}
}

func percentileMS(values []time.Duration, percentile float64) float64 {
	if len(values) == 0 {
		return 0
	}
	if percentile <= 0 {
		return float64(values[0]) / float64(time.Millisecond)
	}
	index := int(math.Ceil(percentile*float64(len(values)))) - 1
	return float64(values[index]) / float64(time.Millisecond)
}

func integerEnvironment(name string, fallback int) (int, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", name, err)
	}
	return parsed, nil
}

func durationEnvironment(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be a Go duration: %w", name, err)
	}
	return parsed, nil
}

func environment(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

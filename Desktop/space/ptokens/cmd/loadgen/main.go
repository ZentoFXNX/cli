package main

import (
	"bytes"
	"encoding/json"
	"errors"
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

const cookiePrefix = "__Host-pq-jwt."

func main() {
	if err := runWithOutput(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runWithOutput(output io.Writer) error {
	baseURL := strings.TrimSuffix(environment("API_BASE_URL", "http://localhost:8081"), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" ||
		parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("API_BASE_URL must be an origin such as http://localhost:8081")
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
	if workers > rps {
		workers = rps
	}

	client := &http.Client{Timeout: 10 * time.Second}
	body, err := json.Marshal(map[string]any{"sub": "chunked-load-test", "roles": []string{"reader"}})
	if err != nil {
		return err
	}
	issued, err := doRequest(client, http.MethodPost, baseURL+"/sessions", body, map[string]string{
		"Authorization": "Bearer " + issuerToken,
		"Content-Type":  "application/json",
	})
	if err != nil {
		return err
	}
	if issued.status != http.StatusCreated {
		return fmt.Errorf("issue load-test JWT: HTTP %d: %s", issued.status, issued.body)
	}
	var metadata issueMetadata
	if err := json.Unmarshal([]byte(issued.body), &metadata); err != nil {
		return fmt.Errorf("decode issue metadata: %w", err)
	}
	cookie, cookieBytes, err := cookieHeader(issued.cookies)
	if err != nil {
		return err
	}

	workersCount := workers
	jobs := make(chan time.Time, workersCount*4)
	results := make(chan sample, workersCount*4)
	var dropped atomic.Int64
	var scheduledCount atomic.Int64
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
				started := time.Now()
				result, err := doRequest(client, http.MethodGet, baseURL+"/resource", nil, map[string]string{
					"Cookie": cookie,
				})
				results <- sample{
					status: result.status, latency: time.Since(started),
					queued: started.Sub(scheduled), failed: err != nil,
				}
			}
		}()
	}

	interval := time.Second / time.Duration(rps)
	ticker := time.NewTicker(interval)
	deadline := time.NewTimer(duration)
	startedAt := time.Now()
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

	report := summarize(
		samples, time.Since(startedAt), rps, duration,
		scheduledCount.Load(), dropped.Load(), metadata, cookieBytes,
	)
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, string(encoded))
	return err
}

type issueMetadata struct {
	TokenBytes      int `json:"token_bytes"`
	CookieChunks    int `json:"cookie_chunks"`
	CookieNameBytes int `json:"cookie_name_value_bytes"`
}

type sample struct {
	status  int
	latency time.Duration
	queued  time.Duration
	failed  bool
}

type report struct {
	Profile           string      `json:"profile"`
	TargetRPS         int         `json:"target_rps"`
	Duration          string      `json:"duration"`
	ElapsedSeconds    float64     `json:"elapsed_seconds"`
	Scheduled         int64       `json:"scheduled"`
	DroppedByGen      int64       `json:"dropped_by_generator"`
	Completed         int         `json:"completed"`
	Successful        int         `json:"successful"`
	TransportErrors   int         `json:"transport_errors"`
	ObservedRPS       float64     `json:"observed_successful_rps"`
	LatencyP50MS      float64     `json:"latency_p50_ms"`
	LatencyP95MS      float64     `json:"latency_p95_ms"`
	LatencyP99MS      float64     `json:"latency_p99_ms"`
	QueueP95MS        float64     `json:"queue_p95_ms"`
	JWTTokenBytes     int         `json:"jwt_token_bytes"`
	CookieChunks      int         `json:"cookie_chunks"`
	CookieHeaderBytes int         `json:"cookie_header_bytes"`
	StatusCounts      map[int]int `json:"status_counts"`
}

type httpResult struct {
	status  int
	body    string
	cookies []*http.Cookie
}

func cookieHeader(cookies []*http.Cookie) (string, int, error) {
	parts := make(map[int]string)
	for _, cookie := range cookies {
		if !strings.HasPrefix(cookie.Name, cookiePrefix) {
			continue
		}
		indexText := strings.TrimPrefix(cookie.Name, cookiePrefix)
		index, err := strconv.Atoi(indexText)
		if err != nil || strconv.Itoa(index) != indexText || index < 0 || index >= 8 ||
			cookie.Value == "" {
			return "", 0, errors.New("server returned malformed JWT cookie chunks")
		}
		if _, exists := parts[index]; exists {
			return "", 0, errors.New("server returned duplicate JWT cookie chunk")
		}
		parts[index] = cookie.Value
	}
	if len(parts) == 0 {
		return "", 0, errors.New("server returned no JWT cookie chunks")
	}
	var header strings.Builder
	for index := 0; index < len(parts); index++ {
		value, ok := parts[index]
		if !ok {
			return "", 0, errors.New("server returned non-contiguous JWT cookie chunks")
		}
		if index > 0 {
			header.WriteString("; ")
		}
		header.WriteString(cookiePrefix)
		header.WriteString(strconv.Itoa(index))
		header.WriteByte('=')
		header.WriteString(value)
	}
	return header.String(), header.Len(), nil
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

func summarize(samples []sample, elapsed time.Duration, rps int, planned time.Duration, scheduled, dropped int64, metadata issueMetadata, cookieBytes int) report {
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
		Profile:   "ml-dsa-65-chunked-stateless-jwt",
		TargetRPS: rps, Duration: planned.String(), ElapsedSeconds: elapsedSeconds,
		Scheduled: scheduled, DroppedByGen: dropped, Completed: len(samples),
		Successful: successful, TransportErrors: transportErrors,
		ObservedRPS:       float64(successful) / elapsedSeconds,
		LatencyP50MS:      percentileMS(latencies, .50),
		LatencyP95MS:      percentileMS(latencies, .95),
		LatencyP99MS:      percentileMS(latencies, .99),
		QueueP95MS:        percentileMS(queueTimes, .95),
		JWTTokenBytes:     metadata.TokenBytes,
		CookieChunks:      metadata.CookieChunks,
		CookieHeaderBytes: cookieBytes,
		StatusCounts:      statusCounts,
	}
}

func percentileMS(values []time.Duration, percentile float64) float64 {
	if len(values) == 0 {
		return 0
	}
	index := int(float64(len(values))*percentile+0.999999) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(values) {
		index = len(values) - 1
	}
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

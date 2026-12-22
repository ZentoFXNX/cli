package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

//go:embed index.html app.js style.css
var assets embed.FS

type config struct {
	listenAddress  string
	splitAPI       *url.URL
	edAPI          *url.URL
	pqAPI          *url.URL
	splitPublicURL string
	issuerTokens   map[string]string
}

type frontendConfig struct {
	SplitPublicBaseURL string            `json:"splitPublicBaseURL"`
	IssuerTokens       map[string]string `json:"issuerTokens"`
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	handler, err := newHandler(cfg)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              cfg.listenAddress,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 * 1024,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serverErrors := make(chan error, 1)
	go func() {
		log.Printf("token comparison UI listening on %s", cfg.listenAddress)
		serverErrors <- server.ListenAndServe()
	}()
	select {
	case err := <-serverErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("HTTP server: %w", err)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shut down web server: %w", err)
		}
	}
	return nil
}

func loadConfig() (config, error) {
	splitAPI, err := parseOrigin(environment("SPLIT_API_URL", "http://localhost:8080"))
	if err != nil {
		return config{}, fmt.Errorf("SPLIT_API_URL: %w", err)
	}
	edAPI, err := parseOrigin(environment("ED_API_URL", "http://localhost:8082"))
	if err != nil {
		return config{}, fmt.Errorf("ED_API_URL: %w", err)
	}
	pqAPI, err := parseOrigin(environment("PQ_API_URL", "http://localhost:8081"))
	if err != nil {
		return config{}, fmt.Errorf("PQ_API_URL: %w", err)
	}
	splitPublicURL, err := parseOrigin(environment("SPLIT_PUBLIC_BASE_URL", splitAPI.String()))
	if err != nil {
		return config{}, fmt.Errorf("SPLIT_PUBLIC_BASE_URL: %w", err)
	}
	return config{
		listenAddress:  environment("WEB_ADDR", "127.0.0.1:8090"),
		splitAPI:       splitAPI,
		edAPI:          edAPI,
		pqAPI:          pqAPI,
		splitPublicURL: strings.TrimSuffix(splitPublicURL.String(), "/"),
		issuerTokens: map[string]string{
			"split": environment("SPLIT_ISSUER_TOKEN", ""),
			"ed":    environment("ED_ISSUER_TOKEN", ""),
			"pq":    environment("PQ_ISSUER_TOKEN", ""),
		},
	}, nil
}

func parseOrigin(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Host == "" || parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("must be an http(s) origin without path, query, or fragment")
	}
	return parsed, nil
}

func newHandler(cfg config) (http.Handler, error) {
	if cfg.splitAPI == nil || cfg.edAPI == nil || cfg.pqAPI == nil ||
		cfg.splitPublicURL == "" {
		return nil, errors.New("invalid web proxy configuration")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /config.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(frontendConfig{
			SplitPublicBaseURL: cfg.splitPublicURL,
			IssuerTokens:       cfg.issuerTokens,
		}); err != nil {
			log.Printf("write frontend config: %v", err)
		}
	})
	mux.Handle("/api/split/", proxy(cfg.splitAPI, "/api/split", "split-token"))
	mux.Handle("/api/ed/", proxy(cfg.edAPI, "/api/ed", "ed25519-jwt"))
	mux.Handle("/api/pq/", proxy(cfg.pqAPI, "/api/pq", "chunked-ml-dsa-65-jwt"))
	sub, err := fs.Sub(assets, ".")
	if err != nil {
		return nil, fmt.Errorf("open embedded web assets: %w", err)
	}
	staticFiles := http.FileServer(http.FS(sub))
	mux.Handle("GET /{$}", staticFiles)
	mux.Handle("GET /app.js", staticFiles)
	mux.Handle("GET /style.css", staticFiles)
	return securityHeaders(mux), nil
}

func proxy(target *url.URL, prefix, tokenFormat string) http.Handler {
	reverseProxy := httputil.NewSingleHostReverseProxy(target)
	reverseProxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("proxy %s request: %v", prefix, err)
		http.Error(w, "authentication API unavailable", http.StatusBadGateway)
	}
	return http.StripPrefix(prefix, requestLog(tokenFormat, prefix, reverseProxy))
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.status = status
	w.wrote = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func requestLog(tokenFormat, prefix string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		result := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(result, r)
		path := strings.TrimPrefix(r.URL.Path, prefix)
		log.Printf(
			"token_check format=%s method=%s path=%s outcome=%s status=%d duration=%s",
			tokenFormat, r.Method, path, requestOutcome(path, result.status),
			result.status, time.Since(started).Round(time.Microsecond),
		)
	})
}

func requestOutcome(path string, status int) string {
	switch path {
	case "/resource":
		switch {
		case status >= 200 && status < 300:
			return "accepted"
		case status == http.StatusUnauthorized:
			return "rejected"
		default:
			return "error"
		}
	case "/sessions", "/resume":
		switch status {
		case http.StatusCreated:
			return "issued"
		case http.StatusUnauthorized:
			return "issuer_rejected"
		default:
			return "error"
		}
	case "/refresh":
		switch status {
		case http.StatusOK:
			return "rotated"
		case http.StatusUnauthorized:
			return "rejected"
		default:
			return "error"
		}
	case "/logout":
		switch status {
		case http.StatusOK:
			return "revoked"
		case http.StatusUnauthorized:
			return "rejected"
		default:
			return "error"
		}
	default:
		return "request"
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func environment(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

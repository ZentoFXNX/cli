package main

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"split-token/internal/httpapi"
	"split-token/internal/service"
	"split-token/internal/store"
)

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
	state, err := store.NewValkey(cfg.valkeyAddress)
	if err != nil {
		return err
	}
	defer state.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := state.Ping(ctx); err != nil {
		cancel()
		return err
	}
	cancel()

	auth, err := service.New(service.Config{
		Store:         state,
		IssuerToken:   cfg.issuerToken,
		Issuer:        cfg.issuer,
		Audience:      cfg.audience,
		PublicBaseURL: cfg.publicBaseURL,
		CTKeyID:       cfg.ctKeyID,
		PQKeyID:       cfg.pqKeyID,
		CTPrivateKey:  cfg.ctPrivateKey,
		CTPublicKey:   cfg.ctPublicKey,
		PQPrivateKey:  cfg.pqPrivateKey,
		PQPublicKey:   cfg.pqPublicKey,
		CTTTL:         cfg.ctTTL,
		SessionTTL:    cfg.sessionTTL,
		ProofMaxAge:   cfg.proofMaxAge,
		CookieSecure:  true,
	})
	if err != nil {
		return fmt.Errorf("configure authentication service: %w", err)
	}

	server := &http.Server{
		Addr:              cfg.listenAddress,
		Handler:           httpapi.New(auth, apiFeatures(cfg.mode)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serverErrors := make(chan error, 1)
	go func() {
		log.Printf("listening on %s; mode=%s; Valkey=%s", cfg.listenAddress, cfg.mode, cfg.valkeyAddress)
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
			return fmt.Errorf("shut down HTTP server: %w", err)
		}
	}
	return nil
}

type config struct {
	mode          string
	listenAddress string
	valkeyAddress string
	publicBaseURL string
	issuer        string
	audience      string
	ctKeyID       string
	pqKeyID       string
	issuerToken   string
	ctPrivateKey  ed25519.PrivateKey
	ctPublicKey   ed25519.PublicKey
	pqPrivateKey  *mldsa.PrivateKey
	pqPublicKey   *mldsa.PublicKey
	ctTTL         time.Duration
	sessionTTL    time.Duration
	proofMaxAge   time.Duration
}

func loadConfig() (config, error) {
	mode := stringEnvironment("MODE", "all")
	if mode != "all" && mode != "idp" && mode != "resource" {
		return config{}, errors.New("MODE must be all, idp, or resource")
	}
	var (
		ctPrivate ed25519.PrivateKey
		ctPublic  ed25519.PublicKey
		pqPrivate *mldsa.PrivateKey
		pqPublic  *mldsa.PublicKey
	)
	if mode == "resource" {
		ctPublicBytes, err := decodeEnvironmentKey("CT_ED25519_PUBLIC_KEY", ed25519.PublicKeySize)
		if err != nil {
			return config{}, err
		}
		ctPublic = ed25519.PublicKey(ctPublicBytes)
		pqPublicBytes, err := decodeEnvironmentKey("PQT_MLDSA65_PUBLIC_KEY", mldsa.MLDSA65().PublicKeySize())
		if err != nil {
			return config{}, err
		}
		pqPublic, err = mldsa.NewPublicKey(mldsa.MLDSA65(), pqPublicBytes)
		if err != nil {
			return config{}, fmt.Errorf("decode ML-DSA-65 public key: %w", err)
		}
	} else {
		ctSeed, err := decodeEnvironmentKey("CT_ED25519_SEED", ed25519.SeedSize)
		if err != nil {
			return config{}, err
		}
		pqSeed, err := decodeEnvironmentKey("PQT_MLDSA65_SEED", mldsa.PrivateKeySize)
		if err != nil {
			return config{}, err
		}
		ctPrivate = ed25519.NewKeyFromSeed(ctSeed)
		ctPublic = ctPrivate.Public().(ed25519.PublicKey)
		pqPrivate, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), pqSeed)
		if err != nil {
			return config{}, fmt.Errorf("decode ML-DSA-65 seed: %w", err)
		}
		pqPublic = pqPrivate.PublicKey()
	}
	issuerToken := os.Getenv("ISSUER_TOKEN")
	if mode != "resource" && issuerToken == "" {
		return config{}, errors.New("ISSUER_TOKEN is required for MODE=all or MODE=idp; run `go run ./cmd/keygen` for local lab keys")
	}
	ctTTL, err := durationEnvironment("CT_TTL", 2*time.Minute)
	if err != nil {
		return config{}, err
	}
	sessionTTL, err := durationEnvironment("SESSION_TTL", 8*time.Hour)
	if err != nil {
		return config{}, err
	}
	proofMaxAge, err := durationEnvironment("PROOF_MAX_AGE", 30*time.Second)
	if err != nil {
		return config{}, err
	}
	if ctTTL <= 0 || sessionTTL <= ctTTL || proofMaxAge <= 0 {
		return config{}, errors.New("require CT_TTL > 0, SESSION_TTL > CT_TTL, and PROOF_MAX_AGE > 0")
	}
	return config{
		mode:          mode,
		listenAddress: stringEnvironment("LISTEN_ADDR", ":8080"),
		valkeyAddress: valkeyEnvironment(),
		publicBaseURL: stringEnvironment("PUBLIC_BASE_URL", "http://localhost:8080"),
		issuer:        stringEnvironment("TOKEN_ISSUER", "split-token-lab"),
		audience:      stringEnvironment("TOKEN_AUDIENCE", "split-token-resource"),
		ctKeyID:       stringEnvironment("CT_KEY_ID", "ct-lab-1"),
		pqKeyID:       stringEnvironment("PQ_KEY_ID", "pq-lab-1"),
		issuerToken:   issuerToken,
		ctPrivateKey:  ctPrivate,
		ctPublicKey:   ctPublic,
		pqPrivateKey:  pqPrivate,
		pqPublicKey:   pqPublic,
		ctTTL:         ctTTL,
		sessionTTL:    sessionTTL,
		proofMaxAge:   proofMaxAge,
	}, nil
}

func apiFeatures(mode string) httpapi.Features {
	switch mode {
	case "idp":
		return httpapi.Features{
			Health: true, Keys: true, Issuer: true, Resume: true,
			Refresh: true, Logout: true,
		}
	case "resource":
		return httpapi.Features{Health: true, Keys: true, Resource: true}
	default:
		return httpapi.Features{
			Health: true, Keys: true, Issuer: true, Resume: true,
			Refresh: true, Resource: true, Logout: true,
		}
	}
}

func valkeyEnvironment() string {
	if value := os.Getenv("VALKEY_URL"); value != "" {
		return value
	}
	return stringEnvironment("VALKEY_ADDR", "127.0.0.1:6379")
}

func decodeEnvironmentKey(name string, expectedLength int) ([]byte, error) {
	value := os.Getenv(name)
	if value == "" {
		return nil, fmt.Errorf("%s is required; run `go run ./cmd/keygen` to create local development keys", name)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s must be unpadded base64url: %w", name, err)
	}
	if len(decoded) != expectedLength {
		return nil, fmt.Errorf("%s must decode to %d bytes", name, expectedLength)
	}
	return decoded, nil
}

func durationEnvironment(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be a Go duration: %w", name, err)
	}
	return duration, nil
}

func stringEnvironment(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

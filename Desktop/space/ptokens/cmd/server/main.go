package main

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"ptokens/internal/chunkedapi"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	seed, err := decodeKey("PQT_MLDSA65_SEED", mldsa.PrivateKeySize)
	if err != nil {
		return err
	}
	privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return fmt.Errorf("decode ML-DSA-65 private key: %w", err)
	}
	if encodedPublic := os.Getenv("PQT_MLDSA65_PUBLIC_KEY"); encodedPublic != "" {
		raw, err := base64.RawURLEncoding.DecodeString(encodedPublic)
		if err != nil {
			return fmt.Errorf("decode PQT_MLDSA65_PUBLIC_KEY: %w", err)
		}
		publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			return fmt.Errorf("decode ML-DSA-65 public key: %w", err)
		}
		if !privateKey.PublicKey().Equal(publicKey) {
			return errors.New("PQT_MLDSA65_PUBLIC_KEY does not match seed")
		}
	}
	issuerToken := os.Getenv("ISSUER_TOKEN")
	if issuerToken == "" {
		return errors.New("ISSUER_TOKEN is required; run go run ./cmd/keygen")
	}
	tokenTTL, err := durationEnvironment("TOKEN_TTL", 2*time.Minute)
	if err != nil || tokenTTL <= 0 {
		return errors.New("TOKEN_TTL must be a positive Go duration")
	}
	chunkBytes, err := integerEnvironment("COOKIE_CHUNK_BYTES", 3500)
	if err != nil {
		return err
	}
	handler, err := chunkedapi.New(chunkedapi.Config{
		IssuerToken: issuerToken,
		Issuer:      stringEnvironment("TOKEN_ISSUER", "chunked-pq-lab"),
		Audience:    stringEnvironment("TOKEN_AUDIENCE", "chunked-pq-resource"),
		KeyID:       stringEnvironment("PQ_KEY_ID", "pq-lab-1"),
		PrivateKey:  privateKey,
		PublicKey:   privateKey.PublicKey(),
		TokenTTL:    tokenTTL,
		ChunkBytes:  chunkBytes,
	})
	if err != nil {
		return fmt.Errorf("configure chunked JWT API: %w", err)
	}
	server := &http.Server{
		Addr:              stringEnvironment("LISTEN_ADDR", ":8081"),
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
		log.Printf("listening on %s; profile=ml-dsa-65-chunked-jwt", server.Addr)
		serverErrors <- server.ListenAndServe()
	}()
	select {
	case err := <-serverErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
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

func decodeKey(name string, expectedLength int) ([]byte, error) {
	value := os.Getenv(name)
	if value == "" {
		return nil, fmt.Errorf("%s is required; run go run ./cmd/keygen", name)
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s must be unpadded base64url: %w", name, err)
	}
	if len(raw) != expectedLength {
		return nil, fmt.Errorf("%s must decode to %d bytes", name, expectedLength)
	}
	return raw, nil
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

func stringEnvironment(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"normaltoken/internal/protocol"
)

const cookieName = "__Host-jwt"

type requestBody struct {
	Subject string   `json:"sub"`
	Roles   []string `json:"roles"`
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	privateKey, publicKey, err := loadSigningKeys()
	if err != nil {
		return err
	}
	issuerToken := os.Getenv("ISSUER_TOKEN")
	if issuerToken == "" {
		return errors.New("ISSUER_TOKEN is required")
	}
	keyID := env("JWT_KEY_ID", "jwt-ed25519-1")
	issuer := env("TOKEN_ISSUER", "normal-token-lab")
	audience := env("TOKEN_AUDIENCE", "normal-token-resource")
	tokenTTL, err := duration("TOKEN_TTL", 2*time.Minute)
	if err != nil || tokenTTL <= 0 {
		return errors.New("TOKEN_TTL must be a positive duration")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"kid": keyID, "alg": "EdDSA",
			"public_key": base64.RawURLEncoding.EncodeToString(publicKey),
		})
	})
	mux.HandleFunc("POST /sessions", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+issuerToken {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var body requestBody
		if !decodeRequest(w, r, &body) || body.Subject == "" || len(body.Subject) > 256 || len(body.Roles) > 64 {
			writeError(w, http.StatusBadRequest, "invalid request")
			return
		}
		for _, role := range body.Roles {
			if role == "" || len(role) > 128 {
				writeError(w, http.StatusBadRequest, "invalid request")
				return
			}
		}
		now := time.Now().UTC()
		sessionID, err := protocol.NewID()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		jti, err := protocol.NewID()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		token, err := protocol.Sign(protocol.Claims{
			Issuer: issuer, Audience: audience, SessionID: sessionID,
			Subject: body.Subject, Roles: append([]string(nil), body.Roles...),
			IssuedAt: now.Unix(), ExpiresAt: now.Add(tokenTTL).Unix(), JTI: jti,
		}, keyID, privateKey)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: cookieName, Value: token, Path: "/", HttpOnly: true,
			Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(tokenTTL.Seconds()),
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"token_type": "Bearer", "expires_at": now.Add(tokenTTL).UTC().Format(time.RFC3339),
		})
	})
	mux.HandleFunc("GET /resource", func(w http.ResponseWriter, r *http.Request) {
		var token string
		count := 0
		for _, cookie := range r.Cookies() {
			if cookie.Name == cookieName {
				token = cookie.Value
				count++
			}
		}
		if count != 1 || token == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		claims, err := protocol.Verify(token, keyID, publicKey)
		now := time.Now().Unix()
		if err != nil || claims.Issuer != issuer || claims.Audience != audience ||
			claims.Subject == "" || claims.SessionID == "" || claims.JTI == "" ||
			claims.IssuedAt > now || claims.ExpiresAt <= now {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sub": claims.Subject, "roles": claims.Roles})
	})

	server := &http.Server{
		Addr: env("LISTEN_ADDR", ":8080"), Handler: securityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 * 1024,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serverErrors := make(chan error, 1)
	go func() {
		log.Printf("listening on %s; profile=classic-ed25519-jwt", server.Addr)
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
		return server.Shutdown(shutdownCtx)
	}
	return nil
}

func loadSigningKeys() (ed25519.PrivateKey, ed25519.PublicKey, error) {
	seedValue := os.Getenv("JWT_ED25519_SEED")
	if seedValue == "" {
		return nil, nil, errors.New("JWT_ED25519_SEED is required; run go run ./cmd/keygen")
	}
	seed, err := base64.RawURLEncoding.DecodeString(seedValue)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, nil, errors.New("JWT_ED25519_SEED must be an unpadded base64url Ed25519 seed")
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if publicValue := os.Getenv("JWT_ED25519_PUBLIC_KEY"); publicValue != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(publicValue)
		if err == nil && len(decoded) == ed25519.PublicKeySize &&
			!ed25519.PublicKey(decoded).Equal(publicKey) {
			return nil, nil, errors.New("JWT_ED25519_PUBLIC_KEY does not match seed")
		}
	}
	return privateKey, publicKey, nil
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func duration(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	return time.ParseDuration(value)
}

func decodeRequest(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

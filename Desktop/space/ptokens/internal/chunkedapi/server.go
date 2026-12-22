package chunkedapi

import (
	"crypto/mldsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ptokens/internal/chunkedjwt"
)

const (
	cookiePrefix    = "__Host-pq-jwt."
	maxRequestBytes = 32 * 1024
	minChunkBytes   = 2048
	maxChunkBytes   = 3800
)

type Config struct {
	IssuerToken string
	Issuer      string
	Audience    string
	KeyID       string
	PrivateKey  *mldsa.PrivateKey
	PublicKey   *mldsa.PublicKey
	TokenTTL    time.Duration
	ChunkBytes  int
}

type API struct {
	cfg Config
}

type issueRequest struct {
	Subject string   `json:"sub"`
	Roles   []string `json:"roles"`
}

func New(cfg Config) (http.Handler, error) {
	if cfg.IssuerToken == "" || cfg.Issuer == "" || cfg.Audience == "" ||
		cfg.KeyID == "" || cfg.PrivateKey == nil || cfg.PublicKey == nil ||
		!cfg.PrivateKey.PublicKey().Equal(cfg.PublicKey) ||
		cfg.TokenTTL <= 0 || cfg.ChunkBytes < minChunkBytes || cfg.ChunkBytes > maxChunkBytes {
		return nil, errors.New("invalid chunked JWT configuration")
	}
	api := &API{cfg: cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", api.health)
	mux.HandleFunc("GET /keys", api.keys)
	mux.HandleFunc("POST /sessions", api.createSession)
	mux.HandleFunc("GET /resource", api.resource)
	return securityHeaders(mux), nil
}

func (a *API) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) keys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"kid": a.cfg.KeyID, "alg": chunkedjwt.Algorithm,
		"public_key": base64.RawURLEncoding.EncodeToString(a.cfg.PublicKey.Bytes()),
	})
}

func (a *API) createSession(w http.ResponseWriter, r *http.Request) {
	if !a.authorizedIssuer(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var body issueRequest
	if err := decodeJSON(w, r, &body); err != nil ||
		body.Subject == "" || len(body.Subject) > 256 || len(body.Roles) > 64 {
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
	sessionID, err := chunkedjwt.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	jti, err := chunkedjwt.NewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	token, err := chunkedjwt.Sign(chunkedjwt.Claims{
		Issuer: a.cfg.Issuer, Audience: a.cfg.Audience,
		Subject: body.Subject, Roles: append([]string(nil), body.Roles...),
		SessionID: sessionID, JWTID: jti,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(a.cfg.TokenTTL).Unix(),
	}, a.cfg.KeyID, a.cfg.PrivateKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not sign token")
		return
	}
	chunks, err := chunkedjwt.Split(token, a.cfg.ChunkBytes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token exceeds cookie chunk limits")
		return
	}
	headerValueBytes := 0
	for index, chunk := range chunks {
		name := cookiePrefix + strconv.Itoa(index)
		headerValueBytes += len(name) + 1 + len(chunk)
		http.SetCookie(w, &http.Cookie{
			Name: name, Value: chunk, Path: "/", HttpOnly: true,
			Secure: true, SameSite: http.SameSiteStrictMode,
			MaxAge: int(a.cfg.TokenTTL.Seconds()),
		})
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token_bytes": len(token), "cookie_chunks": len(chunks),
		"cookie_name_value_bytes": headerValueBytes,
		"expires_at":              now.Add(a.cfg.TokenTTL).UTC().Format(time.RFC3339),
	})
}

func (a *API) resource(w http.ResponseWriter, r *http.Request) {
	chunks, ok := readTokenChunks(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	token, err := chunkedjwt.Join(chunks)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	claims, err := chunkedjwt.Verify(token, a.cfg.KeyID, a.cfg.PublicKey)
	now := time.Now().Unix()
	if err != nil || claims.Issuer != a.cfg.Issuer || claims.Audience != a.cfg.Audience ||
		claims.Subject == "" || claims.SessionID == "" || claims.JWTID == "" ||
		claims.IssuedAt > now+60 || claims.ExpiresAt <= now ||
		claims.ExpiresAt <= claims.IssuedAt ||
		claims.ExpiresAt-claims.IssuedAt > int64(a.cfg.TokenTTL.Seconds())+1 {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sub": claims.Subject, "roles": claims.Roles})
}

func (a *API) authorizedIssuer(r *http.Request) bool {
	const prefix = "Bearer "
	value := r.Header.Get("Authorization")
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	token := strings.TrimPrefix(value, prefix)
	return len(token) == len(a.cfg.IssuerToken) &&
		subtle.ConstantTimeCompare([]byte(token), []byte(a.cfg.IssuerToken)) == 1
}

func readTokenChunks(r *http.Request) (map[int]string, bool) {
	chunks := make(map[int]string)
	for _, cookie := range r.Cookies() {
		if !strings.HasPrefix(cookie.Name, cookiePrefix) {
			continue
		}
		suffix := strings.TrimPrefix(cookie.Name, cookiePrefix)
		index, err := strconv.Atoi(suffix)
		if err != nil || strconv.Itoa(index) != suffix ||
			index < 0 || index >= chunkedjwt.MaxChunks || cookie.Value == "" {
			return nil, false
		}
		if _, exists := chunks[index]; exists {
			return nil, false
		}
		chunks[index] = cookie.Value
	}
	return chunks, len(chunks) > 0
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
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

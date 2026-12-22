package httpapi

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
	"strings"
	"time"

	"split-token/internal/protocol"
	"split-token/internal/service"
)

const (
	ctCookieName      = "__Host-ct"
	refreshCookieName = "__Host-refresh"
	maxRequestBytes   = 32 * 1024
)

func CTCookieName() string      { return ctCookieName }
func RefreshCookieName() string { return refreshCookieName }

type API struct {
	service *service.Service
}

type Features struct {
	Health   bool
	Keys     bool
	Issuer   bool
	Resume   bool
	Refresh  bool
	Resource bool
	Logout   bool
}

func New(service *service.Service, options ...Features) http.Handler {
	api := &API{service: service}
	features := Features{
		Health: true, Keys: true, Issuer: true, Resume: true,
		Refresh: true, Resource: true, Logout: true,
	}
	if len(options) > 0 {
		features = options[0]
	}
	mux := http.NewServeMux()
	if features.Health {
		mux.HandleFunc("GET /healthz", api.health)
	}
	if features.Keys {
		mux.HandleFunc("GET /keys", api.keys)
	}
	if features.Issuer {
		mux.HandleFunc("POST /sessions", api.createSession)
	}
	if features.Resume {
		mux.HandleFunc("POST /resume", api.resume)
	}
	if features.Refresh {
		mux.HandleFunc("POST /refresh", api.refresh)
	}
	if features.Resource {
		mux.HandleFunc("GET /resource", api.resource)
	}
	if features.Logout {
		mux.HandleFunc("POST /logout", api.logout)
	}
	return securityHeaders(mux)
}

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := a.serviceStorePing(ctx); err != nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) keys(w http.ResponseWriter, _ *http.Request) {
	ctKeyID, pqKeyID, ctPublic, pqPublic := a.service.PublicKeys()
	writeJSON(w, http.StatusOK, struct {
		CTKeyID  string `json:"ct_kid"`
		CTAlg    string `json:"ct_alg"`
		CTPublic string `json:"ct_public_key"`
		PQKeyID  string `json:"pq_kid"`
		PQAlg    string `json:"pq_alg"`
		PQPublic string `json:"pq_public_key"`
	}{
		CTKeyID: ctKeyID, CTAlg: "EdDSA", CTPublic: ctPublic,
		PQKeyID: pqKeyID, PQAlg: protocol.PQAlgorithm, PQPublic: pqPublic,
	})
}

func (a *API) createSession(w http.ResponseWriter, r *http.Request) {
	if !a.authorizedIssuer(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	body, publicKey, ok := a.readIssueRequest(w, r)
	if !ok {
		return
	}
	issued, err := a.service.Issue(r.Context(), body.Subject, body.Roles, publicKey)
	if err != nil {
		a.writeServiceError(w, err)
		return
	}
	a.setCookies(w, issued)
	writeJSON(w, http.StatusCreated, proofInputs(issued))
}

func (a *API) resume(w http.ResponseWriter, r *http.Request) {
	if !a.authorizedIssuer(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	body, publicKey, ok := a.readIssueRequest(w, r)
	if !ok {
		return
	}
	previousRefresh, found := readUniqueCookie(r, refreshCookieName)
	refreshCookieCount := cookieCount(r, refreshCookieName)
	if refreshCookieCount > 1 || (refreshCookieCount == 1 && !found) {
		writeError(w, http.StatusBadRequest, "invalid refresh cookie")
		return
	}
	issued, err := a.service.Resume(r.Context(), previousRefresh, body.Subject, body.Roles, publicKey)
	if err != nil {
		a.writeServiceError(w, err)
		return
	}
	a.setCookies(w, issued)
	writeJSON(w, http.StatusCreated, proofInputs(issued))
}

type issueRequest struct {
	Subject   string   `json:"sub"`
	Roles     []string `json:"roles"`
	PublicKey string   `json:"dpop_public_key"`
}

func (a *API) readIssueRequest(w http.ResponseWriter, r *http.Request) (issueRequest, ed25519.PublicKey, bool) {
	var body issueRequest
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return issueRequest{}, nil, false
	}
	publicKeyBytes, err := base64.RawURLEncoding.DecodeString(body.PublicKey)
	if err != nil || len(publicKeyBytes) != ed25519.PublicKeySize {
		writeError(w, http.StatusBadRequest, "invalid DPoP public key")
		return issueRequest{}, nil, false
	}
	for _, role := range body.Roles {
		if role == "" || len(role) > 128 {
			writeError(w, http.StatusBadRequest, "invalid role")
			return issueRequest{}, nil, false
		}
	}
	return body, ed25519.PublicKey(publicKeyBytes), true
}

func (a *API) resource(w http.ResponseWriter, r *http.Request) {
	ct, ok := readUniqueCookie(r, ctCookieName)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	claims, err := a.service.Authenticate(r.Context(), ct, r.Header.Get("DPoP"), r.Method, a.service.PublicURI(r.URL.EscapedPath()))
	if err != nil {
		a.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Subject string   `json:"sub"`
		Roles   []string `json:"roles"`
	}{
		Subject: claims.Subject,
		Roles:   claims.Roles,
	})
}

func (a *API) refresh(w http.ResponseWriter, r *http.Request) {
	refresh, ok := readUniqueCookie(r, refreshCookieName)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	issued, err := a.service.Refresh(r.Context(), refresh, r.Header.Get("DPoP"), r.Method, a.service.PublicURI(r.URL.EscapedPath()))
	if err != nil {
		a.writeServiceError(w, err)
		return
	}
	a.setCookies(w, issued)
	writeJSON(w, http.StatusOK, proofInputs(issued))
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	ct, ok := readUniqueCookie(r, ctCookieName)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	err := a.service.Logout(r.Context(), ct, r.Header.Get("DPoP"), r.Method, a.service.PublicURI(r.URL.EscapedPath()))
	if err != nil {
		a.writeServiceError(w, err)
		return
	}
	clearCookie(w, ctCookieName, a.service.CookieSecure())
	clearCookie(w, refreshCookieName, a.service.CookieSecure())
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (a *API) authorizedIssuer(r *http.Request) bool {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	return a.service.AuthenticateIssuerToken(strings.TrimPrefix(header, prefix))
}

func (a *API) setCookies(w http.ResponseWriter, issued service.Issued) {
	http.SetCookie(w, &http.Cookie{
		Name:     ctCookieName,
		Value:    issued.CT,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.service.CookieSecure(),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   a.service.CTMaxAge(),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    issued.Refresh,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.service.CookieSecure(),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxAgeUntil(issued.SessionExpiresAt),
	})
}

func (a *API) writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, service.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid request")
	case errors.Is(err, service.ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "authentication state unavailable")
	default:
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func (a *API) serviceStorePing(ctx context.Context) error {
	return a.service.Ping(ctx)
}

func readUniqueCookie(r *http.Request, name string) (string, bool) {
	var value string
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == name {
			value = cookie.Value
			count++
		}
	}
	return value, count == 1 && value != ""
}

func cookieCount(r *http.Request, name string) int {
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == name {
			count++
		}
	}
	return count
}

func clearCookie(w http.ResponseWriter, name string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func maxAgeUntil(expiry time.Time) int {
	seconds := int(time.Until(expiry).Seconds())
	if seconds < 1 {
		return 1
	}
	return seconds
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func proofInputs(issued service.Issued) map[string]string {
	return map[string]string{
		"ct_hash":      issued.CTHash,
		"refresh_hash": issued.RefreshHash,
		"expires_at":   issued.ExpiresAt.UTC().Format(time.RFC3339),
	}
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

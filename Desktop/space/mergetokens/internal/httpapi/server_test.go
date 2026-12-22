package httpapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"split-token/internal/protocol"
	"split-token/internal/service"
	"split-token/internal/store"
)

func TestIssueAndAccessResourceWithCookieAndDPoP(t *testing.T) {
	ctPublic, ctPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqPrivate, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	state := store.NewMemory()
	auth, err := service.New(service.Config{
		Store:         state,
		IssuerToken:   "issuer-test-secret",
		Issuer:        "issuer.test",
		Audience:      "resource.test",
		PublicBaseURL: "https://resource.test",
		CTKeyID:       "ct-test-key",
		PQKeyID:       "pq-test-key",
		CTPrivateKey:  ctPrivate,
		CTPublicKey:   ctPublic,
		PQPrivateKey:  pqPrivate,
		PQPublicKey:   pqPrivate.PublicKey(),
		CTTTL:         2 * time.Minute,
		SessionTTL:    10 * time.Minute,
		ProofMaxAge:   30 * time.Second,
		CookieSecure:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	handler := New(auth)

	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	requestBody, err := json.Marshal(map[string]any{
		"sub":             "test-user",
		"roles":           []string{"reader"},
		"dpop_public_key": base64.RawURLEncoding.EncodeToString(clientPublic),
	})
	if err != nil {
		t.Fatal(err)
	}
	issueRequest := httptest.NewRequest(http.MethodPost, "https://resource.test/sessions", bytes.NewReader(requestBody))
	issueRequest.Header.Set("Authorization", "Bearer issuer-test-secret")
	issueResponse := httptest.NewRecorder()
	handler.ServeHTTP(issueResponse, issueRequest)
	if issueResponse.Code != http.StatusCreated {
		t.Fatalf("issue status = %d, body = %s", issueResponse.Code, issueResponse.Body.String())
	}
	var issued map[string]string
	if err := json.Unmarshal(issueResponse.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	ctCookie := findCookie(t, issueResponse.Result().Cookies(), ctCookieName)
	refreshCookie := findCookie(t, issueResponse.Result().Cookies(), refreshCookieName)
	for _, line := range issueResponse.Header().Values("Set-Cookie") {
		if strings.HasPrefix(line, ctCookieName+"=") && len([]byte(line)) >= 4096 {
			t.Fatalf("serialized CT Set-Cookie is %d bytes, want < 4096", len([]byte(line)))
		}
	}
	if !ctCookie.HttpOnly || !ctCookie.Secure || ctCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("CT cookie security attributes = %+v", ctCookie)
	}
	if !refreshCookie.HttpOnly || !refreshCookie.Secure || refreshCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("refresh cookie security attributes = %+v", refreshCookie)
	}

	jti, err := protocol.NewID()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := protocol.SignDPoP(protocol.DPoPClaims{
		Method:   http.MethodGet,
		URI:      "https://resource.test/resource",
		IssuedAt: time.Now().Unix(),
		JTI:      jti,
		AccessTH: issued["ct_hash"],
	}, clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	resourceRequest := httptest.NewRequest(http.MethodGet, "https://resource.test/resource", nil)
	resourceRequest.AddCookie(ctCookie)
	resourceRequest.Header.Set("DPoP", proof)
	resourceResponse := httptest.NewRecorder()
	handler.ServeHTTP(resourceResponse, resourceRequest)
	if resourceResponse.Code != http.StatusOK || !strings.Contains(resourceResponse.Body.String(), `"sub":"test-user"`) {
		t.Fatalf("resource response status = %d, body = %s", resourceResponse.Code, resourceResponse.Body.String())
	}

	replayResponse := httptest.NewRecorder()
	handler.ServeHTTP(replayResponse, resourceRequest)
	if replayResponse.Code != http.StatusUnauthorized {
		t.Fatalf("replayed proof status = %d, want %d", replayResponse.Code, http.StatusUnauthorized)
	}

}

func findCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	var found *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name != name {
			continue
		}
		if found != nil {
			t.Fatalf("duplicate %q cookies", name)
		}
		found = cookie
	}
	if found == nil {
		t.Fatalf("missing %q cookie", name)
	}
	return found
}

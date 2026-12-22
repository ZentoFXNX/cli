package chunkedapi

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIssueSetsChunksAndResourceReassemblesJWT(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		IssuerToken: "issuer-secret", Issuer: "issuer", Audience: "resource",
		KeyID: "pq-1", PrivateKey: privateKey, PublicKey: privateKey.PublicKey(),
		TokenTTL: 2 * time.Minute, ChunkBytes: 3500,
	})
	if err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"sub":"user","roles":["reader"]}`)
	request := httptest.NewRequest(http.MethodPost, "/sessions", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer issuer-secret")
	issued := httptest.NewRecorder()
	handler.ServeHTTP(issued, request)
	if issued.Code != http.StatusCreated {
		t.Fatalf("issue returned %d: %s", issued.Code, issued.Body)
	}
	cookies := issued.Result().Cookies()
	if len(cookies) < 2 {
		t.Fatalf("got %d cookie chunks, want at least 2", len(cookies))
	}
	var metadata struct {
		TokenBytes   int `json:"token_bytes"`
		CookieChunks int `json:"cookie_chunks"`
	}
	if err := json.Unmarshal(issued.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.CookieChunks != len(cookies) || metadata.TokenBytes <= 3500 {
		t.Fatalf("unexpected issue metadata: %+v; cookies=%d", metadata, len(cookies))
	}

	resourceRequest := httptest.NewRequest(http.MethodGet, "/resource", nil)
	var cookieHeader strings.Builder
	for index, cookie := range cookies {
		if cookie.Name != cookiePrefix+strconv.Itoa(index) || len(cookie.Value) > 3500 {
			t.Fatalf("unexpected cookie chunk %d: %q, %d bytes", index, cookie.Name, len(cookie.Value))
		}
		if index > 0 {
			cookieHeader.WriteString("; ")
		}
		cookieHeader.WriteString(cookie.Name)
		cookieHeader.WriteByte('=')
		cookieHeader.WriteString(cookie.Value)
	}
	resourceRequest.Header.Set("Cookie", cookieHeader.String())
	resource := httptest.NewRecorder()
	handler.ServeHTTP(resource, resourceRequest)
	if resource.Code != http.StatusOK {
		t.Fatalf("resource returned %d: %s", resource.Code, resource.Body)
	}
}

func TestResourceRejectsMissingCookieChunk(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		IssuerToken: "issuer-secret", Issuer: "issuer", Audience: "resource",
		KeyID: "pq-1", PrivateKey: privateKey, PublicKey: privateKey.PublicKey(),
		TokenTTL: 2 * time.Minute, ChunkBytes: 3500,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/resource", nil)
	request.AddCookie(&http.Cookie{Name: cookiePrefix + "0", Value: "part-zero"})
	request.AddCookie(&http.Cookie{Name: cookiePrefix + "2", Value: "part-two"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("resource returned %d, want 401", response.Code)
	}
}

func TestIssuerAuthIsRequired(t *testing.T) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{
		IssuerToken: "issuer-secret", Issuer: "issuer", Audience: "resource",
		KeyID: "pq-1", PrivateKey: privateKey, PublicKey: privateKey.PublicKey(),
		TokenTTL: 2 * time.Minute, ChunkBytes: 3500,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/sessions", io.NopCloser(strings.NewReader(`{"sub":"user"}`)))
	request.Header.Set("Authorization", "Bearer wrong")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("issuer returned %d, want 401", response.Code)
	}
}

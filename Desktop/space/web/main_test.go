package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestHandlerServesFrontendConfigAndProxiesCookies(t *testing.T) {
	var logs bytes.Buffer
	previousLogOutput := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() {
		log.SetOutput(previousLogOutput)
	})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Path", r.URL.Path)
		w.Header().Set("X-Upstream-Cookie", r.Header.Get("Cookie"))
		if r.URL.Path == "/sessions" {
			http.SetCookie(w, &http.Cookie{Name: "__Host-jwt", Value: "test-token", Path: "/", Secure: true})
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHandler(config{
		listenAddress:  ":8090",
		splitAPI:       target,
		edAPI:          target,
		pqAPI:          target,
		splitPublicURL: "http://localhost:8080",
	})
	if err != nil {
		t.Fatal(err)
	}

	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Войти и проверить") {
		t.Fatalf("frontend page returned %d: %s", page.Code, page.Body.String())
	}

	configResponse := httptest.NewRecorder()
	handler.ServeHTTP(configResponse, httptest.NewRequest(http.MethodGet, "/config.json", nil))
	var frontendConfig struct {
		SplitPublicBaseURL string `json:"splitPublicBaseURL"`
	}
	if err := json.Unmarshal(configResponse.Body.Bytes(), &frontendConfig); err != nil {
		t.Fatal(err)
	}
	if frontendConfig.SplitPublicBaseURL != "http://localhost:8080" {
		t.Fatalf("unexpected frontend config: %+v", frontendConfig)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/ed/sessions", strings.NewReader("{}"))
	request.Header.Set("Cookie", "existing=value")
	request.Header.Set("Authorization", "Bearer issuer-secret")
	proxyResponse := httptest.NewRecorder()
	handler.ServeHTTP(proxyResponse, request)
	if proxyResponse.Code != http.StatusCreated ||
		proxyResponse.Header().Get("X-Upstream-Path") != "/sessions" ||
		proxyResponse.Header().Get("X-Upstream-Cookie") != "existing=value" {
		t.Fatalf("proxy response %d; path=%q cookie=%q", proxyResponse.Code,
			proxyResponse.Header().Get("X-Upstream-Path"),
			proxyResponse.Header().Get("X-Upstream-Cookie"))
	}
	var forwardedCookie *http.Cookie
	for _, cookie := range proxyResponse.Result().Cookies() {
		if cookie.Name == "__Host-jwt" {
			forwardedCookie = cookie
		}
	}
	if forwardedCookie == nil || forwardedCookie.Value != "test-token" || !forwardedCookie.Secure {
		t.Fatalf("proxy did not forward Set-Cookie: cookie=%+v", forwardedCookie)
	}
	if !strings.Contains(logs.String(), "token_check format=ed25519-jwt method=POST path=/sessions outcome=issued status=201") {
		t.Fatalf("expected token issuance log, got %q", logs.String())
	}
	if strings.Contains(logs.String(), "issuer-secret") || strings.Contains(logs.String(), "existing=value") {
		t.Fatalf("request log leaked credentials: %q", logs.String())
	}

	resourceRequest := httptest.NewRequest(http.MethodGet, "/api/ed/resource", nil)
	resourceResponse := httptest.NewRecorder()
	handler.ServeHTTP(resourceResponse, resourceRequest)
	if resourceResponse.Code != http.StatusOK ||
		!strings.Contains(logs.String(), "token_check format=ed25519-jwt method=GET path=/resource outcome=accepted status=200") {
		t.Fatalf("expected accepted resource log; status=%d logs=%q", resourceResponse.Code, logs.String())
	}
}

func TestParseOriginRejectsPathAndCredentials(t *testing.T) {
	for _, value := range []string{
		"http://localhost:8080/api",
		"http://user:pass@localhost:8080",
		"file:///tmp",
	} {
		if _, err := parseOrigin(value); err == nil {
			t.Errorf("parseOrigin(%q) unexpectedly succeeded", value)
		}
	}
}

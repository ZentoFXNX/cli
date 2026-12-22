package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"split-token/internal/httpapi"
	"split-token/internal/protocol"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	baseURL := strings.TrimSuffix(environment("API_BASE_URL", "http://localhost:8080"), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("API_BASE_URL must be an origin such as http://localhost:8080")
	}
	issuerToken := os.Getenv("ISSUER_TOKEN")
	if issuerToken == "" {
		return errors.New("ISSUER_TOKEN is required")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate PoP key: %w", err)
	}

	createBody, err := json.Marshal(map[string]any{
		"sub":             "lab-user",
		"roles":           []string{"reader"},
		"dpop_public_key": base64.RawURLEncoding.EncodeToString(publicKey),
	})
	if err != nil {
		return err
	}
	response, err := request(client, http.MethodPost, baseURL+"/sessions", createBody, map[string]string{
		"Authorization": "Bearer " + issuerToken,
	})
	if err != nil {
		return err
	}
	if response.status != http.StatusCreated {
		return fmt.Errorf("issue session: HTTP %d: %s", response.status, response.body)
	}
	var issued tokenHashes
	if err := json.Unmarshal([]byte(response.body), &issued); err != nil {
		return fmt.Errorf("decode issue response: %w", err)
	}
	ct, err := cookieValue(response.cookies, httpapi.CTCookieName())
	if err != nil {
		return err
	}
	refresh, err := cookieValue(response.cookies, httpapi.RefreshCookieName())
	if err != nil {
		return err
	}
	fmt.Println("issued CT and refresh cookies")

	resourceURL := baseURL + "/resource"
	proof, err := makeProof(privateKey, http.MethodGet, resourceURL, issued.CTHash)
	if err != nil {
		return err
	}
	response, err = request(client, http.MethodGet, resourceURL, nil, map[string]string{
		"Cookie": cookieHeader(httpapi.CTCookieName(), ct),
		"DPoP":   proof,
	})
	if err != nil {
		return err
	}
	if response.status != http.StatusOK {
		return fmt.Errorf("access resource: HTTP %d: %s", response.status, response.body)
	}
	fmt.Printf("resource access: HTTP %d %s", response.status, response.body)

	replay, err := request(client, http.MethodGet, resourceURL, nil, map[string]string{
		"Cookie": cookieHeader(httpapi.CTCookieName(), ct),
		"DPoP":   proof,
	})
	if err != nil {
		return err
	}
	if replay.status != http.StatusUnauthorized {
		return fmt.Errorf("proof replay returned HTTP %d, want %d", replay.status, http.StatusUnauthorized)
	}
	fmt.Println("proof replay rejected")

	refreshURL := baseURL + "/refresh"
	refreshProof, err := makeProof(privateKey, http.MethodPost, refreshURL, issued.RefreshHash)
	if err != nil {
		return err
	}
	response, err = request(client, http.MethodPost, refreshURL, nil, map[string]string{
		"Cookie": cookieHeader(httpapi.RefreshCookieName(), refresh),
		"DPoP":   refreshProof,
	})
	if err != nil {
		return err
	}
	if response.status != http.StatusOK {
		return fmt.Errorf("refresh session: HTTP %d: %s", response.status, response.body)
	}
	if err := json.Unmarshal([]byte(response.body), &issued); err != nil {
		return fmt.Errorf("decode refresh response: %w", err)
	}
	ct, err = cookieValue(response.cookies, httpapi.CTCookieName())
	if err != nil {
		return err
	}
	refresh, err = cookieValue(response.cookies, httpapi.RefreshCookieName())
	if err != nil {
		return err
	}
	fmt.Println("refresh rotation succeeded")

	oldCT, oldCTHash, oldPrivateKey := ct, issued.CTHash, privateKey
	newPublicKey, newPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate resumed PoP key: %w", err)
	}
	resumeBody, err := json.Marshal(map[string]any{
		"sub":             "lab-user",
		"roles":           []string{"reader"},
		"dpop_public_key": base64.RawURLEncoding.EncodeToString(newPublicKey),
	})
	if err != nil {
		return err
	}
	response, err = request(client, http.MethodPost, baseURL+"/resume", resumeBody, map[string]string{
		"Authorization": "Bearer " + issuerToken,
		"Cookie":        cookieHeader(httpapi.RefreshCookieName(), refresh),
	})
	if err != nil {
		return err
	}
	if response.status != http.StatusCreated {
		return fmt.Errorf("resume session: HTTP %d: %s", response.status, response.body)
	}
	if err := json.Unmarshal([]byte(response.body), &issued); err != nil {
		return fmt.Errorf("decode resume response: %w", err)
	}
	ct, err = cookieValue(response.cookies, httpapi.CTCookieName())
	if err != nil {
		return err
	}
	refresh, err = cookieValue(response.cookies, httpapi.RefreshCookieName())
	if err != nil {
		return err
	}
	oldProof, err := makeProof(oldPrivateKey, http.MethodGet, resourceURL, oldCTHash)
	if err != nil {
		return err
	}
	response, err = request(client, http.MethodGet, resourceURL, nil, map[string]string{
		"Cookie": cookieHeader(httpapi.CTCookieName(), oldCT),
		"DPoP":   oldProof,
	})
	if err != nil {
		return err
	}
	if response.status != http.StatusUnauthorized {
		return fmt.Errorf("old session after resume returned HTTP %d, want %d", response.status, http.StatusUnauthorized)
	}
	privateKey = newPrivateKey
	fmt.Println("resume rotated the session and rejected the previous CT")
	resumedProof, err := makeProof(privateKey, http.MethodGet, resourceURL, issued.CTHash)
	if err != nil {
		return err
	}
	response, err = request(client, http.MethodGet, resourceURL, nil, map[string]string{
		"Cookie": cookieHeader(httpapi.CTCookieName(), ct),
		"DPoP":   resumedProof,
	})
	if err != nil {
		return err
	}
	if response.status != http.StatusOK {
		return fmt.Errorf("resumed resource access: HTTP %d: %s", response.status, response.body)
	}

	logoutURL := baseURL + "/logout"
	logoutProof, err := makeProof(privateKey, http.MethodPost, logoutURL, issued.CTHash)
	if err != nil {
		return err
	}
	response, err = request(client, http.MethodPost, logoutURL, nil, map[string]string{
		"Cookie": cookieHeader(httpapi.CTCookieName(), ct),
		"DPoP":   logoutProof,
	})
	if err != nil {
		return err
	}
	if response.status != http.StatusOK {
		return fmt.Errorf("logout: HTTP %d: %s", response.status, response.body)
	}
	fmt.Println("logout succeeded; server-side PQT revoked")

	afterLogoutProof, err := makeProof(privateKey, http.MethodGet, resourceURL, issued.CTHash)
	if err != nil {
		return err
	}
	response, err = request(client, http.MethodGet, resourceURL, nil, map[string]string{
		"Cookie": cookieHeader(httpapi.CTCookieName(), ct),
		"DPoP":   afterLogoutProof,
	})
	if err != nil {
		return err
	}
	if response.status != http.StatusUnauthorized {
		return fmt.Errorf("request after logout returned HTTP %d, want %d", response.status, http.StatusUnauthorized)
	}
	fmt.Println("request after logout rejected")
	return nil
}

type tokenHashes struct {
	CTHash      string `json:"ct_hash"`
	RefreshHash string `json:"refresh_hash"`
}

type result struct {
	status  int
	body    string
	cookies []*http.Cookie
}

func request(client *http.Client, method, target string, body []byte, headers map[string]string) (result, error) {
	request, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		return result{}, err
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		return result{}, fmt.Errorf("HTTP request: %w", err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	if err != nil {
		return result{}, fmt.Errorf("read HTTP response: %w", err)
	}
	return result{status: response.StatusCode, body: string(responseBody), cookies: response.Cookies()}, nil
}

func makeProof(privateKey ed25519.PrivateKey, method, target, accessTokenHash string) (string, error) {
	jti, err := protocol.NewID()
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	uri := parsed.Scheme + "://" + parsed.Host + parsed.EscapedPath()
	return protocol.SignDPoP(protocol.DPoPClaims{
		Method:   method,
		URI:      uri,
		IssuedAt: time.Now().Unix(),
		JTI:      jti,
		AccessTH: accessTokenHash,
	}, privateKey)
}

func cookieValue(cookies []*http.Cookie, name string) (string, error) {
	var value string
	found := false
	for _, cookie := range cookies {
		if cookie.Name != name {
			continue
		}
		if found {
			return "", fmt.Errorf("server returned duplicate %q cookies", name)
		}
		value = cookie.Value
		found = true
	}
	if !found || value == "" {
		return "", fmt.Errorf("server did not return %q cookie", name)
	}
	return value, nil
}

func cookieHeader(name, value string) string {
	return name + "=" + value
}

func environment(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

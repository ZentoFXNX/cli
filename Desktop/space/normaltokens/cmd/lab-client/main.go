package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const cookieName = "__Host-jwt"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	baseURL := strings.TrimSuffix(env("API_BASE_URL", "http://localhost:8080"), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return errors.New("API_BASE_URL must be an origin")
	}
	issuerToken := os.Getenv("ISSUER_TOKEN")
	if issuerToken == "" {
		return errors.New("ISSUER_TOKEN is required")
	}
	body, err := json.Marshal(map[string]any{"sub": "lab-user", "roles": []string{"reader"}})
	if err != nil {
		return err
	}
	client := &http.Client{}
	response, err := request(client, http.MethodPost, baseURL+"/sessions", body,
		map[string]string{"Authorization": "Bearer " + issuerToken})
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusCreated {
		return fmt.Errorf("issue session: HTTP %d: %s", response.StatusCode, response.Body)
	}
	token, err := findCookie(response.Cookies)
	if err != nil {
		return err
	}
	fmt.Println("issued JWT cookie")

	response, err = request(client, http.MethodGet, baseURL+"/resource", nil,
		map[string]string{"Cookie": cookieName + "=" + token})
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("access resource: HTTP %d: %s", response.StatusCode, response.Body)
	}
	fmt.Printf("resource access: HTTP %d %s\n", response.StatusCode, response.Body)

	malformed := strings.TrimSpace(token)
	if i := strings.LastIndex(malformed, "."); i >= 0 {
		malformed = malformed[:i+1] + "AAAA"
	}
	response, err = request(client, http.MethodGet, baseURL+"/resource", nil,
		map[string]string{"Cookie": cookieName + "=" + malformed})
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("bad signature returned HTTP %d, want 401", response.StatusCode)
	}
	fmt.Println("invalid signature rejected")
	return nil
}

type response struct {
	StatusCode int
	Body       string
	Cookies    []*http.Cookie
}

func request(client *http.Client, method, url string, body []byte, headers map[string]string) (response, error) {
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return response{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return response{}, err
	}
	return response{StatusCode: resp.StatusCode, Body: string(raw), Cookies: resp.Cookies()}, nil
}

func findCookie(cookies []*http.Cookie) (string, error) {
	for _, cookie := range cookies {
		if cookie.Name == cookieName && cookie.Value != "" {
			return cookie.Value, nil
		}
	}
	return "", errors.New("JWT cookie not found")
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

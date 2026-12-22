package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

var ErrInvalidToken = errors.New("invalid token")

const (
	Algorithm = "EdDSA"
	TokenType = "jwt"
)

type Claims struct {
	Issuer    string   `json:"iss"`
	Audience  string   `json:"aud"`
	SessionID string   `json:"sid"`
	Subject   string   `json:"sub"`
	Roles     []string `json:"roles"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
	JTI       string   `json:"jti"`
}

type header struct {
	Type      string `json:"typ"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
}

func NewID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func Sign(claims Claims, keyID string, privateKey ed25519.PrivateKey) (string, error) {
	headerJSON, err := json.Marshal(header{Type: TokenType, Algorithm: Algorithm, KeyID: keyID})
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	input := encodedHeader + "." + encodedClaims
	signature := ed25519.Sign(privateKey, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func Verify(token, keyID string, publicKey ed25519.PublicKey) (Claims, error) {
	var claims Claims
	if len(token) == 0 || len(token) > 16*1024 {
		return claims, ErrInvalidToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, ErrInvalidToken
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims, ErrInvalidToken
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, ErrInvalidToken
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return claims, ErrInvalidToken
	}
	var h header
	if decodeStrict(headerJSON, &h) != nil ||
		h.Type != TokenType || h.Algorithm != Algorithm || h.KeyID != keyID {
		return claims, ErrInvalidToken
	}
	input := parts[0] + "." + parts[1]
	if !ed25519.Verify(publicKey, []byte(input), signature) {
		return claims, ErrInvalidToken
	}
	if err := decodeStrict(claimsJSON, &claims); err != nil {
		return claims, ErrInvalidToken
	}
	return claims, nil
}

func decodeStrict(data []byte, dst any) error {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

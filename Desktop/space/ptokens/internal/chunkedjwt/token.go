package chunkedjwt

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	Algorithm     = "ML-DSA-65"
	Type          = "JWT"
	MaxTokenBytes = 16 * 1024
	MaxChunks     = 8
)

var ErrInvalidToken = errors.New("invalid JWT")

type Claims struct {
	Issuer    string   `json:"iss"`
	Audience  string   `json:"aud"`
	Subject   string   `json:"sub"`
	Roles     []string `json:"roles"`
	SessionID string   `json:"sid"`
	JWTID     string   `json:"jti"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
}

type header struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
	KeyID     string `json:"kid"`
}

func Sign(claims Claims, keyID string, privateKey *mldsa.PrivateKey) (string, error) {
	headerJSON, err := json.Marshal(header{Algorithm: Algorithm, Type: Type, KeyID: keyID})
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
	signature, err := privateKey.Sign(nil, []byte(input), &mldsa.Options{})
	if err != nil {
		return "", err
	}
	token := input + "." + base64.RawURLEncoding.EncodeToString(signature)
	if len(token) > MaxTokenBytes {
		return "", ErrInvalidToken
	}
	return token, nil
}

func NewID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate identifier: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func Verify(token, keyID string, publicKey *mldsa.PublicKey) (Claims, error) {
	var claims Claims
	if token == "" || len(token) > MaxTokenBytes {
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
	var tokenHeader header
	if decodeStrict(headerJSON, &tokenHeader) != nil ||
		tokenHeader.Algorithm != Algorithm || tokenHeader.Type != Type || tokenHeader.KeyID != keyID {
		return claims, ErrInvalidToken
	}
	if mldsa.Verify(publicKey, []byte(parts[0]+"."+parts[1]), signature, &mldsa.Options{}) != nil {
		return claims, ErrInvalidToken
	}
	if decodeStrict(claimsJSON, &claims) != nil {
		return Claims{}, ErrInvalidToken
	}
	return claims, nil
}

func Split(token string, chunkBytes int) ([]string, error) {
	if token == "" || len(token) > MaxTokenBytes || chunkBytes < 1 {
		return nil, ErrInvalidToken
	}
	count := (len(token) + chunkBytes - 1) / chunkBytes
	if count > MaxChunks {
		return nil, ErrInvalidToken
	}
	chunks := make([]string, 0, count)
	for start := 0; start < len(token); start += chunkBytes {
		end := start + chunkBytes
		if end > len(token) {
			end = len(token)
		}
		chunks = append(chunks, token[start:end])
	}
	return chunks, nil
}

func Join(chunks map[int]string) (string, error) {
	count := len(chunks)
	if count == 0 || count > MaxChunks {
		return "", ErrInvalidToken
	}
	var joined strings.Builder
	for index := 0; index < count; index++ {
		chunk, ok := chunks[index]
		if !ok || chunk == "" {
			return "", ErrInvalidToken
		}
		if joined.Len()+len(chunk) > MaxTokenBytes {
			return "", ErrInvalidToken
		}
		joined.WriteString(chunk)
	}
	return joined.String(), nil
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

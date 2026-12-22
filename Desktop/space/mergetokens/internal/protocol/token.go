package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"crypto/mldsa"
)

const (
	PQAlgorithm   = "ML-DSA-65"
	edAlgorithm   = "EdDSA"
	pqtType       = "pqt+jwt"
	ctType        = "ct+jwt"
	proofType     = "dpop+jwt"
	pqtContext    = "split-token:pqt:v1"
	maxTokenBytes = 16 * 1024
)

var (
	ErrInvalidToken = errors.New("invalid token")
	ErrInvalidProof = errors.New("invalid proof")
)

type PQTClaims struct {
	Issuer    string   `json:"iss"`
	Audience  string   `json:"aud"`
	SessionID string   `json:"sid"`
	Subject   string   `json:"sub"`
	Roles     []string `json:"roles"`
	CNF       string   `json:"cnf"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
}

type CTClaims struct {
	PQAlgorithm string `json:"pq_alg"`
	PQKeyID     string `json:"pq_kid"`
	PQTHash     string `json:"pqt_hash"`
	SessionID   string `json:"sid"`
	JTI         string `json:"jti"`
	CNF         string `json:"cnf"`
	IssuedAt    int64  `json:"iat"`
	ExpiresAt   int64  `json:"exp"`
}

type DPoPClaims struct {
	Method   string `json:"htm"`
	URI      string `json:"htu"`
	IssuedAt int64  `json:"iat"`
	JTI      string `json:"jti"`
	AccessTH string `json:"ath"`
}

type tokenHeader struct {
	Type      string `json:"typ"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid,omitempty"`
	JWK       *JWK   `json:"jwk,omitempty"`
}

type JWK struct {
	Curve   string `json:"crv"`
	KeyType string `json:"kty"`
	X       string `json:"x"`
}

func NewID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate identifier: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func NewOpaqueToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate opaque token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func AccessTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func Thumbprint(publicKey ed25519.PublicKey) (string, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return "", fmt.Errorf("invalid Ed25519 public key length")
	}
	jwk := JWK{
		Curve:   "Ed25519",
		KeyType: "OKP",
		X:       base64.RawURLEncoding.EncodeToString(publicKey),
	}
	encoded, err := json.Marshal(jwk)
	if err != nil {
		return "", fmt.Errorf("marshal JWK thumbprint input: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func SignPQT(claims PQTClaims, keyID string, privateKey *mldsa.PrivateKey) (string, error) {
	header := tokenHeader{Type: pqtType, Algorithm: PQAlgorithm, KeyID: keyID}
	return signCompact(header, claims, func(input []byte) ([]byte, error) {
		return privateKey.Sign(nil, input, &mldsa.Options{Context: pqtContext})
	})
}

func VerifyPQT(token string, keyID string, publicKey *mldsa.PublicKey) (PQTClaims, error) {
	var claims PQTClaims
	var header tokenHeader
	input, signature, err := parseCompact(token, &header, &claims)
	if err != nil {
		return claims, err
	}
	if header.Type != pqtType || header.Algorithm != PQAlgorithm || header.KeyID != keyID {
		return claims, ErrInvalidToken
	}
	if err := mldsa.Verify(publicKey, input, signature, &mldsa.Options{Context: pqtContext}); err != nil {
		return claims, ErrInvalidToken
	}
	return claims, nil
}

func SignCT(claims CTClaims, keyID string, privateKey ed25519.PrivateKey) (string, error) {
	header := tokenHeader{Type: ctType, Algorithm: edAlgorithm, KeyID: keyID}
	return signCompact(header, claims, func(input []byte) ([]byte, error) {
		return ed25519.Sign(privateKey, input), nil
	})
}

func VerifyCT(token string, keyID string, publicKey ed25519.PublicKey) (CTClaims, error) {
	var claims CTClaims
	var header tokenHeader
	input, signature, err := parseCompact(token, &header, &claims)
	if err != nil {
		return claims, err
	}
	if header.Type != ctType || header.Algorithm != edAlgorithm || header.KeyID != keyID {
		return claims, ErrInvalidToken
	}
	if !ed25519.Verify(publicKey, input, signature) {
		return claims, ErrInvalidToken
	}
	return claims, nil
}

func SignDPoP(claims DPoPClaims, privateKey ed25519.PrivateKey) (string, error) {
	publicKey := privateKey.Public().(ed25519.PublicKey)
	jwk := &JWK{
		Curve:   "Ed25519",
		KeyType: "OKP",
		X:       base64.RawURLEncoding.EncodeToString(publicKey),
	}
	header := tokenHeader{Type: proofType, Algorithm: edAlgorithm, JWK: jwk}
	return signCompact(header, claims, func(input []byte) ([]byte, error) {
		return ed25519.Sign(privateKey, input), nil
	})
}

func VerifyDPoP(token, method, uri, accessTokenHash, expectedThumbprint string, now time.Time, maxAge time.Duration) (DPoPClaims, error) {
	var claims DPoPClaims
	var header tokenHeader
	input, signature, err := parseCompact(token, &header, &claims)
	if err != nil {
		return claims, ErrInvalidProof
	}
	if header.Type != proofType || header.Algorithm != edAlgorithm || header.KeyID != "" || header.JWK == nil {
		return claims, ErrInvalidProof
	}
	if header.JWK.Curve != "Ed25519" || header.JWK.KeyType != "OKP" {
		return claims, ErrInvalidProof
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(header.JWK.X)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return claims, ErrInvalidProof
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), input, signature) {
		return claims, ErrInvalidProof
	}
	thumbprint, err := Thumbprint(ed25519.PublicKey(publicKey))
	if err != nil || thumbprint != expectedThumbprint {
		return claims, ErrInvalidProof
	}
	delta := now.Sub(time.Unix(claims.IssuedAt, 0))
	if claims.Method != method || claims.URI != uri ||
		claims.AccessTH != accessTokenHash ||
		claims.JTI == "" || len(claims.JTI) > 128 ||
		delta > maxAge || delta < -maxAge {
		return claims, ErrInvalidProof
	}
	return claims, nil
}

func signCompact(header, claims any, sign func([]byte) ([]byte, error)) (string, error) {
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal token header: %w", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal token claims: %w", err)
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	input := encodedHeader + "." + encodedClaims
	signature, err := sign([]byte(input))
	if err != nil {
		return "", fmt.Errorf("sign token: %w", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func parseCompact(token string, header, claims any) ([]byte, []byte, error) {
	if len(token) == 0 || len(token) > maxTokenBytes {
		return nil, nil, ErrInvalidToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, ErrInvalidToken
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	if err := decodeStrict(headerJSON, header); err != nil {
		return nil, nil, ErrInvalidToken
	}
	if err := decodeStrict(claimsJSON, claims); err != nil {
		return nil, nil, ErrInvalidToken
	}
	return []byte(parts[0] + "." + parts[1]), signature, nil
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

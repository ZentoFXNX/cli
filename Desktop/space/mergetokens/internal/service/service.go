package service

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"split-token/internal/protocol"
	"split-token/internal/store"
)

var (
	ErrUnauthorized = errors.New("unauthorized")
	ErrInvalidInput = errors.New("invalid input")
	ErrUnavailable  = errors.New("authentication state unavailable")
)

type Config struct {
	Store         store.Store
	IssuerToken   string
	Issuer        string
	Audience      string
	PublicBaseURL string
	CTKeyID       string
	PQKeyID       string
	CTPrivateKey  ed25519.PrivateKey
	CTPublicKey   ed25519.PublicKey
	PQPrivateKey  *mldsa.PrivateKey
	PQPublicKey   *mldsa.PublicKey
	CTTTL         time.Duration
	SessionTTL    time.Duration
	ProofMaxAge   time.Duration
	CookieSecure  bool
}

type Service struct {
	cfg Config
}

type Issued struct {
	CT               string
	Refresh          string
	CTHash           string
	RefreshHash      string
	ExpiresAt        time.Time
	SessionExpiresAt time.Time
	SessionID        string
}

func New(cfg Config) (*Service, error) {
	hasCTPrivateKey := len(cfg.CTPrivateKey) != 0
	hasPQPrivateKey := cfg.PQPrivateKey != nil
	if cfg.Store == nil || cfg.Issuer == "" ||
		cfg.Audience == "" || cfg.CTKeyID == "" || cfg.PQKeyID == "" ||
		len(cfg.CTPublicKey) != ed25519.PublicKeySize ||
		cfg.PQPublicKey == nil ||
		cfg.CTTTL <= 0 || cfg.SessionTTL <= cfg.CTTTL ||
		cfg.ProofMaxAge <= 0 ||
		hasCTPrivateKey != hasPQPrivateKey ||
		(hasCTPrivateKey && (len(cfg.CTPrivateKey) != ed25519.PrivateKeySize || cfg.IssuerToken == "")) {
		return nil, fmt.Errorf("invalid service configuration")
	}
	if hasCTPrivateKey {
		if !cfg.CTPrivateKey.Public().(ed25519.PublicKey).Equal(cfg.CTPublicKey) ||
			!cfg.PQPrivateKey.PublicKey().Equal(cfg.PQPublicKey) {
			return nil, fmt.Errorf("signing and verification keys do not match")
		}
	}
	baseURL, err := url.Parse(cfg.PublicBaseURL)
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" ||
		baseURL.Path != "" || baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return nil, fmt.Errorf("public base URL must be an origin without path, query, or fragment")
	}
	cfg.PublicBaseURL = strings.TrimSuffix(cfg.PublicBaseURL, "/")
	return &Service{cfg: cfg}, nil
}

func (s *Service) AuthenticateIssuerToken(token string) bool {
	if s.cfg.IssuerToken == "" || token == "" || len(token) != len(s.cfg.IssuerToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.IssuerToken)) == 1
}

func (s *Service) Ping(ctx context.Context) error {
	if err := s.cfg.Store.Ping(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}

func (s *Service) Issue(ctx context.Context, subject string, roles []string, publicKey ed25519.PublicKey) (Issued, error) {
	if s.cfg.CTPrivateKey == nil || s.cfg.PQPrivateKey == nil {
		return Issued{}, ErrUnavailable
	}
	if err := validateIssueInput(subject, roles, publicKey); err != nil {
		return Issued{}, err
	}
	cnf, err := protocol.Thumbprint(publicKey)
	if err != nil {
		return Issued{}, ErrInvalidInput
	}
	now := time.Now().UTC()
	sessionID, err := protocol.NewID()
	if err != nil {
		return Issued{}, err
	}
	ctJTI, err := protocol.NewID()
	if err != nil {
		return Issued{}, err
	}
	refreshSecret, err := protocol.NewOpaqueToken()
	if err != nil {
		return Issued{}, err
	}
	refreshToken := sessionID + "." + refreshSecret
	refreshHash := protocol.HashToken(refreshToken)
	sessionExpiry := now.Add(s.cfg.SessionTTL)

	pqt, err := protocol.SignPQT(protocol.PQTClaims{
		Issuer:    s.cfg.Issuer,
		Audience:  s.cfg.Audience,
		SessionID: sessionID,
		Subject:   subject,
		Roles:     append([]string(nil), roles...),
		CNF:       cnf,
		IssuedAt:  now.Unix(),
		ExpiresAt: sessionExpiry.Unix(),
	}, s.cfg.PQKeyID, s.cfg.PQPrivateKey)
	if err != nil {
		return Issued{}, err
	}
	pqtHash := protocol.HashToken(pqt)
	ct, err := s.signCT(sessionID, pqtHash, cnf, ctJTI, now)
	if err != nil {
		return Issued{}, err
	}
	session := store.Session{
		ID:          sessionID,
		PQTHash:     pqtHash,
		CNF:         cnf,
		RefreshHash: refreshHash,
		CTJTI:       ctJTI,
		CTHash:      protocol.HashToken(ct),
		ExpiresAt:   sessionExpiry.Unix(),
	}
	if err := s.cfg.Store.Create(ctx, session, pqt, s.cfg.SessionTTL, s.cfg.CTTTL); err != nil {
		return Issued{}, fmt.Errorf("persist issued session: %w", err)
	}
	return s.issued(sessionID, ct, refreshToken, now.Add(s.cfg.CTTTL), sessionExpiry), nil
}

func (s *Service) Resume(ctx context.Context, previousRefreshToken, subject string, roles []string, publicKey ed25519.PublicKey) (Issued, error) {
	if err := validateIssueInput(subject, roles, publicKey); err != nil {
		return Issued{}, err
	}
	if previousRefreshToken != "" {
		sessionID, _, ok := strings.Cut(previousRefreshToken, ".")
		if !ok || sessionID == "" || len(previousRefreshToken) > 256 {
			return Issued{}, ErrUnauthorized
		}
		if _, err := s.cfg.Store.GetSession(ctx, sessionID); err == nil {
			if err := s.cfg.Store.Revoke(ctx, sessionID); err != nil {
				return Issued{}, s.storeError(err)
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return Issued{}, s.storeError(err)
		}
	}
	return s.Issue(ctx, subject, roles, publicKey)
}

func (s *Service) Refresh(ctx context.Context, refreshToken, proof, method, requestURI string) (Issued, error) {
	if s.cfg.CTPrivateKey == nil || s.cfg.PQPrivateKey == nil {
		return Issued{}, ErrUnavailable
	}
	sessionID, _, ok := strings.Cut(refreshToken, ".")
	if !ok || sessionID == "" || len(refreshToken) > 256 {
		return Issued{}, ErrUnauthorized
	}
	session, err := s.cfg.Store.GetSession(ctx, sessionID)
	if err != nil {
		return Issued{}, s.storeError(err)
	}
	now := time.Now().UTC()
	if session.ExpiresAt <= now.Unix() {
		return Issued{}, ErrUnauthorized
	}
	pqtToken, err := s.cfg.Store.GetPQT(ctx, session.PQTHash)
	if err != nil {
		return Issued{}, s.storeError(err)
	}
	pqtClaims, err := protocol.VerifyPQT(pqtToken, s.cfg.PQKeyID, s.cfg.PQPublicKey)
	if err != nil || !s.validPQT(pqtClaims, session, now) {
		return Issued{}, ErrUnauthorized
	}
	proofClaims, err := s.verifyProof(proof, method, requestURI, refreshToken, session.CNF, now)
	if err != nil {
		return Issued{}, err
	}
	newCTJTI, err := protocol.NewID()
	if err != nil {
		return Issued{}, err
	}
	newRefreshSecret, err := protocol.NewOpaqueToken()
	if err != nil {
		return Issued{}, err
	}
	newRefresh := session.ID + "." + newRefreshSecret
	newRefreshHash := protocol.HashToken(newRefresh)
	newCT, err := s.signCT(session.ID, session.PQTHash, session.CNF, newCTJTI, now)
	if err != nil {
		return Issued{}, err
	}

	sessionTTL := time.Until(time.Unix(session.ExpiresAt, 0))
	result, err := s.cfg.Store.RotateRefresh(
		ctx, session.ID, protocol.HashToken(refreshToken), newRefreshHash,
		newCTJTI, protocol.HashToken(newCT), proofClaims.JTI, 2*s.cfg.ProofMaxAge,
		sessionTTL, s.cfg.CTTTL,
	)
	if err != nil {
		return Issued{}, s.storeError(err)
	}
	switch result {
	case store.RefreshRotated:
		return s.issued(session.ID, newCT, newRefresh, now.Add(s.cfg.CTTTL), time.Unix(session.ExpiresAt, 0)), nil
	case store.RefreshReused:
		return Issued{}, ErrUnauthorized
	case store.RefreshProofReplay:
		return Issued{}, ErrUnauthorized
	default:
		return Issued{}, ErrUnauthorized
	}
}

func (s *Service) Authenticate(ctx context.Context, ct, proof, method, requestURI string) (protocol.PQTClaims, error) {
	now := time.Now().UTC()
	ctClaims, err := protocol.VerifyCT(ct, s.cfg.CTKeyID, s.cfg.CTPublicKey)
	if err != nil || ctClaims.PQAlgorithm != protocol.PQAlgorithm ||
		ctClaims.PQKeyID != s.cfg.PQKeyID ||
		ctClaims.JTI == "" || len(ctClaims.JTI) > 128 ||
		len(ctClaims.PQTHash) != 64 || ctClaims.CNF == "" ||
		ctClaims.IssuedAt > now.Add(s.cfg.ProofMaxAge).Unix() ||
		ctClaims.ExpiresAt <= now.Unix() ||
		ctClaims.ExpiresAt-ctClaims.IssuedAt > int64(s.cfg.CTTTL.Seconds())+1 {
		return protocol.PQTClaims{}, ErrUnauthorized
	}
	mappedSessionID, err := s.cfg.Store.GetSessionIDForCT(ctx, ctClaims.JTI)
	if err != nil {
		return protocol.PQTClaims{}, s.storeError(err)
	}
	if mappedSessionID != ctClaims.SessionID {
		return protocol.PQTClaims{}, ErrUnauthorized
	}
	session, err := s.cfg.Store.GetSession(ctx, ctClaims.SessionID)
	if err != nil {
		return protocol.PQTClaims{}, s.storeError(err)
	}
	if session.CTJTI != ctClaims.JTI || session.PQTHash != ctClaims.PQTHash ||
		session.CNF != ctClaims.CNF || session.CTHash != protocol.HashToken(ct) ||
		session.ExpiresAt <= now.Unix() {
		return protocol.PQTClaims{}, ErrUnauthorized
	}
	pqtToken, err := s.cfg.Store.GetPQT(ctx, session.PQTHash)
	if err != nil {
		return protocol.PQTClaims{}, s.storeError(err)
	}
	if protocol.HashToken(pqtToken) != ctClaims.PQTHash {
		return protocol.PQTClaims{}, ErrUnauthorized
	}
	pqtClaims, err := protocol.VerifyPQT(pqtToken, s.cfg.PQKeyID, s.cfg.PQPublicKey)
	if err != nil || !s.validPQT(pqtClaims, session, now) {
		return protocol.PQTClaims{}, ErrUnauthorized
	}
	proofClaims, err := s.verifyProof(proof, method, requestURI, ct, session.CNF, now)
	if err != nil {
		return protocol.PQTClaims{}, err
	}
	authorized, err := s.cfg.Store.Authorize(
		ctx, session.ID, session.PQTHash, ctClaims.JTI,
		protocol.HashToken(ct), proofClaims.JTI, 2*s.cfg.ProofMaxAge,
	)
	if err != nil {
		return protocol.PQTClaims{}, s.storeError(err)
	}
	if !authorized {
		return protocol.PQTClaims{}, ErrUnauthorized
	}
	return pqtClaims, nil
}

func (s *Service) Logout(ctx context.Context, ct, proof, method, requestURI string) error {
	claims, err := s.Authenticate(ctx, ct, proof, method, requestURI)
	if err != nil {
		return err
	}
	if err := s.cfg.Store.Revoke(ctx, claims.SessionID); err != nil {
		return s.storeError(err)
	}
	return nil
}

func (s *Service) PublicURI(requestPath string) string {
	if requestPath == "" || !strings.HasPrefix(requestPath, "/") {
		return ""
	}
	parsed, err := url.ParseRequestURI(requestPath)
	if err != nil {
		return ""
	}
	return s.cfg.PublicBaseURL + parsed.EscapedPath()
}

func (s *Service) PublicKeys() (string, string, string, string) {
	pqPublic := s.cfg.PQPublicKey.Bytes()
	return s.cfg.CTKeyID, s.cfg.PQKeyID,
		encodePublicKey(s.cfg.CTPublicKey), encodePublicKey(pqPublic)
}

func (s *Service) CookieSecure() bool {
	return s.cfg.CookieSecure
}

func (s *Service) CTMaxAge() int {
	return int(s.cfg.CTTTL.Seconds())
}

func (s *Service) signCT(sessionID, pqtHash, cnf, jti string, now time.Time) (string, error) {
	return protocol.SignCT(protocol.CTClaims{
		PQAlgorithm: protocol.PQAlgorithm,
		PQKeyID:     s.cfg.PQKeyID,
		PQTHash:     pqtHash,
		SessionID:   sessionID,
		JTI:         jti,
		CNF:         cnf,
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(s.cfg.CTTTL).Unix(),
	}, s.cfg.CTKeyID, s.cfg.CTPrivateKey)
}

func (s *Service) verifyProof(proof, method, requestURI, accessToken, cnf string, now time.Time) (protocol.DPoPClaims, error) {
	claims, err := protocol.VerifyDPoP(
		proof, method, requestURI, protocol.AccessTokenHash(accessToken), cnf,
		now, s.cfg.ProofMaxAge,
	)
	if err != nil {
		return protocol.DPoPClaims{}, ErrUnauthorized
	}
	return claims, nil
}

func (s *Service) validPQT(claims protocol.PQTClaims, session store.Session, now time.Time) bool {
	return claims.Issuer == s.cfg.Issuer &&
		claims.Audience == s.cfg.Audience &&
		claims.SessionID == session.ID &&
		claims.Subject != "" &&
		claims.CNF == session.CNF &&
		claims.IssuedAt <= now.Add(time.Minute).Unix() &&
		claims.ExpiresAt > claims.IssuedAt &&
		len(claims.Roles) <= 64 &&
		claims.ExpiresAt == session.ExpiresAt &&
		claims.ExpiresAt > now.Unix()
}

func (s *Service) issued(sessionID, ct, refresh string, ctExpiry, sessionExpiry time.Time) Issued {
	return Issued{
		CT:               ct,
		Refresh:          refresh,
		CTHash:           protocol.AccessTokenHash(ct),
		RefreshHash:      protocol.AccessTokenHash(refresh),
		ExpiresAt:        ctExpiry,
		SessionExpiresAt: sessionExpiry,
		SessionID:        sessionID,
	}
}

func (s *Service) storeError(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return ErrUnauthorized
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

func encodePublicKey(key []byte) string {
	return base64.RawURLEncoding.EncodeToString(key)
}

func validateIssueInput(subject string, roles []string, publicKey ed25519.PublicKey) error {
	if subject == "" || len(subject) > 256 || len(roles) > 64 || len(publicKey) != ed25519.PublicKeySize {
		return ErrInvalidInput
	}
	for _, role := range roles {
		if role == "" || len(role) > 128 {
			return ErrInvalidInput
		}
	}
	return nil
}

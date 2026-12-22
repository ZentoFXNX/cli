package store

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound = errors.New("state not found")
	ErrConflict = errors.New("state conflict")
)

type Session struct {
	ID          string `json:"id"`
	PQTHash     string `json:"pqt_hash"`
	CNF         string `json:"cnf"`
	RefreshHash string `json:"refresh_hash"`
	CTJTI       string `json:"ct_jti"`
	CTHash      string `json:"ct_hash"`
	ExpiresAt   int64  `json:"expires_at"`
}

type RefreshResult int

const (
	RefreshInvalid RefreshResult = iota
	RefreshRotated
	RefreshReused
	RefreshProofReplay
)

type Store interface {
	Ping(context.Context) error
	Create(context.Context, Session, string, time.Duration, time.Duration) error
	GetSession(context.Context, string) (Session, error)
	GetPQT(context.Context, string) (string, error)
	GetSessionIDForCT(context.Context, string) (string, error)
	Authorize(context.Context, string, string, string, string, string, time.Duration) (bool, error)
	RotateRefresh(context.Context, string, string, string, string, string, string, time.Duration, time.Duration, time.Duration) (RefreshResult, error)
	Revoke(context.Context, string) error
	Close()
}

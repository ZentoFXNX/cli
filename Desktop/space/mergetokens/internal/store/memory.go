package store

import (
	"context"
	"sync"
	"time"
)

type memorySession struct {
	Session
	expiresAt time.Time
}

type Memory struct {
	mu       sync.Mutex
	sessions map[string]memorySession
	pqts     map[string]string
	ct       map[string]memoryValue
	refresh  map[string]string
	proofs   map[string]time.Time
}

type memoryValue struct {
	value     string
	expiresAt time.Time
}

func NewMemory() *Memory {
	return &Memory{
		sessions: make(map[string]memorySession),
		pqts:     make(map[string]string),
		ct:       make(map[string]memoryValue),
		refresh:  make(map[string]string),
		proofs:   make(map[string]time.Time),
	}
}

func (m *Memory) Ping(context.Context) error { return nil }

func (m *Memory) Create(_ context.Context, session Session, pqt string, sessionTTL, ctTTL time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.liveSession(session.ID, time.Now()); ok {
		return ErrConflict
	}
	now := time.Now()
	m.sessions[session.ID] = memorySession{Session: session, expiresAt: now.Add(sessionTTL)}
	m.pqts[session.PQTHash] = pqt
	m.ct[session.CTJTI] = memoryValue{value: session.ID, expiresAt: now.Add(ctTTL)}
	m.refresh[session.RefreshHash] = session.ID
	return nil
}

func (m *Memory) GetSession(_ context.Context, id string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.liveSession(id, time.Now())
	if !ok {
		return Session{}, ErrNotFound
	}
	return session.Session, nil
}

func (m *Memory) GetPQT(_ context.Context, hash string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.pqts[hash]
	if !ok {
		return "", ErrNotFound
	}
	return value, nil
}

func (m *Memory) GetSessionIDForCT(_ context.Context, jti string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	value, ok := m.ct[jti]
	if !ok || !time.Now().Before(value.expiresAt) {
		delete(m.ct, jti)
		return "", ErrNotFound
	}
	return value.value, nil
}

func (m *Memory) Authorize(_ context.Context, sessionID, pqtHash, ctJTI, ctHash, proofJTI string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	session, ok := m.liveSession(sessionID, now)
	if !ok || session.PQTHash != pqtHash || session.CTJTI != ctJTI || session.CTHash != ctHash {
		return false, nil
	}
	if _, ok := m.pqts[session.PQTHash]; !ok {
		return false, nil
	}
	ct, ok := m.ct[ctJTI]
	if !ok || ct.value != sessionID || !now.Before(ct.expiresAt) {
		return false, nil
	}
	proofKey := sessionID + ":" + proofJTI
	if expires, exists := m.proofs[proofKey]; exists && now.Before(expires) {
		return false, nil
	}
	m.proofs[proofKey] = now.Add(ttl)
	return true, nil
}

func (m *Memory) RotateRefresh(_ context.Context, sessionID, oldHash, newHash, newJTI, newCTHash, proofJTI string, proofTTL, sessionTTL, ctTTL time.Duration) (RefreshResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.liveSession(sessionID, time.Now())
	if !ok || m.refresh[oldHash] != sessionID {
		return RefreshInvalid, nil
	}
	if session.RefreshHash != oldHash {
		m.revokeLocked(sessionID)
		return RefreshReused, nil
	}
	now := time.Now()
	proofKey := sessionID + ":" + proofJTI
	if expires, exists := m.proofs[proofKey]; exists && now.Before(expires) {
		return RefreshProofReplay, nil
	}
	m.proofs[proofKey] = now.Add(proofTTL)
	delete(m.ct, session.CTJTI)
	session.RefreshHash = newHash
	session.CTJTI = newJTI
	session.CTHash = newCTHash
	session.expiresAt = now.Add(sessionTTL)
	m.sessions[sessionID] = session
	m.ct[newJTI] = memoryValue{value: sessionID, expiresAt: now.Add(ctTTL)}
	m.refresh[newHash] = sessionID
	return RefreshRotated, nil
}

func (m *Memory) Revoke(_ context.Context, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokeLocked(sessionID)
	return nil
}

func (m *Memory) Close() {}

func (m *Memory) liveSession(id string, now time.Time) (memorySession, bool) {
	session, ok := m.sessions[id]
	if !ok {
		return memorySession{}, false
	}
	if !now.Before(session.expiresAt) {
		m.revokeLocked(id)
		return memorySession{}, false
	}
	return session, true
}

func (m *Memory) revokeLocked(id string) {
	session, ok := m.sessions[id]
	if !ok {
		return
	}
	delete(m.sessions, id)
	delete(m.pqts, session.PQTHash)
	delete(m.ct, session.CTJTI)
}

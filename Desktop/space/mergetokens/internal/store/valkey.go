package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/valkey-io/valkey-go"
)

const (
	sessionPrefix = "split:session:"
	pqtPrefix     = "split:pqt:"
	ctPrefix      = "split:ct:"
	refreshPrefix = "split:refresh:"
	proofPrefix   = "split:proof:"
)

const createSessionScript = `
if redis.call("EXISTS", KEYS[1]) == 1 then
  return 0
end
redis.call("SET", KEYS[1], ARGV[1], "PX", ARGV[4])
redis.call("SET", KEYS[2], ARGV[2], "PX", ARGV[4])
redis.call("SET", KEYS[3], ARGV[3], "PX", ARGV[5])
redis.call("SET", KEYS[4], ARGV[6], "PX", ARGV[4])
return 1
`

const rotateRefreshScript = `
local raw = redis.call("GET", KEYS[1])
if not raw then
  return 0
end
local session = cjson.decode(raw)
if redis.call("GET", KEYS[5]) ~= session.id then
  return 0
end
if session.refresh_hash ~= ARGV[1] then
  redis.call("DEL", KEYS[1], KEYS[2], ARGV[7] .. session.ct_jti, ARGV[8] .. session.refresh_hash)
  return -1
end
if session.ct_jti ~= ARGV[2] then
  return 0
end
if redis.call("EXISTS", KEYS[7]) == 1 then
  return -3
end
if redis.call("EXISTS", KEYS[4]) == 1 or redis.call("EXISTS", KEYS[6]) == 1 then
  return -2
end
redis.call("SET", KEYS[7], "1", "PX", ARGV[6])
redis.call("DEL", KEYS[3])
session.refresh_hash = ARGV[3]
session.ct_jti = ARGV[4]
session.ct_hash = ARGV[5]
redis.call("SET", KEYS[1], cjson.encode(session), "PX", ARGV[9])
redis.call("SET", KEYS[4], session.id, "PX", ARGV[10])
redis.call("SET", KEYS[6], session.id, "PX", ARGV[9])
return 1
`

const revokeSessionScript = `
local raw = redis.call("GET", KEYS[1])
if not raw then
  return 0
end
local session = cjson.decode(raw)
redis.call("DEL", KEYS[1], KEYS[2], ARGV[1] .. session.ct_jti, ARGV[2] .. session.refresh_hash)
return 1
`

const authorizeScript = `
local raw = redis.call("GET", KEYS[1])
if not raw then return 0 end
local session = cjson.decode(raw)
if session.pqt_hash ~= ARGV[1] or session.ct_jti ~= ARGV[2] or session.ct_hash ~= ARGV[3] then return 0 end
if not redis.call("GET", KEYS[2]) then return 0 end
if redis.call("GET", KEYS[3]) ~= session.id then return 0 end
local proof = redis.call("SET", KEYS[4], "1", "PX", ARGV[4], "NX")
if not proof then return 0 end
return 1
`

type Valkey struct {
	client valkey.Client
}

func NewValkey(address string) (*Valkey, error) {
	if !strings.Contains(address, "://") {
		address = "valkey://" + address
	}
	option, err := valkey.ParseURL(address)
	if err != nil {
		return nil, fmt.Errorf("parse Valkey URL: %w", err)
	}
	option.ForceSingleClient = true
	client, err := valkey.NewClient(option)
	if err != nil {
		return nil, fmt.Errorf("create Valkey client: %w", err)
	}
	return &Valkey{client: client}, nil
}

func (v *Valkey) Ping(ctx context.Context) error {
	result := v.client.Do(ctx, v.client.B().Arbitrary("PING").Build())
	if err := result.Error(); err != nil {
		return fmt.Errorf("ping Valkey: %w", err)
	}
	return nil
}

func (v *Valkey) Create(ctx context.Context, session Session, pqt string, sessionTTL, ctTTL time.Duration) error {
	encodedSession, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("encode session state: %w", err)
	}
	result, err := v.eval(ctx, createSessionScript,
		[]string{
			sessionPrefix + session.ID,
			pqtPrefix + session.PQTHash,
			ctPrefix + session.CTJTI,
			refreshPrefix + session.RefreshHash,
		},
		string(encodedSession),
		pqt,
		session.ID,
		milliseconds(sessionTTL),
		milliseconds(ctTTL),
		session.ID,
	)
	if err != nil {
		return fmt.Errorf("create session in Valkey: %w", err)
	}
	if result == 0 {
		return ErrConflict
	}
	return nil
}

func (v *Valkey) GetSession(ctx context.Context, id string) (Session, error) {
	raw, err := v.get(ctx, sessionPrefix+id)
	if err != nil {
		return Session{}, err
	}
	var session Session
	if err := json.Unmarshal([]byte(raw), &session); err != nil {
		return Session{}, fmt.Errorf("decode session state: %w", err)
	}
	return session, nil
}

func (v *Valkey) GetPQT(ctx context.Context, hash string) (string, error) {
	return v.get(ctx, pqtPrefix+hash)
}

func (v *Valkey) GetSessionIDForCT(ctx context.Context, jti string) (string, error) {
	return v.get(ctx, ctPrefix+jti)
}

func (v *Valkey) Authorize(ctx context.Context, sessionID, pqtHash, ctJTI, ctHash, proofJTI string, ttl time.Duration) (bool, error) {
	result, err := v.eval(ctx, authorizeScript,
		[]string{
			sessionPrefix + sessionID,
			pqtPrefix + pqtHash,
			ctPrefix + ctJTI,
			proofPrefix + sessionID + ":" + proofJTI,
		},
		pqtHash,
		ctJTI,
		ctHash,
		milliseconds(ttl),
	)
	if err != nil {
		return false, fmt.Errorf("authorize request in Valkey: %w", err)
	}
	return result == 1, nil
}

func (v *Valkey) RotateRefresh(ctx context.Context, sessionID, oldHash, newHash, newJTI, newCTHash, proofJTI string, proofTTL, sessionTTL, ctTTL time.Duration) (RefreshResult, error) {
	session, err := v.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return RefreshInvalid, nil
		}
		return RefreshInvalid, err
	}
	result, err := v.eval(ctx, rotateRefreshScript,
		[]string{
			sessionPrefix + sessionID,
			pqtPrefix + session.PQTHash,
			ctPrefix + session.CTJTI,
			ctPrefix + newJTI,
			refreshPrefix + oldHash,
			refreshPrefix + newHash,
			proofPrefix + sessionID + ":" + proofJTI,
		},
		oldHash,
		session.CTJTI,
		newHash,
		newJTI,
		newCTHash,
		milliseconds(proofTTL),
		ctPrefix,
		refreshPrefix,
		milliseconds(sessionTTL),
		milliseconds(ctTTL),
	)
	if err != nil {
		return RefreshInvalid, fmt.Errorf("rotate refresh token in Valkey: %w", err)
	}
	switch result {
	case 1:
		return RefreshRotated, nil
	case -1:
		return RefreshReused, nil
	case -2:
		return RefreshInvalid, ErrConflict
	case -3:
		return RefreshProofReplay, nil
	default:
		return RefreshInvalid, nil
	}
}

func (v *Valkey) Revoke(ctx context.Context, sessionID string) error {
	session, err := v.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	_, err = v.eval(ctx, revokeSessionScript,
		[]string{
			sessionPrefix + sessionID,
			pqtPrefix + session.PQTHash,
		},
		ctPrefix,
		refreshPrefix,
	)
	if err != nil {
		return fmt.Errorf("revoke session in Valkey: %w", err)
	}
	return nil
}

func (v *Valkey) Close() {
	v.client.Close()
}

func (v *Valkey) get(ctx context.Context, key string) (string, error) {
	result := v.client.Do(ctx, v.client.B().Get().Key(key).Build())
	value, err := result.ToString()
	if errors.Is(err, valkey.Nil) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("read Valkey key: %w", err)
	}
	return value, nil
}

func (v *Valkey) eval(ctx context.Context, script string, keys []string, args ...string) (int64, error) {
	command := v.client.B().Eval().Script(script).Numkeys(int64(len(keys))).Key(keys...).Arg(args...).Build()
	return v.client.Do(ctx, command).ToInt64()
}

func milliseconds(duration time.Duration) string {
	if duration < time.Millisecond {
		return "1"
	}
	return fmt.Sprintf("%d", duration.Milliseconds())
}

package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestLoadConfigSeparatesIdPAndResourceKeys(t *testing.T) {
	_, ctPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqPrivate, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString

	t.Run("idp requires and loads private keys", func(t *testing.T) {
		t.Setenv("MODE", "idp")
		t.Setenv("CT_ED25519_SEED", encode(ctPrivate.Seed()))
		t.Setenv("PQT_MLDSA65_SEED", encode(pqPrivate.Bytes()))
		t.Setenv("ISSUER_TOKEN", "test-issuer-token")
		t.Setenv("CT_ED25519_PUBLIC_KEY", "")
		t.Setenv("PQT_MLDSA65_PUBLIC_KEY", "")

		cfg, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.ctPrivateKey) != ed25519.PrivateKeySize || cfg.pqPrivateKey == nil {
			t.Fatal("IdP mode did not load both signing keys")
		}
		if cfg.ctPublicKey == nil || cfg.pqPublicKey == nil {
			t.Fatal("IdP mode did not derive both public keys")
		}
		if features := apiFeatures(cfg.mode); !features.Issuer || !features.Refresh || features.Resource {
			t.Fatalf("unexpected IdP API features: %+v", features)
		}
	})

	t.Run("resource loads public keys only", func(t *testing.T) {
		t.Setenv("MODE", "resource")
		t.Setenv("CT_ED25519_SEED", "")
		t.Setenv("PQT_MLDSA65_SEED", "")
		t.Setenv("ISSUER_TOKEN", "")
		t.Setenv("CT_ED25519_PUBLIC_KEY", encode(ctPrivate.Public().(ed25519.PublicKey)))
		t.Setenv("PQT_MLDSA65_PUBLIC_KEY", encode(pqPrivate.PublicKey().Bytes()))

		cfg, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.ctPrivateKey) != 0 || cfg.pqPrivateKey != nil {
			t.Fatal("resource mode loaded a private signing key")
		}
		if cfg.ctPublicKey == nil || cfg.pqPublicKey == nil {
			t.Fatal("resource mode did not load both public keys")
		}
		if features := apiFeatures(cfg.mode); features.Issuer || features.Refresh || !features.Resource {
			t.Fatalf("unexpected resource API features: %+v", features)
		}
	})
}

package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
)

func main() {
	_, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	pqPrivate, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		log.Fatal(err)
	}
	issuerToken := make([]byte, 32)
	if _, err := rand.Read(issuerToken); err != nil {
		log.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	fmt.Printf("export CT_ED25519_SEED=%s\n", encode(edPrivate.Seed()))
	fmt.Printf("export CT_ED25519_PUBLIC_KEY=%s\n", encode(edPrivate.Public().(ed25519.PublicKey)))
	fmt.Printf("export PQT_MLDSA65_SEED=%s\n", encode(pqPrivate.Bytes()))
	fmt.Printf("export PQT_MLDSA65_PUBLIC_KEY=%s\n", encode(pqPrivate.PublicKey().Bytes()))
	fmt.Printf("export ISSUER_TOKEN=%s\n", encode(issuerToken))
	fmt.Println()
	fmt.Println("Keep these values private; do not commit them or paste them into logs.")
}

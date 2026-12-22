package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
)

func main() {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	issuerToken := make([]byte, 32)
	if _, err := rand.Read(issuerToken); err != nil {
		log.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	fmt.Printf("export JWT_ED25519_SEED=%s\n", encode(privateKey.Seed()))
	fmt.Printf("export JWT_ED25519_PUBLIC_KEY=%s\n", encode(publicKey))
	fmt.Printf("export ISSUER_TOKEN=%s\n", encode(issuerToken))
	fmt.Println()
	fmt.Println("Keep these values private; do not commit them or paste them into logs.")
}

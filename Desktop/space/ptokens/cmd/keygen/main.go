package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
)

func main() {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		log.Fatal(err)
	}
	issuerToken := make([]byte, 32)
	if _, err := rand.Read(issuerToken); err != nil {
		log.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	fmt.Printf("export PQT_MLDSA65_SEED=%s\n", encode(privateKey.Bytes()))
	fmt.Printf("export PQT_MLDSA65_PUBLIC_KEY=%s\n", encode(privateKey.PublicKey().Bytes()))
	fmt.Printf("export ISSUER_TOKEN=%s\n", encode(issuerToken))
	fmt.Println()
	fmt.Println("Keep these values private; do not commit them or paste them into logs.")
}

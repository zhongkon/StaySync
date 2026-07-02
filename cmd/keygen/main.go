// keygen issues StaySync license keys.
//
// Usage:
//   keygen -priv <base64-private-key> -licensee "Grand Hotel BKK" -site GRANDHOTEL [-issued 2026-07-01]
//
// To generate a new keypair (one-time setup):
//   keygen -genkey
//
// The private key must be kept secret. The public key goes into internal/license/pubkey.go.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	genkey := flag.Bool("genkey", false, "generate a new Ed25519 keypair and exit")
	privB64 := flag.String("priv", "", "base64-encoded private key")
	licensee := flag.String("licensee", "", "customer name (e.g. Grand Hotel BKK)")
	siteID := flag.String("site", "", "site identifier (e.g. GRANDHOTEL)")
	issued := flag.String("issued", "", "issue date YYYY-MM-DD (default: today)")
	flag.Parse()

	if *genkey {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate key:", err)
			os.Exit(1)
		}
		fmt.Println("PUBLIC_KEY  =", base64.StdEncoding.EncodeToString(pub))
		fmt.Println("PRIVATE_KEY =", base64.StdEncoding.EncodeToString(priv))
		fmt.Println()
		fmt.Println("→ ใส่ PUBLIC_KEY ใน internal/license/pubkey.go")
		fmt.Println("→ เก็บ PRIVATE_KEY ไว้ใน password manager ของ Vision CyberPort")
		return
	}

	if *privB64 == "" || *licensee == "" || *siteID == "" {
		fmt.Fprintln(os.Stderr, "ต้องระบุ -priv, -licensee, -site")
		flag.Usage()
		os.Exit(1)
	}

	privBytes, err := base64.StdEncoding.DecodeString(*privB64)
	if err != nil {
		fmt.Fprintln(os.Stderr, "decode private key:", err)
		os.Exit(1)
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		fmt.Fprintf(os.Stderr, "private key size ผิด: got %d want %d\n", len(privBytes), ed25519.PrivateKeySize)
		os.Exit(1)
	}
	priv := ed25519.PrivateKey(privBytes)

	issueDate := *issued
	if issueDate == "" {
		issueDate = time.Now().Format("2006-01-02")
	}

	payload, err := json.Marshal(map[string]string{
		"licensee": *licensee,
		"site_id":  *siteID,
		"issued":   issueDate,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "encode payload:", err)
		os.Exit(1)
	}

	sig := ed25519.Sign(priv, payload)
	key := base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig)

	fmt.Println("LICENSE KEY:")
	fmt.Println(key)
	fmt.Println()
	fmt.Printf("licensee : %s\n", *licensee)
	fmt.Printf("site_id  : %s\n", *siteID)
	fmt.Printf("issued   : %s\n", issueDate)
}

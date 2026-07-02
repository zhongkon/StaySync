package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Payload is the decoded license payload.
type Payload struct {
	Licensee string `json:"licensee"`
	SiteID   string `json:"site_id"`
	Issued   string `json:"issued"`
}

// Verify checks a license key with format: base64url(payload_json).base64url(ed25519_sig)
// publicKeyB64 is the standard base64-encoded 32-byte Ed25519 public key.
func Verify(licenseKey, publicKeyB64 string) (*Payload, error) {
	parts := strings.SplitN(licenseKey, ".", 2)
	if len(parts) != 2 {
		return nil, errors.New("รูปแบบ key ไม่ถูกต้อง: ต้องการ payload.signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}

	pub, err := decodePublicKey(publicKeyB64)
	if err != nil {
		return nil, err
	}

	if !ed25519.Verify(pub, payloadBytes, sigBytes) {
		return nil, errors.New("ลายเซ็นไม่ถูกต้อง — key นี้ไม่ถูกออกโดย Vision CyberPort")
	}

	var p Payload
	if err := json.Unmarshal(payloadBytes, &p); err != nil {
		return nil, fmt.Errorf("decode payload JSON: %w", err)
	}
	return &p, nil
}

func decodePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("decode public key: %w", err)
		}
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key size ผิด: got %d want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

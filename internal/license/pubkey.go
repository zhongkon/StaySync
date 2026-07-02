package license

// EmbeddedPublicKey is the Ed25519 public key used to verify StaySync license keys.
// The corresponding private key is held by Vision CyberPort.
const EmbeddedPublicKey = "fEJundTY7KBQ/cAYGhyxszdorEE5VoBMiULCoJnj0gA="

// VerifyStaySyncKey verifies a license key using the embedded Vision CyberPort public key.
func VerifyStaySyncKey(key string) (*Payload, error) {
	return Verify(key, EmbeddedPublicKey)
}

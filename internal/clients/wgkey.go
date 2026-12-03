package clients

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// NewWireGuardKey returns a new base64 X25519 private key (the form WireGuard and
// the engine use). The caller stores it as a secret.
func NewWireGuardKey() (string, error) {
	key, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return "", e
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()), nil
}

// WireGuardPublicKey derives the base64 public key of a base64 private key.
func WireGuardPublicKey(private string) (string, error) {
	raw, e := base64.StdEncoding.DecodeString(private)
	if e != nil {
		return "", errors.New("invalid WireGuard private key")
	}
	key, e := ecdh.X25519().NewPrivateKey(raw)
	if e != nil {
		return "", errors.New("invalid WireGuard private key")
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"time"
)

// MinSecretBytes is the minimum HMAC-SHA256 secret length in bytes.
const MinSecretBytes = 32

// Algorithm is a JWT signing algorithm.
type Algorithm string

const (
	// HS256 is HMAC-SHA256 (default).
	HS256 Algorithm = "HS256"
	// RS256 is RSA PKCS#1 v1.5 with SHA-256.
	RS256 Algorithm = "RS256"
	// ES256 is ECDSA P-256 with SHA-256.
	ES256 Algorithm = "ES256"
)

// Config holds JWT signing and verification settings.
type Config struct {
	// Algorithm selects the signing method; empty defaults to HS256.
	Algorithm Algorithm
	// Secret is the HMAC signing key for HS256; must be at least MinSecretBytes bytes.
	Secret string
	// PrivateKey signs RS256 (*rsa.PrivateKey) or ES256 (*ecdsa.PrivateKey) tokens.
	PrivateKey crypto.PrivateKey
	// PublicKey verifies RS256 (*rsa.PublicKey) or ES256 (*ecdsa.PublicKey) tokens.
	// When nil and PrivateKey is set, the public half of PrivateKey is used.
	PublicKey crypto.PublicKey
	// Issuer, when set, is required as the "iss" claim when parsing and is
	// added on signing when the claim is empty.
	Issuer string
	// Audience, when set, must be present in the "aud" claim when parsing and
	// is added on signing when the claim is empty.
	Audience string
	// Leeway is clock skew tolerance for exp/nbf/iat (jwt.WithLeeway).
	Leeway time.Duration
	// IncludeJTI, when true, sets a random "jti" on Sign when the claim is empty.
	// It is implied when RevocationStore is set.
	IncludeJTI bool
	// RevocationStore, when set, rejects tokens on Parse whose "jti" is revoked
	// or missing.
	RevocationStore RevocationStore
}

// ConfigDefault returns an empty Config; credentials must be set before NewClient.
func ConfigDefault() Config { return Config{} }

// Validate checks required fields for the selected algorithm.
func (c Config) Validate() error {
	alg := c.Algorithm
	if alg == "" {
		alg = HS256
	}
	switch alg {
	case HS256:
		if len(c.Secret) == 0 {
			return errors.New("token: hmac secret is not set")
		}
		if len(c.Secret) < MinSecretBytes {
			return fmt.Errorf("token: hmac secret must be at least %d bytes", MinSecretBytes)
		}
	case RS256:
		if c.PrivateKey == nil && c.PublicKey == nil {
			return errors.New("token: RS256 requires PrivateKey and/or PublicKey")
		}
		if c.PrivateKey != nil {
			if _, ok := c.PrivateKey.(*rsa.PrivateKey); !ok {
				return errors.New("token: RS256 PrivateKey must be *rsa.PrivateKey")
			}
		}
		if c.PublicKey != nil {
			if _, ok := c.PublicKey.(*rsa.PublicKey); !ok {
				return errors.New("token: RS256 PublicKey must be *rsa.PublicKey")
			}
		}
	case ES256:
		if c.PrivateKey == nil && c.PublicKey == nil {
			return errors.New("token: ES256 requires PrivateKey and/or PublicKey")
		}
		if c.PrivateKey != nil {
			if _, ok := c.PrivateKey.(*ecdsa.PrivateKey); !ok {
				return errors.New("token: ES256 PrivateKey must be *ecdsa.PrivateKey")
			}
		}
		if c.PublicKey != nil {
			if _, ok := c.PublicKey.(*ecdsa.PublicKey); !ok {
				return errors.New("token: ES256 PublicKey must be *ecdsa.PublicKey")
			}
		}
	default:
		return fmt.Errorf("token: unsupported algorithm %q", alg)
	}
	return nil
}

package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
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
	// KeyID, when set, is written as the "kid" header on Sign.
	KeyID string
	// VerifyKeys are further keys accepted by Parse, normally the previous ones
	// during a rotation. They require KeyID. A token with a "kid" header is
	// verified with exactly that key (an unknown kid is rejected once KeyID is
	// set); a token without one is verified with the current key.
	VerifyKeys []VerifyKey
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

// String masks the HMAC secrets; GoString and LogValue keep %#v and slog on the
// same form, so logging a Config never prints key material.
func (c Config) String() string {
	mask := func(s string) string {
		if s == "" {
			return ""
		}
		return "***"
	}
	return fmt.Sprintf("token.Config{Algorithm:%q Secret:%q KeyID:%q VerifyKeys:%d Issuer:%q Audience:%q Leeway:%s IncludeJTI:%t Revocation:%t}",
		c.Algorithm, mask(c.Secret), c.KeyID, len(c.VerifyKeys), c.Issuer, c.Audience, c.Leeway, c.IncludeJTI, c.RevocationStore != nil)
}

// GoString implements fmt.GoStringer.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// String masks the secret.
func (k VerifyKey) String() string { return fmt.Sprintf("token.VerifyKey{ID:%q}", k.ID) }

// GoString implements fmt.GoStringer.
func (k VerifyKey) GoString() string { return k.String() }

// LogValue implements slog.LogValuer.
func (k VerifyKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// MinRSABits is the smallest RSA modulus accepted for RS256.
const MinRSABits = 2048

// checkKey rejects keys too weak or of the wrong curve for alg.
func checkKey(alg Algorithm, key any) error {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return checkKey(alg, &k.PublicKey)
	case *rsa.PublicKey:
		if k.N == nil || k.N.BitLen() < MinRSABits {
			return fmt.Errorf("token: RSA key must be at least %d bits", MinRSABits)
		}
	case *ecdsa.PrivateKey:
		return checkKey(alg, &k.PublicKey)
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return errors.New("token: ES256 requires a P-256 key")
		}
	}
	return nil
}

// VerifyKey is a verification-only key selected by its "kid".
type VerifyKey struct {
	// ID is the "kid" header value.
	ID string
	// Secret is the HS256 key.
	Secret string
	// PublicKey is the RS256 (*rsa.PublicKey) or ES256 (*ecdsa.PublicKey) key.
	PublicKey crypto.PublicKey
}

func (c Config) validateVerifyKeys(alg Algorithm) error {
	if len(c.VerifyKeys) == 0 {
		return nil
	}
	if c.KeyID == "" {
		return errors.New("token: VerifyKeys require KeyID")
	}
	seen := map[string]bool{c.KeyID: true}
	for _, k := range c.VerifyKeys {
		if k.ID == "" || seen[k.ID] {
			return fmt.Errorf("token: verify key id %q is empty or duplicated", k.ID)
		}
		seen[k.ID] = true
		var ok bool
		switch alg {
		case HS256:
			ok = len(k.Secret) >= MinSecretBytes
		case RS256:
			_, ok = k.PublicKey.(*rsa.PublicKey)
		case ES256:
			_, ok = k.PublicKey.(*ecdsa.PublicKey)
		}
		if !ok {
			return fmt.Errorf("token: verify key %q is not a valid %s key", k.ID, alg)
		}
		if alg != HS256 {
			if err := checkKey(alg, k.PublicKey); err != nil {
				return fmt.Errorf("verify key %q: %w", k.ID, err)
			}
		}
	}
	return nil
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
	for _, k := range []any{c.PrivateKey, c.PublicKey} {
		if k != nil {
			if err := checkKey(alg, k); err != nil {
				return err
			}
		}
	}
	return c.validateVerifyKeys(alg)
}

package token

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

// Sentinel errors Parse and Revoke wrap, so callers branch with errors.Is
// instead of matching text.
var (
	ErrExpired       = errors.New("token: expired")
	ErrMalformed     = errors.New("token: malformed")
	ErrBadSignature  = errors.New("token: invalid signature")
	ErrNotYetValid   = errors.New("token: not valid yet")
	ErrBadIssuer     = errors.New("token: invalid issuer")
	ErrBadAudience   = errors.New("token: invalid audience")
	ErrRevoked       = errors.New("token: revoked")
	ErrMissingJTI    = errors.New("token: missing jti")
	ErrTokenTooLarge = errors.New("token: token too large")
	ErrUnknownKID    = errors.New("token: unknown kid")
)

// MaxTokenBytes bounds a token Parse will look at (a JWT is a few hundred
// bytes; megabytes of base64 are an attack on the parser, not a credential).
const MaxTokenBytes = 8 << 10

// ErrInvalidTTL is returned by Sign when ttl is not positive.
var ErrInvalidTTL = errors.New("token: ttl must be positive")

// Client signs and parses JWTs without exposing *jwt.Token.
type Client interface {
	// Sign produces a compact JWT for claims with ttl (sets exp/iat when unset).
	// ttl must be positive, otherwise Sign returns ErrInvalidTTL.
	Sign(ctx context.Context, claims Claims, ttl time.Duration) (string, error)
	// Parse validates tokenStr and returns claims. Tokens without "exp" are rejected.
	// When a RevocationStore is configured, tokens without "jti" are rejected too.
	Parse(ctx context.Context, tokenStr string) (Claims, error)
	// Revoke marks the token's jti as revoked when a RevocationStore is configured.
	Revoke(ctx context.Context, tokenStr string, ttl time.Duration) error
}

type client struct {
	cfg       Config
	alg       Algorithm
	method    jwtlib.SigningMethod
	parseOpts []jwtlib.ParserOption
	signKey   any
	verifyKey any
}

var _ Client = (*client)(nil)

// NewClient creates a Client from Config.
func NewClient(cfg Config) (Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	alg := cfg.Algorithm
	if alg == "" {
		alg = HS256
	}

	c := &client{cfg: cfg, alg: alg}
	opts := []jwtlib.ParserOption{
		jwtlib.WithValidMethods([]string{string(alg)}),
		jwtlib.WithExpirationRequired(),
	}
	if cfg.Leeway > 0 {
		opts = append(opts, jwtlib.WithLeeway(cfg.Leeway))
	}
	if cfg.Issuer != "" {
		opts = append(opts, jwtlib.WithIssuer(cfg.Issuer))
	}
	if cfg.Audience != "" {
		opts = append(opts, jwtlib.WithAudience(cfg.Audience))
	}
	c.parseOpts = opts

	switch alg {
	case HS256:
		c.method = jwtlib.SigningMethodHS256
		key := []byte(cfg.Secret)
		c.signKey = key
		c.verifyKey = key
	case RS256:
		c.method = jwtlib.SigningMethodRS256
		if cfg.PrivateKey != nil {
			c.signKey = cfg.PrivateKey
		}
		c.verifyKey = rsaPublic(cfg)
		if c.verifyKey == nil && c.signKey != nil {
			c.verifyKey = cfg.PrivateKey.(*rsa.PrivateKey).Public()
		}
	case ES256:
		c.method = jwtlib.SigningMethodES256
		if cfg.PrivateKey != nil {
			c.signKey = cfg.PrivateKey
		}
		c.verifyKey = ecdsaPublic(cfg)
		if c.verifyKey == nil && c.signKey != nil {
			c.verifyKey = cfg.PrivateKey.(*ecdsa.PrivateKey).Public()
		}
	}
	return c, nil
}

func rsaPublic(cfg Config) crypto.PublicKey {
	if cfg.PublicKey != nil {
		return cfg.PublicKey
	}
	if pk, ok := cfg.PrivateKey.(*rsa.PrivateKey); ok {
		return &pk.PublicKey
	}
	return nil
}

func ecdsaPublic(cfg Config) crypto.PublicKey {
	if cfg.PublicKey != nil {
		return cfg.PublicKey
	}
	if pk, ok := cfg.PrivateKey.(*ecdsa.PrivateKey); ok {
		return &pk.PublicKey
	}
	return nil
}

func (c *client) Sign(ctx context.Context, claims Claims, ttl time.Duration) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if c.signKey == nil {
		return "", errors.New("token: signing key not configured")
	}
	if ttl <= 0 {
		return "", ErrInvalidTTL
	}
	if claims == nil {
		claims = Claims{}
	}
	// Copy so caller map is not mutated unexpectedly for shared maps.
	out := make(Claims, len(claims)+4)
	for k, v := range claims {
		out[k] = v
	}
	if err := setRegisteredDefaults(out, c.cfg.Issuer, c.cfg.Audience, ttl, c.cfg.IncludeJTI || c.cfg.RevocationStore != nil, newJTI); err != nil {
		return "", err
	}
	tok := jwtlib.NewWithClaims(c.method, out.toMapClaims())
	if c.cfg.KeyID != "" {
		tok.Header["kid"] = c.cfg.KeyID
	}
	return tok.SignedString(c.signKey)
}

func (c *client) Parse(ctx context.Context, tokenStr string) (Claims, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.verifyKey == nil {
		return nil, errors.New("token: verification key not configured")
	}
	if len(tokenStr) > MaxTokenBytes {
		return nil, ErrTokenTooLarge
	}
	parsed, err := jwtlib.Parse(tokenStr, func(t *jwtlib.Token) (interface{}, error) {
		switch c.alg {
		case HS256:
			if _, ok := t.Method.(*jwtlib.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
		case RS256:
			if _, ok := t.Method.(*jwtlib.SigningMethodRSA); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
		case ES256:
			if _, ok := t.Method.(*jwtlib.SigningMethodECDSA); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
		}
		return c.keyFor(t)
	}, c.parseOpts...)
	if err != nil {
		return nil, mapParseErr(err)
	}
	if !parsed.Valid {
		return nil, errors.New("token: invalid token")
	}
	mc, ok := parsed.Claims.(jwtlib.MapClaims)
	if !ok {
		return nil, errors.New("token: unexpected claims type")
	}
	claims := claimsFromMap(mc)
	if store := c.cfg.RevocationStore; store != nil {
		jti := claims.ID()
		if jti == "" {
			// A token that cannot be revoked must not pass a revocation check.
			return nil, ErrMissingJTI
		}
		revoked, err := store.IsRevoked(ctx, jti)
		if err != nil {
			return nil, fmt.Errorf("token: revocation check: %w", err)
		}
		if revoked {
			return nil, ErrRevoked
		}
	}
	return claims, nil
}

// keyFor picks the verification key named by the token's "kid" header.
func (c *client) keyFor(t *jwtlib.Token) (interface{}, error) {
	kid, _ := t.Header["kid"].(string)
	if kid == "" || c.cfg.KeyID == "" || kid == c.cfg.KeyID {
		return c.verifyKey, nil
	}
	for _, k := range c.cfg.VerifyKeys {
		if k.ID != kid {
			continue
		}
		if c.alg == HS256 {
			return []byte(k.Secret), nil
		}
		return k.PublicKey, nil
	}
	return nil, ErrUnknownKID
}

func (c *client) Revoke(ctx context.Context, tokenStr string, ttl time.Duration) error {
	if c.cfg.RevocationStore == nil {
		return errors.New("token: revocation store not configured")
	}
	claims, err := c.Parse(ctx, tokenStr)
	if err != nil {
		// Still try to extract jti from an expired-but-signed token for logout.
		claims, err = c.parseIgnoreExpiry(ctx, tokenStr)
		if err != nil {
			return err
		}
	}
	jti := claims.ID()
	if jti == "" {
		return ErrMissingJTI
	}
	return c.cfg.RevocationStore.Revoke(ctx, jti, ttl)
}

// parseIgnoreExpiry verifies the signature and every configured claim check
// except expiry, so that an expired token can still be revoked.
func (c *client) parseIgnoreExpiry(ctx context.Context, tokenStr string) (Claims, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(tokenStr) > MaxTokenBytes {
		return nil, ErrTokenTooLarge
	}
	opts := append([]jwtlib.ParserOption{}, c.parseOpts...)
	opts = append(opts, jwtlib.WithoutClaimsValidation())
	parsed, err := jwtlib.Parse(tokenStr, func(t *jwtlib.Token) (interface{}, error) {
		return c.keyFor(t)
	}, opts...)
	if err != nil {
		return nil, mapParseErr(err)
	}
	mc, ok := parsed.Claims.(jwtlib.MapClaims)
	if !ok {
		return nil, errors.New("token: unexpected claims type")
	}
	// Validate a copy whose exp is in the future; iss, aud and nbf still apply.
	check := maps.Clone(mc)
	check["exp"] = float64(time.Now().Add(time.Hour).Unix())
	if err := jwtlib.NewValidator(c.parseOpts...).Validate(check); err != nil {
		return nil, mapParseErr(err)
	}
	return claimsFromMap(mc), nil
}

func mapParseErr(err error) error {
	switch {
	case errors.Is(err, jwtlib.ErrTokenExpired):
		return ErrExpired
	case errors.Is(err, jwtlib.ErrTokenMalformed):
		return ErrMalformed
	case errors.Is(err, jwtlib.ErrTokenSignatureInvalid):
		return ErrBadSignature
	case errors.Is(err, jwtlib.ErrTokenNotValidYet):
		return ErrNotYetValid
	case errors.Is(err, jwtlib.ErrTokenRequiredClaimMissing):
		return fmt.Errorf("token: required claim missing: %w", err)
	case errors.Is(err, jwtlib.ErrTokenInvalidIssuer):
		return ErrBadIssuer
	case errors.Is(err, jwtlib.ErrTokenInvalidAudience):
		return ErrBadAudience
	default:
		return fmt.Errorf("token: invalid: %w", err)
	}
}

func newJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("token: jti: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

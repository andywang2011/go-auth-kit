package token

import (
	"fmt"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

// Claims is a JWT payload map. Registered claim keys use standard names
// (sub, iss, aud, exp, iat, nbf, jti). Custom claims may use any other key.
type Claims map[string]any

// GetString returns a string claim, or "" when missing or not a string. A
// number or object is never converted: an identity claim such as "sub" or
// "jti" must be a string, and 123 is not the same subject as "123".
func (c Claims) GetString(key string) string {
	if c == nil {
		return ""
	}
	v, ok := c[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

// Subject returns the "sub" claim.
func (c Claims) Subject() string { return c.GetString("sub") }

// ID returns the "jti" claim.
func (c Claims) ID() string { return c.GetString("jti") }

// Issuer returns the "iss" claim.
func (c Claims) Issuer() string { return c.GetString("iss") }

func (c Claims) toMapClaims() jwtlib.MapClaims {
	if c == nil {
		return jwtlib.MapClaims{}
	}
	out := make(jwtlib.MapClaims, len(c))
	for k, v := range c {
		out[k] = v
	}
	return out
}

func claimsFromMap(m jwtlib.MapClaims) Claims {
	out := make(Claims, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func setRegisteredDefaults(c Claims, issuer, audience string, ttl time.Duration, includeJTI bool, newJTI func() (string, error)) error {
	if c == nil {
		return fmt.Errorf("token: nil claims")
	}
	now := time.Now()
	if _, ok := c["iat"]; !ok {
		c["iat"] = now.Unix()
	}
	// ttl bounds the lifetime: a caller-supplied exp may shorten it but never
	// extend it, so a stray claim cannot mint a long-lived token.
	maxExp := now.Add(ttl).Unix()
	switch exp := c["exp"].(type) {
	case nil:
		c["exp"] = maxExp
	case int64:
		if exp > maxExp {
			c["exp"] = maxExp
		}
	case float64:
		if exp > float64(maxExp) {
			c["exp"] = maxExp
		}
	case int:
		if int64(exp) > maxExp {
			c["exp"] = maxExp
		}
	case time.Time:
		if exp.Unix() > maxExp {
			c["exp"] = maxExp
		}
	default:
		return fmt.Errorf("token: exp claim has unsupported type %T", exp)
	}
	if issuer != "" {
		if _, ok := c["iss"]; !ok {
			c["iss"] = issuer
		}
	}
	if audience != "" {
		if _, ok := c["aud"]; !ok {
			c["aud"] = audience
		}
	}
	if includeJTI {
		if _, ok := c["jti"]; !ok {
			id, err := newJTI()
			if err != nil {
				return err
			}
			c["jti"] = id
		}
	}
	return nil
}

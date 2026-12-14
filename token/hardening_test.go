package token

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const secret32 = "0123456789abcdef0123456789abcdef"

func TestConfigNeverPrintsSecret(t *testing.T) {
	c := Config{Secret: secret32, VerifyKeys: []VerifyKey{{ID: "old", Secret: secret32}}}
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%#v", c), fmt.Sprintf("%+v", c.VerifyKeys[0])} {
		if strings.Contains(s, secret32) {
			t.Fatalf("leak: %s", s)
		}
	}
}

func TestWeakAsymmetricKeysRejected(t *testing.T) {
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := NewClient(Config{Algorithm: RS256, PrivateKey: weak}); err == nil {
		t.Fatal("1024-bit RSA accepted")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := NewClient(Config{Algorithm: ES256, PrivateKey: p384}); err == nil {
		t.Fatal("P-384 accepted for ES256")
	}
}

func TestParseTypedErrorsAndSizeCap(t *testing.T) {
	c, err := NewClient(Config{Secret: secret32})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Parse(ctx, strings.Repeat("a", MaxTokenBytes+1)); !errors.Is(err, ErrTokenTooLarge) {
		t.Fatalf("size: %v", err)
	}
	tok, _ := c.Sign(ctx, Claims{"sub": "u"}, time.Hour)
	if _, err := c.Parse(ctx, tok+"x"); !errors.Is(err, ErrBadSignature) && !errors.Is(err, ErrMalformed) {
		t.Fatalf("tampered: %v", err)
	}
	exp, _ := c.Sign(ctx, Claims{"sub": "u", "exp": time.Now().Add(-time.Hour).Unix()}, time.Hour)
	if _, err := c.Parse(ctx, exp); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestSignClampsExpToTTLAndStringClaimsAreStrict(t *testing.T) {
	c, _ := NewClient(Config{Secret: secret32})
	ctx := context.Background()
	tok, err := c.Sign(ctx, Claims{"sub": "u", "exp": time.Now().Add(10 * 365 * 24 * time.Hour).Unix()}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Parse(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if exp, _ := got["exp"].(float64); exp > float64(time.Now().Add(2*time.Minute).Unix()) {
		t.Fatalf("exp not clamped: %v", exp)
	}
	if (Claims{"sub": float64(123)}).Subject() != "" {
		t.Fatal("numeric sub must not read as a string subject")
	}
}

func TestMemoryRevocationDefaultsToBoundedLifetime(t *testing.T) {
	s := NewMemoryRevocationStore()
	if err := s.Revoke(context.Background(), "j", 0); err != nil {
		t.Fatal(err)
	}
	if exp := s.data["j"]; exp.IsZero() || time.Until(exp) > maxMemoryRevocation+time.Minute {
		t.Fatalf("exp=%v", exp)
	}
}

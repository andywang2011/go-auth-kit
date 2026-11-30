package token

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

const (
	testSecret  = "0123456789abcdef0123456789abcdef"
	otherSecret = "fedcba9876543210fedcba9876543210"
)

func TestNewClient_HS256(t *testing.T) {
	client, err := NewClient(Config{Secret: testSecret})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if client == nil {
		t.Fatal("nil client")
	}
}

func TestNewClient_EmptySecret(t *testing.T) {
	if _, err := NewClient(Config{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestNewClient_ShortSecret(t *testing.T) {
	if _, err := NewClient(Config{Secret: "short"}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := NewClient(Config{Secret: strings.Repeat("a", MinSecretBytes-1)}); err == nil {
		t.Fatal("expected error for 31-byte secret")
	}
	if _, err := NewClient(Config{Secret: strings.Repeat("a", MinSecretBytes)}); err != nil {
		t.Fatalf("32-byte secret rejected: %v", err)
	}
}

func TestClient_SignParse_HS256(t *testing.T) {
	client, _ := NewClient(Config{Secret: testSecret})
	ctx := context.Background()
	tok, err := client.Sign(ctx, Claims{"sub": "user-1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := client.Parse(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject() != "user-1" {
		t.Fatalf("sub=%q", claims.Subject())
	}
}

func TestClient_Parse_WrongSecret(t *testing.T) {
	a, _ := NewClient(Config{Secret: testSecret})
	b, _ := NewClient(Config{Secret: otherSecret})
	tok, _ := a.Sign(context.Background(), Claims{"sub": "u"}, time.Hour)
	if _, err := b.Parse(context.Background(), tok); err == nil {
		t.Fatal("expected signature error")
	}
}

func TestClient_Parse_Malformed(t *testing.T) {
	client, _ := NewClient(Config{Secret: testSecret})
	if _, err := client.Parse(context.Background(), "not-a-jwt"); err == nil {
		t.Fatal("expected error")
	}
}

func TestClient_Parse_NotValidYet(t *testing.T) {
	client, _ := NewClient(Config{Secret: testSecret})
	tok, err := client.Sign(context.Background(), Claims{
		"sub": "u",
		"nbf": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Parse(context.Background(), tok); err == nil {
		t.Fatal("expected not valid yet")
	}
}

func TestClient_WithLeeway(t *testing.T) {
	client, err := NewClient(Config{Secret: testSecret, Leeway: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := client.Sign(context.Background(), Claims{
		"sub": "u",
		"nbf": time.Now().Add(time.Second).Unix(),
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Parse(context.Background(), tok); err != nil {
		t.Fatalf("leeway should allow: %v", err)
	}
}

func TestClient_IssuerAudience(t *testing.T) {
	client, err := NewClient(Config{Secret: testSecret, Issuer: "iss-a", Audience: "aud-a"})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := client.Sign(context.Background(), Claims{"sub": "u"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := client.Parse(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Issuer() != "iss-a" || claims.GetString("aud") != "aud-a" {
		t.Fatalf("claims=%v", claims)
	}

	raw := signRaw(t, jwtlib.SigningMethodHS256, []byte(testSecret), jwtlib.MapClaims{
		"iss": "other", "aud": "aud-a", "exp": time.Now().Add(time.Hour).Unix(),
	})
	if _, err := client.Parse(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("err=%v", err)
	}
}

func TestClient_RejectsNonHS256(t *testing.T) {
	client, _ := NewClient(Config{Secret: testSecret})
	claims := jwtlib.MapClaims{"sub": "u", "exp": time.Now().Add(time.Hour).Unix()}
	for name, m := range map[string]jwtlib.SigningMethod{
		"HS384": jwtlib.SigningMethodHS384,
		"HS512": jwtlib.SigningMethodHS512,
	} {
		tok := signRaw(t, m, []byte(testSecret), claims)
		if _, err := client.Parse(context.Background(), tok); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestClient_JTI_Revocation(t *testing.T) {
	store := NewMemoryRevocationStore()
	client, err := NewClient(Config{
		Secret:          testSecret,
		IncludeJTI:      true,
		RevocationStore: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tok, err := client.Sign(ctx, Claims{"sub": "u"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := client.Parse(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.ID() == "" {
		t.Fatal("expected jti")
	}
	if err := client.Revoke(ctx, tok, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Parse(ctx, tok); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("err=%v", err)
	}
}

func TestClient_RS256(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(Config{Algorithm: RS256, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tok, err := client.Sign(ctx, Claims{"sub": "rsa-user"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := client.Parse(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject() != "rsa-user" {
		t.Fatalf("sub=%q", claims.Subject())
	}

	verifyOnly, err := NewClient(Config{Algorithm: RS256, PublicKey: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyOnly.Parse(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyOnly.Sign(ctx, Claims{"sub": "x"}, time.Hour); err == nil {
		t.Fatal("expected sign error without private key")
	}
}

func TestClient_ES256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(Config{Algorithm: ES256, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tok, err := client.Sign(ctx, Claims{"sub": "es-user"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := client.Parse(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject() != "es-user" {
		t.Fatalf("sub=%q", claims.Subject())
	}
}

func TestConfig_UnsupportedAlg(t *testing.T) {
	if err := (Config{Algorithm: "none", Secret: testSecret}).Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func signRaw(t *testing.T, method jwtlib.SigningMethod, key any, claims jwtlib.Claims) string {
	t.Helper()
	s, err := jwtlib.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

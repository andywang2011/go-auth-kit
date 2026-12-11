package token_test

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/andywang2011/go-auth-kit/token"
)

const (
	oldSecret = "old-secret-old-secret-old-secret-00"
	newSecret = "new-secret-new-secret-new-secret-11"
)

func mustClient(t *testing.T, cfg token.Config) token.Client {
	t.Helper()
	c, err := token.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustSign(t *testing.T, c token.Client) string {
	t.Helper()
	s, err := c.Sign(context.Background(), token.Claims{"sub": "1"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// S-019: tokens name their key, and old keys keep verifying during rotation.
func TestS019_KeyRotation(t *testing.T) {
	ctx := context.Background()
	oldClient := mustClient(t, token.Config{Secret: oldSecret, KeyID: "k1"})
	oldToken := mustSign(t, oldClient)
	header, err := base64.RawURLEncoding.DecodeString(strings.Split(oldToken, ".")[0])
	if err != nil || !strings.Contains(string(header), `"kid":"k1"`) {
		t.Fatalf("header=%s err=%v", header, err)
	}

	rotated := mustClient(t, token.Config{Secret: newSecret, KeyID: "k2",
		VerifyKeys: []token.VerifyKey{{ID: "k1", Secret: oldSecret}}})
	for name, tok := range map[string]string{"old": oldToken, "new": mustSign(t, rotated)} {
		if _, err := rotated.Parse(ctx, tok); err != nil {
			t.Fatalf("%s token rejected: %v", name, err)
		}
	}
	retired := mustClient(t, token.Config{Secret: newSecret, KeyID: "k2"})
	if _, err := retired.Parse(ctx, oldToken); err == nil {
		t.Fatal("token of a removed key must be rejected")
	}
	// A kid selects exactly one key: the right secret under the wrong id fails.
	wrongID := mustSign(t, mustClient(t, token.Config{Secret: oldSecret, KeyID: "k2"}))
	if _, err := rotated.Parse(ctx, wrongID); err == nil {
		t.Fatal("kid must pick the key")
	}
	// Tokens without a kid verify against the current key.
	plain := mustSign(t, mustClient(t, token.Config{Secret: newSecret}))
	if _, err := rotated.Parse(ctx, plain); err != nil {
		t.Fatalf("token without kid: %v", err)
	}
}

func TestS019_VerifyKeysValidation(t *testing.T) {
	for name, cfg := range map[string]token.Config{
		"no current kid": {Secret: newSecret, VerifyKeys: []token.VerifyKey{{ID: "k1", Secret: oldSecret}}},
		"empty id":       {Secret: newSecret, KeyID: "k2", VerifyKeys: []token.VerifyKey{{Secret: oldSecret}}},
		"duplicate id":   {Secret: newSecret, KeyID: "k2", VerifyKeys: []token.VerifyKey{{ID: "k2", Secret: oldSecret}}},
		"short secret":   {Secret: newSecret, KeyID: "k2", VerifyKeys: []token.VerifyKey{{ID: "k1", Secret: "short"}}},
	} {
		if _, err := token.NewClient(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

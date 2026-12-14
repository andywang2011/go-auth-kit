package authkit_test

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
)

func TestPolicyValidateRejectsUnknownModes(t *testing.T) {
	p := authkit.AdminPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Lockout.RedisDegrade = "failclosed" // a typo must not fall into a default branch
	if err := p.Validate(); authkit.CodeOf(err) != authkit.CodeInvalidParam {
		t.Fatalf("typo accepted: %v", err)
	}
	p = authkit.MemberPolicy()
	p.Session.AccessTTL = -1
	if err := p.Validate(); err == nil {
		t.Fatal("negative ttl accepted")
	}
}

func TestAccountNeverPrintsHashOrContact(t *testing.T) {
	a := authkit.Account{ID: 1, Email: "a@x.com", Phone: "13800000000", PasswordHash: "$argon2id$secret"}
	for _, s := range []string{fmt.Sprint(a), fmt.Sprintf("%#v", a), fmt.Sprintf("%+v", &a), slog.AnyValue(a).Resolve().String()} {
		if strings.Contains(s, "argon2id") || strings.Contains(s, "a@x.com") || strings.Contains(s, "1380") {
			t.Fatalf("leak: %s", s)
		}
	}
}

func TestPresetsUseNeutralPrefixes(t *testing.T) {
	for _, p := range []authkit.Policy{authkit.AdminPolicy(), authkit.MemberPolicy()} {
		for _, k := range []string{p.Lockout.KeyPrefix, p.Session.KeyPrefix, p.WebSign.KeyPrefix, p.Federated.KeyPrefix} {
			if !strings.HasPrefix(k, authkit.DefaultKeyPrefix) {
				t.Fatalf("prefix %q", k)
			}
		}
	}
}

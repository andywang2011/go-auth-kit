package authkit_test

import (
	"strings"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
)

func TestPolicyValidateRejectsUnknownModes(t *testing.T) {
	p := authkit.AdminPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Lockout.OnKVError = "failclosed" // a typo must not fall into a default branch
	if err := p.Validate(); authkit.CodeOf(err) != authkit.CodeInvalidParam {
		t.Fatalf("typo accepted: %v", err)
	}
	p = authkit.MemberPolicy()
	p.Session.AccessTTL = -1
	if err := p.Validate(); err == nil {
		t.Fatal("negative ttl accepted")
	}
}

func TestPresetsUseNeutralPrefixes(t *testing.T) {
	for _, p := range []authkit.Policy{authkit.AdminPolicy(), authkit.MemberPolicy()} {
		for _, k := range []string{p.Lockout.KeyPrefix, p.Session.KeyPrefix, p.RequestSign.KeyPrefix, p.Federated.KeyPrefix} {
			if !strings.HasPrefix(k, authkit.DefaultKeyPrefix) {
				t.Fatalf("prefix %q", k)
			}
		}
	}
}

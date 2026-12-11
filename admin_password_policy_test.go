package authkit_test

import (
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
)

// S-094: administrators need at least 12 characters, members 8.
func TestS094_AdminMinimumPasswordLength(t *testing.T) {
	if got := authkit.AdminPolicy().Password.MinLen; got != 12 {
		t.Fatalf("admin MinLen=%d want 12", got)
	}
	if got := authkit.MemberPolicy().Password.MinLen; got != 8 {
		t.Fatalf("member MinLen=%d want 8", got)
	}
}

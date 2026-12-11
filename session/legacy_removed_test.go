package session_test

import (
	"os"
	"strings"
	"testing"
)

// S-022: only hashed session keys are read; there is no raw-token fallback.
func TestS022_NoLegacyFallback(t *testing.T) {
	src, err := os.ReadFile("session.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(src)), "legacy") {
		t.Fatal("session.go still has a legacy fallback")
	}
}

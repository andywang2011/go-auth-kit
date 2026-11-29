package entity_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/andywang2011/go-auth-kit/entity"
)

func TestTableNamesMatchMigrations(t *testing.T) {
	tables := map[string]string{
		entity.RefreshToken{}.TableName(): "auth_refresh_token",
		entity.Identity{}.TableName():     "auth_identity",
		entity.MFATOTP{}.TableName():      "auth_mfa_totp",
		entity.RecoveryCode{}.TableName(): "auth_recovery_code",
		entity.Verification{}.TableName(): "auth_verification",
		entity.LoginEvent{}.TableName():   "auth_login_event",
	}
	for got, want := range tables {
		if got != want {
			t.Fatalf("%s != %s", got, want)
		}
	}

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "../../"))
	candidates := []string{
		filepath.Join(root, "demo-admin-api/migrations/00002_init_auth.sql"),
		filepath.Join(root, "demo-app-api/migrations/auth/00001_init_auth.sql"),
	}
	for _, path := range candidates {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Logf("skip missing %s: %v", path, err)
			continue
		}
		sql := string(b)
		for _, name := range []string{"auth_refresh_token", "auth_identity", "auth_mfa_totp", "auth_recovery_code", "auth_verification"} {
			if !strings.Contains(sql, name) {
				t.Errorf("%s missing table %s", path, name)
			}
		}
		for _, col := range []string{"token_hash", "subject_type", "subject_id", "revoked_at", "replaced_by"} {
			if !strings.Contains(sql, col) {
				t.Errorf("%s missing column %s", path, col)
			}
		}
	}
}

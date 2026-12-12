package model_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/andywang2011/go-auth-kit/store/gormstore/internal/model"
	"github.com/andywang2011/go-auth-kit/store/gormstore/migrations"
)

func TestTableNamesAreStable(t *testing.T) {
	for got, want := range map[string]string{
		model.RefreshToken{}.TableName(): "auth_refresh_token",
		model.MFATOTP{}.TableName():      "auth_mfa_totp",
		model.RecoveryCode{}.TableName(): "auth_recovery_code",
		model.LoginEvent{}.TableName():   "auth_login_event",
	} {
		if got != want {
			t.Fatalf("table %q, want %q", got, want)
		}
	}
}

// Every column of the login event model must exist in the shipped migration.
func TestLoginEventColumnsMatchMigration(t *testing.T) {
	b, err := migrations.FS.ReadFile("00003_auth_login_event.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(b)
	typ := reflect.TypeFor[model.LoginEvent]()
	for i := range typ.NumField() {
		tag := typ.Field(i).Tag.Get("gorm")
		col, _, _ := strings.Cut(strings.TrimPrefix(tag, "column:"), ";")
		if !strings.Contains(sql, "`"+col+"`") {
			t.Errorf("column %q is not in 00003_auth_login_event.sql", col)
		}
	}
}

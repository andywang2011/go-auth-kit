package mfa_test

import (
	"context"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/store/memstore"
	"github.com/pquerna/otp/totp"
)

// SEC-009: an attacker who can write the table copies their own secret_enc onto
// the victim's row; their authenticator must not work for the victim.
func TestSecretCiphertextIsBoundToItsSubject(t *testing.T) {
	kv := memstore.NewKV()
	db := memstore.NewStore()
	store := db.MFA()
	svc := mfa.New(authkit.AdminPolicy().MFA, store, db.MFA(),
		&mfa.KVTicketStore{KV: kv, Prefix: "t:"}, testCipher(t), mfa.StaticPolicy{EnforceAlways: true}, kv, "t:")
	ctx := context.Background()
	if _, _, err := svc.Setup(ctx, "admin", 1, "victim"); err != nil {
		t.Fatal(err)
	}
	_, attackerSecret, err := svc.Setup(ctx, "admin", 2, "attacker")
	if err != nil {
		t.Fatal(err)
	}
	victim, _ := db.MFA().GetBySubject(ctx, "admin", 1)
	attacker, _ := db.MFA().GetBySubject(ctx, "admin", 2)
	moved := *victim
	moved.SecretEnc = attacker.SecretEnc
	if _, err := store.Upsert(ctx, &moved); err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(attackerSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Enable(ctx, "admin", 1, code); err == nil {
		t.Fatal("the attacker's authenticator was accepted for the victim")
	}
}

package mfa_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"testing"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/store/memstore"
	"github.com/andywang2011/go-crypto/field"
	"github.com/pquerna/otp/totp"
)

func testCipher(t *testing.T) mfa.Cipher {
	t.Helper()
	key := sha256.Sum256([]byte("go-auth-kit mfa test field key"))
	bidx := sha256.Sum256([]byte("go-auth-kit mfa test blind index key"))
	c, err := field.New(field.Config{
		Keys:          map[string][]byte{"v1": key[:]},
		ActiveKey:     "v1",
		BlindIndexKey: bidx[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSetupEnableVerifyTicket(t *testing.T) {
	kv := memstore.NewKV()
	db := memstore.NewStore()
	p := authkit.AdminPolicy().MFA
	tickets := &mfa.KVTicketStore{KV: kv, Prefix: "authkit:admin:"}
	svc := mfa.New(p, mfa.NewMemTotp(db), mfa.NewMemRecovery(db), tickets, testCipher(t), mfa.StaticPolicy{EnforceAlways: true}, kv, "authkit:admin:")
	ctx := context.Background()

	url, secret, err := svc.Setup(ctx, "admin", 1, "alice")
	if err != nil || secret == "" || url == "" {
		t.Fatalf("setup: url=%q secret=%q err=%v", url, secret, err)
	}
	// secret_enc must decrypt
	row, _ := db.GetMFATOTP(ctx, "admin", 1)
	plain, err := testCipher(t).Decrypt(row.SecretEnc, field.Context("auth_mfa_totp.secret", "admin", "1"))
	if err != nil || string(plain) != secret {
		t.Fatalf("decrypt: %s err=%v", plain, err)
	}

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := svc.Enable(ctx, "admin", 1, code)
	if err != nil || len(recovery) != 10 {
		t.Fatalf("enable: %v %v", recovery, err)
	}

	need, err := svc.NeedsSetup(ctx, "admin", 1)
	if err != nil || need {
		t.Fatalf("needs setup after enable: %v %v", need, err)
	}

	ticket, err := svc.IssueTicket(ctx, "admin", 1)
	if err != nil || ticket == "" {
		t.Fatal(err)
	}
	badTicket := ticket
	_, _, err = svc.VerifyTicket(ctx, badTicket, "000000")
	if authkit.CodeOf(err) != authkit.CodeMFAInvalid {
		t.Fatalf("bad code: %v", err)
	}
	// ticket must still exist (verify_first)
	if p2, _ := tickets.Get(ctx, badTicket); p2 == nil {
		t.Fatal("failed verify must not burn ticket")
	}
	code = waitNextCode(t, secret, code)
	st, sid, err := svc.VerifyTicket(ctx, ticket, code)
	if err != nil || st != "admin" || sid != 1 {
		t.Fatalf("verify ticket: %s %d %v", st, sid, err)
	}
	if p2, _ := tickets.Get(ctx, ticket); p2 != nil {
		t.Fatal("ticket should be consumed")
	}

	// recovery codes are hashed only
	ok, _ := db.ConsumeRecovery(ctx, "admin", 1, sha256hex(recovery[0]))
	if !ok {
		t.Fatal("recovery hash stored")
	}
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func waitNextCode(t *testing.T, secret, current string) string {
	t.Helper()
	deadline := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline) {
		code, err := totp.GenerateCode(secret, time.Now())
		if err == nil && code != current {
			return code
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("timed out waiting for next totp step")
	return ""
}

func TestEnforceToggle(t *testing.T) {
	kv := memstore.NewKV()
	db := memstore.NewStore()
	p := authkit.MemberPolicy().MFA
	svc := mfa.New(p, mfa.NewMemTotp(db), mfa.NewMemRecovery(db), &mfa.KVTicketStore{KV: kv}, testCipher(t), mfa.StaticPolicy{EnforceAlways: false}, kv, "authkit:member:")
	need, err := svc.NeedsSetup(context.Background(), "member", 1)
	if err != nil || need {
		t.Fatalf("member default no enforce: %v %v", need, err)
	}
	svc2 := mfa.New(p, mfa.NewMemTotp(db), mfa.NewMemRecovery(db), &mfa.KVTicketStore{KV: kv}, testCipher(t), mfa.StaticPolicy{EnforceAlways: true}, kv, "authkit:member:")
	need, err = svc2.NeedsSetup(context.Background(), "member", 1)
	if err != nil || !need {
		t.Fatalf("enforce on: %v %v", need, err)
	}
}

func TestVerifyFailsClosedWithoutKV(t *testing.T) {
	db := memstore.NewStore()
	p := authkit.AdminPolicy().MFA
	svc := mfa.New(p, mfa.NewMemTotp(db), mfa.NewMemRecovery(db), nil, testCipher(t), mfa.StaticPolicy{EnforceAlways: true}, nil, "authkit:admin:")
	ctx := context.Background()

	_, secret, err := svc.Setup(ctx, "admin", 99, "nokv")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	err = svc.Verify(ctx, "admin", 99, code)
	if err == nil {
		t.Fatal("expected error when kv is nil")
	}
	if authkit.CodeOf(err) != authkit.CodeBusy {
		t.Fatalf("want CodeBusy, got %v", err)
	}
}

func TestVerifyRejectsSameStepTOTPReuse(t *testing.T) {
	kv := memstore.NewKV()
	db := memstore.NewStore()
	p := authkit.AdminPolicy().MFA
	svc := mfa.New(p, mfa.NewMemTotp(db), mfa.NewMemRecovery(db), &mfa.KVTicketStore{KV: kv, Prefix: "authkit:admin:"}, testCipher(t), mfa.StaticPolicy{EnforceAlways: true}, kv, "authkit:admin:")
	ctx := context.Background()

	_, secret, err := svc.Setup(ctx, "admin", 2, "bob")
	if err != nil {
		t.Fatal(err)
	}
	enableCode, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Enable(ctx, "admin", 2, enableCode); err != nil {
		t.Fatal(err)
	}
	// Verify only trusts an enabled enrolment; use the next step's code, which
	// the +-1 step window accepts and Enable did not burn.
	code, err := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Verify(ctx, "admin", 2, code); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	if err := svc.Verify(ctx, "admin", 2, code); authkit.CodeOf(err) != authkit.CodeMFAInvalid {
		t.Fatalf("second verify should be rejected, got %v", err)
	}
}

func TestVerifyTicketBurnsAfterMaxFailures(t *testing.T) {
	kv := memstore.NewKV()
	db := memstore.NewStore()
	p := authkit.AdminPolicy().MFA
	p.TicketMaxFails = 3
	tickets := &mfa.KVTicketStore{KV: kv, Prefix: "authkit:admin:"}
	svc := mfa.New(p, mfa.NewMemTotp(db), mfa.NewMemRecovery(db), tickets, testCipher(t), mfa.StaticPolicy{EnforceAlways: true}, kv, "authkit:admin:")
	ctx := context.Background()

	_, secret, err := svc.Setup(ctx, "admin", 3, "carol")
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Enable(ctx, "admin", 3, code); err != nil {
		t.Fatal(err)
	}
	ticket, err := svc.IssueTicket(ctx, "admin", 3)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_, _, err = svc.VerifyTicket(ctx, ticket, "000000")
		if authkit.CodeOf(err) != authkit.CodeMFAInvalid {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	if payload, _ := tickets.Get(ctx, ticket); payload != nil {
		t.Fatal("ticket should be burned after max failures")
	}
	_, _, err = svc.VerifyTicket(ctx, ticket, code)
	if authkit.CodeOf(err) != authkit.CodeMFAInvalid {
		t.Fatalf("burned ticket should stay invalid, got %v", err)
	}
}

func TestTicketConsumeIsAtomic(t *testing.T) {
	kv := memstore.NewKV()
	store := &mfa.KVTicketStore{KV: kv, Prefix: "authkit:admin:"}
	ctx := context.Background()
	ticket, err := store.Issue(ctx, "admin", 9, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := store.Consume(ctx, ticket)
			results <- err == nil && p != nil
		}()
	}
	wg.Wait()
	close(results)
	var wins int
	for ok := range results {
		if ok {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("wins=%d", wins)
	}
}

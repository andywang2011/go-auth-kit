package mfa_test

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/mfa"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

func setupMember(t *testing.T, p authkit.MFAPolicy, kv authkit.KV) *mfa.Service {
	t.Helper()
	db := memstore.NewStore()
	svc := mfa.New(p, mfa.NewMemTotp(db), mfa.NewMemRecovery(db), nil, testCipher(t), mfa.StaticPolicy{}, kv, "authkit:member:")
	if _, _, err := svc.Setup(context.Background(), "member", 7, "victim"); err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestVerifyParallelGuessesCappedAtMaxAttempts(t *testing.T) {
	svc := setupMember(t, authkit.MemberPolicy().MFA, memstore.NewKV())
	ctx := context.Background()
	const n = 300
	var start, wg sync.WaitGroup
	start.Add(1)
	var evaluated atomic.Int64
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			start.Wait()
			if authkit.CodeOf(svc.Verify(ctx, "member", 7, strconv.Itoa(100000+i))) == authkit.CodeMFAInvalid {
				evaluated.Add(1)
			}
		}(i)
	}
	start.Done()
	wg.Wait()
	if got := evaluated.Load(); got > 10 {
		t.Fatalf("%d of %d parallel wrong codes were evaluated; limit is 10", got, n)
	}
}

func TestVerifyMaxAttemptsFromPolicy(t *testing.T) {
	p := authkit.MemberPolicy().MFA
	p.MaxAttempts = 3
	svc := setupMember(t, p, memstore.NewKV())
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if code := authkit.CodeOf(svc.Verify(ctx, "member", 7, "000000")); code != authkit.CodeMFAInvalid {
			t.Fatalf("attempt %d: code=%v want MFAInvalid", i+1, code)
		}
	}
	if code := authkit.CodeOf(svc.Verify(ctx, "member", 7, "000000")); code != authkit.CodeAccountLocked {
		t.Fatalf("4th attempt: code=%v want AccountLocked", code)
	}
}

func TestVerifyWrongCodeWithoutKVIsBusy(t *testing.T) {
	svc := setupMember(t, authkit.MemberPolicy().MFA, nil)
	if code := authkit.CodeOf(svc.Verify(context.Background(), "member", 7, "000000")); code != authkit.CodeBusy {
		t.Fatalf("code=%v want Busy (brute-force counter unavailable)", code)
	}
}

// Command login wires the pieces of a password login the way an application
// must: lockout gating before the password is checked, a constant-time dummy
// verify for an unknown account, and a JWT issued only after both succeed.
//
// The order of those steps is the security property, and it spans four
// packages, which is why it is an example rather than a README snippet. The KV
// store is memstore, so nothing external is needed:
//
//	go run ./login
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"time"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/lockout"
	"github.com/andywang2011/go-auth-kit/password"
	"github.com/andywang2011/go-auth-kit/store/memstore"
	"github.com/andywang2011/go-auth-kit/token"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

type app struct {
	pw     *password.Service
	lock   *lockout.Service
	tokens token.Client
	// users stands in for the account table.
	users map[string]string
}

func run() error {
	ctx := context.Background()
	policy := authkit.MemberPolicy()

	// Lower MaxFails so the example locks out within a few lines.
	policy.Lockout.MaxFails = 3

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	tokens, err := token.NewClient(token.Config{
		Algorithm:  token.HS256,
		Secret:     base64.StdEncoding.EncodeToString(secret),
		Issuer:     "example-app",
		Audience:   "example-clients",
		IncludeJTI: true,
	})
	if err != nil {
		return fmt.Errorf("token client: %w", err)
	}

	pwSvc := password.New(policy.Password, authkit.SystemClock{})
	hash, err := pwSvc.Hash(ctx, "correct horse battery staple")
	if err != nil {
		return fmt.Errorf("hash: %w", err)
	}

	a := &app{
		pw:     pwSvc,
		lock:   lockout.New(memstore.NewKV(), policy.Lockout, policy.Captcha),
		tokens: tokens,
		users:  map[string]string{"alice@example.com": hash},
	}

	fmt.Println("correct password:")
	tok, err := a.login(ctx, "alice@example.com", "correct horse battery staple")
	if err != nil {
		return err
	}
	fmt.Printf("  issued a token (%d bytes)\n", len(tok))

	claims, err := a.tokens.Parse(ctx, tok)
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	fmt.Printf("  parsed back: sub=%v iss=%v\n", claims["sub"], claims["iss"])

	fmt.Println("\nwrong password, repeatedly:")
	for i := 1; i <= 4; i++ {
		_, err := a.login(ctx, "alice@example.com", "wrong")
		fmt.Printf("  attempt %d: %v\n", i, err)
	}

	fmt.Println("\nthe correct password is now refused too, because the account is locked:")
	_, err = a.login(ctx, "alice@example.com", "correct horse battery staple")
	fmt.Printf("  %v\n", err)

	fmt.Println("\nan unknown account takes the same work and gives the same answer,")
	fmt.Println("so the response cannot be used to enumerate accounts:")
	_, err = a.login(ctx, "nobody@example.com", "whatever")
	fmt.Printf("  %v\n", err)

	return nil
}

var errBadCredentials = errors.New("invalid email or password")

// login is the whole flow. Each step is ordered deliberately.
func (a *app) login(ctx context.Context, email, pw string) (string, error) {
	const scope = "login"

	// 1. Lockout is consulted BEFORE the password is evaluated, so a locked
	//    account costs an attacker nothing to discover and gains them nothing.
	locked, err := a.lock.IsLocked(ctx, scope, email)
	if err != nil {
		// MemberPolicy degrades to captcha_only: not locked, but the caller
		// must demand a captcha before looking at credentials.
		return "", fmt.Errorf("lockout unavailable, require a captcha: %w", err)
	}
	if locked {
		return "", errors.New("account temporarily locked, try again later")
	}

	// 2. An unknown account still runs a hash comparison. Returning early
	//    would make a missing account measurably faster to probe.
	stored, ok := a.users[email]
	if !ok {
		_ = a.pw.DummyVerify(ctx, pw)
		return "", errBadCredentials
	}

	vr, err := a.pw.Verify(ctx, pw, stored)
	if err != nil || !vr.OK {
		// 3. Only a real failure is recorded, and the same error goes back
		//    whatever the reason.
		if rerr := a.lock.RecordFailure(ctx, scope, email, "203.0.113.7"); rerr != nil {
			log.Printf("recording the failure failed: %v", rerr)
		}
		return "", errBadCredentials
	}

	// 4. Success clears the counter, so a user who eventually remembers their
	//    password does not stay one typo away from a lockout.
	if err := a.lock.Clear(ctx, scope, email, "203.0.113.7"); err != nil {
		log.Printf("clearing the lockout counter failed: %v", err)
	}

	return a.tokens.Sign(ctx, token.Claims{"sub": email}, 15*time.Minute)
}

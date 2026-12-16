package token_test

import (
	"context"
	"fmt"
	"time"

	"github.com/andywang2011/go-auth-kit/token"
)

func ExampleNewClient() {
	client, err := token.NewClient(token.Config{
		Secret: "example-secret-at-least-32-bytes!!",
	})
	if err != nil {
		fmt.Println("config error")
		return
	}

	tok, err := client.Sign(context.Background(), token.Claims{"sub": "user-1"}, time.Hour)
	if err != nil {
		fmt.Println("sign error")
		return
	}

	claims, err := client.Parse(context.Background(), tok)
	if err != nil {
		fmt.Println("parse error")
		return
	}
	fmt.Println(claims.Subject() != "")
	// Output: true
}

// Rotating the signing key without logging everyone out: sign with the new
// key, but keep the old one in VerifyKeys so tokens already in circulation
// still parse until they expire. Both keys need a KeyID, because the "kid"
// header is what selects them.
func ExampleConfig_rotation() {
	ctx := context.Background()

	const oldSecret = "old-secret-at-least-32-bytes!!!!!"
	const newSecret = "new-secret-at-least-32-bytes!!!!!"

	// Before the rotation: signing with the old key, which has a kid.
	before, err := token.NewClient(token.Config{
		Secret: oldSecret,
		KeyID:  "2026-11",
	})
	if err != nil {
		panic(err)
	}
	issuedEarlier, err := before.Sign(ctx, token.Claims{"sub": "user-1"}, time.Hour)
	if err != nil {
		panic(err)
	}

	// After the rotation: the new key signs, the old key only verifies.
	after, err := token.NewClient(token.Config{
		Secret:     newSecret,
		KeyID:      "2026-12",
		VerifyKeys: []token.VerifyKey{{ID: "2026-11", Secret: oldSecret}},
	})
	if err != nil {
		panic(err)
	}

	// A token issued before the rotation still works.
	claims, err := after.Parse(ctx, issuedEarlier)
	if err != nil {
		panic(err)
	}
	fmt.Println("old token still valid, sub:", claims.Subject())

	// New tokens are signed with the new key.
	fresh, err := after.Sign(ctx, token.Claims{"sub": "user-2"}, time.Hour)
	if err != nil {
		panic(err)
	}
	claims, err = after.Parse(ctx, fresh)
	if err != nil {
		panic(err)
	}
	fmt.Println("new token valid, sub:", claims.Subject())

	// Once the old key is dropped from VerifyKeys, tokens bearing its kid are
	// refused rather than silently accepted under the new key.
	final, err := token.NewClient(token.Config{Secret: newSecret, KeyID: "2026-12"})
	if err != nil {
		panic(err)
	}
	_, err = final.Parse(ctx, issuedEarlier)
	fmt.Println("after dropping the old key, the old token is refused:", err != nil)

	// Output:
	// old token still valid, sub: user-1
	// new token valid, sub: user-2
	// after dropping the old key, the old token is refused: true
}

// A revocation store makes logout real: without one a signed token stays valid
// until it expires, because nothing is checked server-side. Configuring a store
// also forces a "jti" onto every token, since that is what gets revoked.
func ExampleMemoryRevocationStore() {
	ctx := context.Background()

	client, err := token.NewClient(token.Config{
		Secret:          "example-secret-at-least-32-bytes!",
		RevocationStore: token.NewMemoryRevocationStore(),
	})
	if err != nil {
		panic(err)
	}

	tok, err := client.Sign(ctx, token.Claims{"sub": "user-1"}, time.Hour)
	if err != nil {
		panic(err)
	}

	_, err = client.Parse(ctx, tok)
	fmt.Println("before logout:", err == nil)

	if err := client.Revoke(ctx, tok, time.Hour); err != nil {
		panic(err)
	}

	_, err = client.Parse(ctx, tok)
	fmt.Println("after logout:", err == nil)

	// Output:
	// before logout: true
	// after logout: false
}

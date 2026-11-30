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

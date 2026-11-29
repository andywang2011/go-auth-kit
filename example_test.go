package authkit_test

import (
	"fmt"

	authkit "github.com/andywang2011/go-auth-kit"
	"github.com/andywang2011/go-auth-kit/store/memstore"
)

func Example() {
	kv := memstore.NewKV()
	kit, err := authkit.New(authkit.Deps{KV: kv}, authkit.MemberPolicy())
	if err != nil {
		panic(err)
	}
	fmt.Println(kit.Policy.Subject)
	// Output: member
}

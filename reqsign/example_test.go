package reqsign_test

import (
	"fmt"

	"github.com/andywang2011/go-auth-kit/reqsign"
)

// CanonicalV2 is the exact byte sequence both ends sign. A client in another
// language has to reproduce it precisely, so this is the specification: the
// version marker, method, path, normalised query, timestamp, nonce, app key,
// bearer token (empty here) and a hex SHA-256 of the body, one per line.
func ExampleCanonicalV2() {
	req := reqsign.Request{
		Method:    "POST",
		Path:      "/v1/orders",
		RawQuery:  "page=2&filter=open", // normalised, so order does not matter
		Body:      []byte(`{"sku":"A-1"}`),
		AppKey:    "app-123",
		Timestamp: "1700000000",
		Nonce:     "n-0001",
		SignVer:   "2",
	}

	fmt.Println(reqsign.CanonicalV2(req))

	// The query is sorted, so a client that sends the pairs the other way
	// round still signs the same string.
	reordered := req
	reordered.RawQuery = "filter=open&page=2"
	fmt.Println("order-independent:", reqsign.CanonicalV2(req) == reqsign.CanonicalV2(reordered))

	// Output:
	// v2
	// POST
	// /v1/orders
	// filter=open&page=2
	// 1700000000
	// n-0001
	// app-123
	//
	// 8589efab68c9a803899596e022c3f653bd430afca6d73bcc82051c623aab242f
	// order-independent: true
}

// SignV2 is HMAC-SHA256 over the canonical string. Any change to the request,
// including the body, invalidates it.
func ExampleSignV2() {
	req := reqsign.Request{
		Method:    "POST",
		Path:      "/v1/orders",
		Body:      []byte(`{"sku":"A-1"}`),
		AppKey:    "app-123",
		Timestamp: "1700000000",
		Nonce:     "n-0001",
		SignVer:   "2",
	}

	sig := reqsign.SignV2("app-secret", req)
	fmt.Println("signature:", sig)

	// A tampered body produces a different signature, so the server rejects it.
	tampered := req
	tampered.Body = []byte(`{"sku":"A-2"}`)
	fmt.Println("body change detected:", reqsign.SignV2("app-secret", tampered) != sig)

	// So does the wrong secret.
	fmt.Println("wrong secret detected:", reqsign.SignV2("not-the-secret", req) != sig)

	// Output:
	// signature: f213df3fddb313ea50dffb3dab32ede4ba716542b55f51cae445ed0db2d2d001
	// body change detected: true
	// wrong secret detected: true
}

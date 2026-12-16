module github.com/andywang2011/go-auth-kit/examples

go 1.27.5

require github.com/andywang2011/go-auth-kit v0.6.0

require (
	github.com/andywang2011/go-crypto v0.6.1 // indirect
	github.com/boombuler/barcode v1.1.1 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/pquerna/otp v1.5.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// Build the examples against the library in this checkout. Delete this line
// when copying an example into your own project.
replace github.com/andywang2011/go-auth-kit => ../

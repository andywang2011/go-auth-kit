// Package token signs and verifies JWTs with injectable Config (no viper).
//
// Design constraints:
//   - Callers inject Config; the library does not read environment variables or config files.
//   - NewClient returns Client for mocks; ConfigDefault() supplies an empty Config.
//   - The public API never exposes *jwt.Token; Parse returns Claims (a map).
//   - Supported algorithms: HS256 (default), RS256, ES256 via golang-jwt/v5.
//   - Optional jti issuance and RevocationStore for denylist checks.
//
// Prefer this package over the deprecated github.com/andywang2011/go-jwt module.
package token

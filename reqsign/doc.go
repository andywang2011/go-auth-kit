// Package reqsign verifies signed API requests from any client: apps,
// mini-programs, partner or internal services.
//
// v2 signs an HMAC-SHA256 over method, path, sorted query, timestamp, nonce,
// app key, token and the body digest. Verify checks the app key, a timestamp
// window, the signature (several secrets per app key allow rotation), and only
// then claims the nonce in the KV store, so a replay is refused and unsigned
// requests write nothing. Legacy v1 is off by default and refused outside
// development by ValidateConfig. The zero Config verifies; turning
// verification off needs Disabled. It authenticates the calling client, not
// the end user: pair it with session or token.
package reqsign

// Package federated holds the one-time server-side state of third-party login
// (OAuth 2.0 / OIDC / SSO): the state kept between the redirect and the
// callback (StatePayload, KVStateStore), and the bind ticket used when a
// federated login must be confirmed before an identity is linked
// (BindTicket, KVBindTicketStore).
//
// Each value is taken at most once (atomic GetDel), and only well-formed
// values ever become KV keys. Talking to identity providers is go-oidc's job;
// deciding which account an identity belongs to is the application's.
package federated

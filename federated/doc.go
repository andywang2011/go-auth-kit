// Package federated orchestrates third-party login (state/PKCE, bind, provision).
// It depends on go-oidc/provider for IdP protocol details.
//
// # Two things the caller owns
//
// Email matching needs Profile.EmailVerified. An existing account is offered for
// binding only when the provider says the email is verified; an unverified email
// is not written to a new account. In go-oidc/provider: generic OIDC (including
// Google and Microsoft) passes the email_verified claim through, Apple does too
// but forces false for private relay addresses, GitHub takes it from the emails
// API, Facebook is always false, and WeChat, WeCom, Weibo, X and the mini
// programs return no email.
//
// TxRunner is optional (Service.WithTx). Without it, creating an account and
// linking the identity are separate writes; pass one if your stores can share a
// transaction.
package federated

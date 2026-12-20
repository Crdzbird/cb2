// Package cb2oauth uses cb2 tokens where OAuth and JWT are in play.
//
// There are three ways, and each works without the others. Exchange swaps
// the JWT of a login provider for a cb2 token. AccessTokens with Introspect
// and KeyList lets your own login server issue cb2. HandOut swaps a cb2
// token for a JWT. docs/OAUTH.md in the repository says when to use which,
// and what is checked in which order.
//
// Everything here is safe for use by several goroutines.
package cb2oauth

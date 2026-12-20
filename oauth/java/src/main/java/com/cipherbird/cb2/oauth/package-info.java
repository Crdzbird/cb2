/**
 * cb2 with OAuth and JWT. Three ways that stand alone:
 * {@link com.cipherbird.cb2.oauth.Exchange} swaps the JWT of a login provider
 * for a cb2 token, {@link com.cipherbird.cb2.oauth.AccessTokens} with
 * {@link com.cipherbird.cb2.oauth.Introspection} lets your own login server
 * issue cb2, and {@link com.cipherbird.cb2.oauth.HandOut} swaps a cb2 token
 * for a JWT. docs/OAUTH.md says when to use which.
 */
package com.cipherbird.cb2.oauth;

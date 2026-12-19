# What the results mean

The rating of cipher suites follows the published rules of the [SSL Labs server test](https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide): forward secrecy with GCM or ChaCha20 is good. This is not its grade; do not name one.

Keys are those printed by the helper; `@client` follows where it applies to a named client. "Proxy" is whatever stands in front of the provider: reverse proxy, ingress, load balancer or CDN.

## Who can fix it

The helper recognises some products from the address (`INFO provider`). Rate by what the user can change:

- **Self-hosted** (Keycloak, Authentik, a library): the user owns TLS, headers, keys and the proxy. Every finding applies as written.
- **Managed by a vendor** (Entra ID, Okta, Auth0, Cognito, Google, ZITADEL Cloud): TLS versions, cipher suites, headers, metadata and key size are the vendor's. Report them as measurements and lower errors in these areas to **Note**; there is nothing to fix except to choose another vendor or put a custom domain in front, which then makes the user the owner of TLS for that domain. What stays rated in full: `client` findings (PKCE, redirect URIs, implicit flow, password grant), which the user sets in the tenant, and a custom domain's certificate.
- **Unknown**: ask.

## Discovery and metadata

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `discovery` | Info or Unknown | Where the document was found. If nothing was found: the issuer URL is wrong, or the provider has no discovery document, and nothing else is proven. |
| `issuer` | Warning | The issuer differs from the address checked. Clients must compare it exactly, or tokens fail validation. Normal if the provider has several names; otherwise check the public hostname setting and the proxy headers. A trailing slash counts (Auth0 uses one). |
| `issuer-over-http`, `endpoint-over-http` | Error | The provider believes it is reached over HTTP. Usually the proxy does not send `X-Forwarded-Proto`, or the public URL setting has no `https://`. |
| `endpoint-other-host` | Note | Metadata names another host. Normal for vendors (Cognito's token endpoint has its own domain). An error in the setup if the name is internal, since clients cannot reach it. |
| `metadata-incomplete` | Warning | `authorization_endpoint`, `token_endpoint` or `jwks_uri` is missing. Clients that rely on discovery fail. |
| `pkce-s256-missing` | Warning | PKCE is advertised, but not with `S256`. Offer `S256`. |
| `pkce-not-advertised` | Note | `code_challenge_methods_supported` is missing. Many providers support PKCE and do not say so. Use `--client` to test. |
| `pkce-plain-advertised`, `implicit-advertised`, `password-grant-advertised`, `alg-none-advertised`, `alg-hmac-advertised` | Note | The metadata shows what the software can do, not what is configured. Keycloak lists `implicit`, `password`, `plain` and `none` for every realm. A finding only if a client uses it: test with `--client`, or look at the client list. Tell the application never to accept `alg: none`. |
| `registration-endpoint` | Note | Dynamic client registration is offered. Without an initial access token it lets anyone create clients. A test would create a client, so the helper does not do it: ask the owner. |
| `hsts-missing` | Warning | Set `Strict-Transport-Security` in the provider or the proxy. |
| `nosniff-missing`, `version-revealed` | Note | A version is a hint for attackers, not a hole. |
| `host-header-trusted` | Error | The provider builds addresses from a header that any visitor can set (`X-Forwarded-Host`, `Forwarded`, `Host`). An attacker can have password reset links, redirects or metadata point to their site. Fix the public URL of the provider, and let the proxy **replace** `X-Forwarded-*` and `Forwarded`, not pass them on. |

## Keys

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `jwks-private-key` | Error | The key set contains `d`, `p`, `q`, `dp`, `dq`, `qi` or a symmetric key. Anyone can forge tokens. Treat the key as stolen: replace it, then find out how it got into the key set. The report shows only the `kid`, never key material. |
| `weak-rsa-key` | Error | RSA below 2048 bit. Use 2048 bit or more, or an elliptic curve (ES256, EdDSA). |
| `jwks-no-kid` | Note | Several keys and some without `kid`: clients cannot choose the key and try all of them. |
| `jwks-duplicate-kid` | Warning | Two keys with one `kid`: clients may pick the wrong key and fail to validate. |
| `signing-keys`, `jwks-cache` | Info | Compare with the policy. A `Cache-Control` of `no-store` or a very long `max-age` is a problem for key rotation. |

## Token endpoint and introspection

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `cors-token-endpoint` | Warning, Error with credentials | The token endpoint allows `*` or an unknown origin. It then lets any website call it from a browser. Allow only the origins of registered clients. The helper sends a made-up grant type from a made-up origin, so the answer may differ from that for a real client. |
| `introspection-open` | Warning | Answers without client authentication, so anyone can test whether a token is valid. Require client authentication. |

Both use a request that issues nothing and names no client.

## TLS and HTTP

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `certificate-untrusted` | Error | `CERT_HAS_EXPIRED`: renew. `ERR_TLS_CERT_ALTNAME_INVALID`: wrong name. `UNABLE_TO_VERIFY_LEAF_SIGNATURE`: usually the intermediate certificate is missing; browsers may hide this, while other clients fail. With a private CA that all clients know, not a finding: repeat with `NODE_EXTRA_CA_CERTS`. |
| `certificate-expires-soon` | Warning below 14 days, Note below 30 | Check whether renewal is automatic. For certificates valid only a few days, this is normal. |
| `tls-old-version` | Error | Allow only the versions of the policy. |
| `tls-broken-cipher` | Error | Remove the suites named: they encrypt weakly or not at all, or do not prove who the server is. |
| `tls-no-forward-secrecy` | Warning | Allow only the suites of the policy. |
| `tls-cbc-cipher` | Warning if the policy does not allow them (default), otherwise Note | The SSL Labs server test marks them as weak, without lowering the grade. Only clients from before about 2014 need them. Report together with `tls-no-forward-secrecy` as one finding if both are there. |
| `tls-weak-dh` | Warning, below 1024 bits Error | Use parameters of 2048 bits or more, or drop the DHE suites: clients that know ECDHE do not need them. |
| `tls13-missing` | Note | Error only if the policy requires 1.3. |
| `http-plain` | Error | The provider answers on port 80 without encryption. Redirect to HTTPS, or close the port. |
| `http-redirect` | Warning | The redirect does not lead to HTTPS at once. |

## Client

Only with `--client` and `--redirect-uri`. The helper starts logins and looks at the reaction; it never finishes one. Providers show errors in different ways, so the helper trusts only an error in a redirect, an HTTP error status or a clear error text. Anything else is `UNKNOWN`: say so, do not guess. The helper does not know whether a client is public. Ask, or look at the application.

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `pkce-not-required@client` | Error for a public client, otherwise Warning | Require PKCE for the client in the provider's settings. Locks out apps that do not send PKCE. |
| `pkce-plain@client` | Error | Allow only the method `S256`. |
| `implicit-flow@client` | Error | Turn the implicit flow off for the client. |
| `redirect-path-wildcard@client` | Error for a public client, otherwise Warning | Another path of the redirect URI is accepted. Register exact addresses. Native apps: only the port of a loopback address may vary. |
| `redirect-any-host@client` | Error | Another host is accepted. Codes can be sent to any site. Fix at once. |
| `password-grant@client` | Info | Accepted: compare with `oauth.allowedGrants`. Turn the grant off for the client. |
| `par@client` | Ok | Only pushed authorization requests work, so the other checks were skipped. Not a problem. |
| `client@client` | Unknown | A normal request was not accepted: wrong client ID or redirect URI, a client that is off, or a provider that answers every request alike. |

## Policy entries

| Entry | Result to compare |
| --- | --- |
| `transport.minTlsVersion` | `tls-versions`: the lowest accepted version |
| `transport.allowedCipherSuites` | `cipher-suites-1.2`, `cipher-suites-1.3`: every suite that is not in the policy is a deviation. Name all of them. Suites the helper does not know are not listed. |
| `transport.hstsMinMaxAge` | `hsts`: `max-age` in seconds |
| `transport.allowWildcardCorsOrigin` | `cors-token-endpoint` only. The metadata and key set are public by design and may allow every origin. |
| `keys.allowedSigningAlgorithms`, `keys.minRsaBits` | `signing-keys`: the published keys. `id-token-algs` shows only what the software can do. |
| `keys.jwksCacheMaxAge` | `jwks-cache`: the time clients may keep the key set. Compare the `max-age`. |
| `oauth.allowedGrants` | `implicit-flow@client`, `password-grant@client` for the named client. `grant-types` is what the provider offers, not what a client may use. |
| `oauth.clientAuthMethods` | `client-auth-methods`: what the provider offers, not what a client uses. Say so. |
| `oauth.requirePushedAuthorizationRequests` | `par-required`, `par-endpoint`, `par@client` |
| `oauth.requireRpInitiatedLogout`, `requireBackchannelLogout`, `tokens.requireRevocationOnLogout` | `logout`: whether the provider offers them. Whether clients use them is not visible. |
| `tokens.senderConstrained` | `dpop`: whether the provider offers it. Whether tokens are bound is not visible. |
| Fixed rules: PKCE, no implicit flow, exact redirect URIs | Client checks |

List the other entries of the scope together as not verifiable from outside, in one line, with a pointer to what can show them: the provider's console or export, and `auth-code-review` for the application. Do not derive them from the metadata.

## Normal, no finding

- The metadata lists algorithms and flows that no client may use (see above). It shows what the software can do.
- Metadata and the key set allow every CORS origin. Browser applications need this.
- Many providers do not send HSTS for their discovery document, but do for the login page: confirm with the browser before rating it Warning for a vendor.
- The version is not shown. Ask for it, then compare with the vendor's list of security advisories.

## Limits

- One address of the name is checked. IPv6, other regions and servers behind a CDN can differ: compare with the DNS records, and repeat where rules are kept separately.
- The login page is not read. Cookies, scripts and headers there need a login flow that the helper does not start. Look at it in a browser, or use the review skill of the product (for Keycloak, `auth-keycloak-external-check`).
- Brute force protection, password rules, second factors and lifetimes are not visible, and testing them would be an attack.
- Admin pages and management ports of a product are not checked, because their paths depend on the product.

## Without the helper

With any HTTP client, without following redirects (`curl -i` also exists on Windows, as `curl.exe`):

1. `<issuer>/.well-known/openid-configuration`: issuer, endpoints, `code_challenge_methods_supported`, HSTS. Again with the header `X-Forwarded-Host: probe.invalid`: nothing may change. Use `?probe=<random>` so that no cache stores the answer.
2. The `jwks_uri` from the metadata: look for `d`, `p`, `q` or `"kty":"oct"`, and measure the modulus `n` of RSA keys (2048 bit are 342 base64url characters).
3. `http://` with the same host: must redirect to `https://` or refuse.
4. A browser shows the certificate and the TLS version in use. Whether old versions are accepted stays not verifiable.

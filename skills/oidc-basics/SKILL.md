---
name: oidc-basics
description: Core OpenID Connect concepts and safe defaults for implementing or reviewing login flows. Use when adding OIDC login, choosing between authorization code and other flows, validating ID tokens, or debugging redirect, nonce, state or issuer errors.
---

# OIDC basics

Example skill showing the layout of this collection. Replace or extend it with real content.

## Defaults

- Use the **authorization code flow with PKCE** for browser, mobile and server apps. Do not use the implicit flow.
- Always send and verify `state` (CSRF) and `nonce` (ID token replay).
- Discover endpoints from `<issuer>/.well-known/openid-configuration`; do not hard-code them.

## Validating an ID token

1. Verify the signature against the provider's JWKS (match `kid`; allow only expected algorithms, never `none`).
2. `iss` equals the configured issuer exactly.
3. `aud` contains your client ID.
4. `exp` is in the future and `iat` is plausible (allow small clock skew).
5. `nonce` equals the value sent in the authorization request.

## Common failures

| Symptom | Likely cause |
| --- | --- |
| `redirect_uri_mismatch` | Registered URI differs from the request (scheme, port, trailing slash). |
| `invalid_grant` on token call | Code reused or expired, or PKCE `code_verifier` mismatch. |
| Issuer mismatch | Trailing slash or wrong tenant/realm in the issuer URL. |

Put longer material (provider-specific notes, examples) in a `references/` folder next to this file.

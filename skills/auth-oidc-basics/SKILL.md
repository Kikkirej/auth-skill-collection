---
name: auth-oidc-basics
description: Core OpenID Connect concepts and safe defaults for implementing or reviewing login flows. Use when adding OIDC login, choosing between authorization code and other flows, validating ID tokens, or debugging redirect, nonce, state or issuer errors.
metadata:
  version: 2.0.1
---

# OIDC basics

Example skill showing the layout of this collection. Replace or extend it with real content.

## Policy

Policy scope: client

Before giving advice or changing code, resolve the policy as described in [auth-policy](../auth-policy/SKILL.md#using-the-policy-from-another-skill) and read, check and report only the entries in this scope. Its values override numbers in this skill. If `auth-policy` is not installed, say so and use the defaults below.

## Defaults

- Use the **authorization code flow with PKCE** for browser, mobile and server apps. Do not use the implicit flow.
- Always send and verify `state` (CSRF) and `nonce` (ID token replay).
- Discover endpoints from `<issuer>/.well-known/openid-configuration`; do not hard-code them.

## Validating an ID token

1. Verify the signature against the provider's JWKS (match `kid`; allow only `keys.allowedSigningAlgorithms` from the policy, never `none`).
2. `iss` equals the configured issuer exactly.
3. `aud` contains your client ID.
4. `exp` is in the future and `iat` is plausible (allow at most `tokens.maxClockSkew`).
5. `nonce` equals the value sent in the authorization request.

## Common failures

For anything beyond this table, use [auth-login-debug](../auth-login-debug/SKILL.md) if it is installed.

| Symptom | Likely cause |
| --- | --- |
| `redirect_uri_mismatch` | Registered URI differs from the request (scheme, port, trailing slash). |
| `invalid_grant` on token call | Code reused or expired, or PKCE `code_verifier` mismatch. |
| Issuer mismatch | Trailing slash or wrong tenant/realm in the issuer URL. |

Put longer material (provider-specific notes, examples) in a `references/` folder next to this file.

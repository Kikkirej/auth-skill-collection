# Checks

Language-neutral antipatterns and configuration checks. E = error, W = warning, N = note: starting points, to be judged in context. Translate each check to the framework in use with its documentation; the examples are only hints.

## Versions and setup

- E: A known CVE affects an auth-relevant framework or library in the version in use. This applies even if the app does not use the affected feature: that can change with the next commit. Put all CVEs of one product in one finding, and state for each one its severity, the fixed version and whether the feature is in use.
- W: The version no longer gets security fixes, with no known CVE.
- N: A newer stable version exists, with no known CVE.

In all three cases, recommend the newest stable release. If that is a new major or minor version, also name the newest patch release of the line in use as a quick first step, provided it fixes all known CVEs. Never recommend milestones, release candidates or snapshots.

- W: Deprecated or removed security API that holds back updates.
- E: Security switched off by profile, flag, environment variable or build condition in a way that can reach production, such as a permissive mode for every environment except `prod`.
- E: Debug or development authentication (fixed test user, "login as" endpoint, bypass header) that is not removed from production builds.

## Coverage and entry points

- E: An entry point that is reachable without authentication but handles non-public data or state. This includes admin, management, metrics, debug, API docs and health endpoints that show details.
- E: Authentication enforced per route by hand, with routes that were forgotten. Prefer deny by default: W if new routes are public until someone adds a rule.
- E: A rule that does not match all variants of an endpoint: trailing slash, different case, other HTTP method, encoded characters, path parameters, a prefix or context path, versioned API paths.
- E: A broad rule placed before a narrower one so that the narrower one never applies, or a middleware registered after the handler it should protect.
- E: Authentication or authorization that is skipped by comparing strings in the URL (`contains("/public")`), or by a header, parameter or cookie the client can set.
- W: The same endpoint offered under two paths, protected on only one.
- E: A second interface (WebSocket, GraphQL, gRPC, queue consumer, batch job, internal port) that skips the checks of the HTTP API.

## Authorization

- E: Missing check on the object: the handler loads a record by an ID from the request and never checks that the caller may use it (insecure direct object reference). Includes tenant checks.
- E: Role, identity, tenant or price taken from the request body, a header or a token claim that the client can influence, instead of from the validated session or token.
- E: Mass assignment: the request is bound to a model that has fields such as `role`, `isAdmin`, `ownerId` or `tenantId`.
- E: Authorization annotation, decorator or policy that has no effect: needs a switch that is off, is never registered, sits on a code path that bypasses the framework (private method, direct call, subclass), or targets a name that does not match how roles are written.
- E: Authorization decided only in the frontend.
- W: Authorization logic copied into many handlers instead of one place. List the handlers that differ.
- W: Role names or scopes checked but never assigned, or assigned but never checked.
- W: Admin or support impersonation without audit trail or limit.
- E: User input used as part of a query, filter or policy expression in a way that changes who may see what.

## Authentication

- E: Token signature not verified, or `alg` taken from the token header. `alg: none` accepted.
- E: Missing check of `iss`, `aud`, `exp` or `nonce` where they apply; token of the wrong type (an ID token used as access token); clock skew above the policy.
- E: Keys fetched from a URL inside the token, or from an unpinned and unverified source.
- E: Own JWT or session code where a maintained library of the framework exists, with any of the errors above. W without a concrete error.
- E: Implicit or password grant, or PKCE missing or `plain`; redirect URI matched by prefix or pattern; `state` missing.
- W: Access token in browser storage, URL or logs, where the policy asks for another storage.
- W: Refresh token without rotation or reuse detection where the policy asks for them.
- E: A user matched across providers by email address that the provider has not verified.
- W: Self-made authentication scheme, such as an API key or shared secret in a header. Say who the callers are and why a standard mechanism does not fit.
- E: Secret compared with a normal equality check where timing can leak it.
- E: Service-to-service calls trusted by network position or an unauthenticated internal header.

## Sessions and cookies

- E: Session ID not renewed at login (fixation), or not invalidated at logout.
- W: Idle or absolute timeout longer than the policy, or none.
- E: Session cookie without `Secure`, or `HttpOnly`; W for `SameSite` missing or `None` without need.
- E: Cookie-based session with state-changing requests and no CSRF protection (token, same-site policy plus origin check). N if the API uses only bearer tokens in a header.
- E: CORS that allows any origin with credentials, reflects the `Origin` header, or allows `null`. W: very wide lists, or wildcard for subdomains.
- W: Security headers missing that the framework offers (content type options, framing, HSTS, referrer policy).
- W: Sessions survive a password or factor change, or the removal of a role.
- E: Open redirect after login or logout: the target URL comes from the request and is not restricted to known paths or hosts.

## Passwords and credentials

- E: Passwords stored in plain text, reversibly, or with a fast hash (MD5, SHA-1, SHA-2 without a work factor). Cost parameters below the policy are W.
- E: Passwords, tokens, API keys or private keys in the repository, container images, build output, CI logs or client-side code. Includes test data that works in production.
- E: Default or built-in credentials that can reach production.
- E: Passwords, tokens, reset links or full request bodies in logs.
- W: Password rules that conflict with the policy (maximum length too low, forced character classes or rotation where the policy forbids them, paste blocked).
- E: No limit on login attempts, or a limit that can be bypassed (per client-supplied header, only in the UI).
- W: Responses or timing reveal whether an account exists (login, reset, registration).
- E: Password reset or recovery that can be taken over: guessable or reusable token, no expiry, token in a response that other users can see, reset by security question alone.
- W: Second factor missing where the policy requires it, or one that can be skipped by calling another endpoint.
- E: Random values for tokens, session IDs or codes from a non-cryptographic generator.

## Cryptography and transport

- E: Certificate or host name checks disabled in a client (`verify=false`, trust-all manager).
- E: Unencrypted connection to another system with credentials or tokens, outside a closed local setup.
- W: Allowed algorithms, key sizes and key age that conflict with the policy.
- E: Signing or encryption key in the repository, or one key shared by all environments.
- W: Keys without a documented way to rotate them, or a key cache that never refreshes.

## Errors, logging and exposure

- W: Error responses that give stack traces, query text, framework or version details, or that show whether a user exists.
- W: Security events (login, failed login, logout, access denied, change of credentials, role change) not logged, or logged by code that is never called. Name the events of the policy entry `audit.events`.
- W: Log entries without user, time or outcome, or that can be changed by user input (log injection).
- E: Management, metrics, health-detail or debug endpoints reachable from outside without authentication.
- W: Version, build or environment details in public responses.
- W: API documentation or schema explorer public in production, when the API is not public.

## Dependencies and build

- W: A dependency that is not locked (floating versions), so that a build can change the auth code.
- W: Auth libraries that are abandoned, with no release for a long time and open security reports. Look up the project's status; do not guess.
- N: Auth tests missing: no test shows that an anonymous request, a request of the wrong role and a request for another user's object are refused.

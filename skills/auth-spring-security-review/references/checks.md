# Checks

Antipatterns and configuration checks. E = error, W = warning, N = note: starting points, to be judged in context.

## Versions and setup

- E: A known CVE affects the Spring Boot or Spring Security version in use. This applies even if the app does not use the affected feature: that can change with the next commit. Put all CVEs of one product in one finding, and state for each one its severity, the fixed version and whether the feature is in use.
- W: The version no longer gets security fixes, with no known CVE.
- N: A newer stable version exists, with no known CVE.

In all three cases, recommend the newest stable release. If that is a new major or minor version, also name the newest patch release of the line in use as a quick first step, provided it fixes all known CVEs. Never recommend milestones, release candidates or snapshots.

- W: Spring Security version overridden so that it no longer matches Spring Boot.
- W: Removed or deprecated API that holds back updates (`WebSecurityConfigurerAdapter`, `authorizeRequests`, `and()`, `AntPathRequestMatcher`).
- E: Security switched off by profile, property or `@ConditionalOn...` in a way that can reach production, such as a permissive chain for every profile except `prod`.
- E: Security auto-configuration excluded without a replacement.

## Filter chains and matchers

- E: Paths that no chain covers: every chain has a `securityMatcher` and there is no catch-all chain.
- E: A chain without authorization rules.
- E: A broad rule before a narrower one, so that the narrower one never applies. The same for chains, through `@Order`.
- E: `web.ignoring()` for anything but static resources. W for static resources: it also removes the security headers; `permitAll()` is recommended.
- E: Matchers that miss variants of an endpoint: `/admin` without `/admin/**`, a rule for one HTTP method only, a servlet path or context path that is not considered.
- W: `anyRequest().permitAll()` with a list of protected paths. New endpoints are public by default.
- W: `anyRequest().authenticated()` on an app whose provider lets anyone sign up, if the data is meant for a closed group.
- E: A filter that exempts paths by comparing strings (`getRequestURI().contains("/public")`).
- W: Loosened `StrictHttpFirewall` or `StrictServerWebExchangeFirewall`.

## Method security

- E: `@PreAuthorize` without `@EnableMethodSecurity` (servlet) or `@EnableReactiveMethodSecurity` (WebFlux). The annotation has no effect.
- E: `@Secured` without `securedEnabled = true`, or `@RolesAllowed` without `jsr250Enabled = true`.
- E: Annotations that the proxy cannot apply: calls within the same class, private methods, objects that are not Spring beans.
- W: `hasRole("ROLE_X")`, or `hasAuthority("X")` where authorities are named `ROLE_X`. Determine whether access is wrongly denied or another rule lets it through.
- E: A SpEL expression that uses a parameter from the client as proof of ownership, such as `#userId == #request.userId`.
- E: SpEL built from user input.

## Authorization logic

- E: An object is loaded by an ID from the request without checking that the caller may access it.
- E: Role, tenant or user ID taken from the request body, a header or a query parameter. A header set by a gateway is acceptable only if the app cannot be reached any other way.
- E: A request body bound to an entity, so that the caller can set fields such as `role` or `ownerId`.
- E: Access restricted only by hiding a button or link.
- W: Authorities stay in the session after a role is withdrawn.
- W: Spring Data REST exports repositories that nobody meant to publish.
- W: GraphQL or WebSocket messages without their own authorization. Protecting the HTTP endpoint alone treats all operations equally.

## OAuth2 and OIDC

- E: JWTs read without verification (`JWTParser.parse`, `SignedJWT.parse`, `JWT.decode`, manual Base64 decoding) and then trusted.
- E: A resource server that does not check the audience while the issuer also serves other applications. W if the issuer serves only this one.
- E: Issuer not validated. See the policy mapping for the cases.
- E: `setJwtValidator` with a custom validator that drops the default checks.
- E: ID tokens accepted as access tokens by an API.
- E: Validation that fails open: an exception is caught and the request continues as authenticated.
- W: Own JWT filter instead of `oauth2ResourceServer`. Check signature, algorithm, expiry, issuer, audience and error handling one by one; each gap is its own finding.
- E: Users matched or linked by email without checking `email_verified`. W: matched by email at all; `iss` and `sub` are stable.
- W: User key is `sub` alone while several providers are configured.
- E: Roles taken from a claim that users can edit themselves.
- E: An own `state`, `nonce` or authorization request repository that weakens the check.
- W: Access tokens passed on to other services without restricting the target, for example a filter on a shared `WebClient` that adds the token to every host.
- W: HTTP issuer, token or JWKS URLs outside local development.
- N: Access and refresh tokens kept in memory by the default `InMemoryOAuth2AuthorizedClientService`. They are lost on restart and not shared between instances.

## Sessions, CSRF and cookies

- E: CSRF protection disabled while the browser authenticates with a cookie, HTTP Basic or a client certificate. This stays an error with `SameSite=Lax` or `Strict`: the attribute does not stop requests from other subdomains of the same site, and `Lax` allows GET requests. Mention the attribute under "Effect". W only if no endpoint changes state.
- N: CSRF protection disabled in an API that accepts only bearer tokens in the `Authorization` header. Confirm that no other mechanism is active in that chain.
- E: State-changing GET endpoints. CSRF protection does not cover them.
- W: `CookieCsrfTokenRepository.withHttpOnlyFalse()` together with an XSS risk, or without a reason such as a single-page app.
- E: Session fixation protection set to `none()`.
- W: `STATELESS` combined with a login that relies on the session, or an own cookie that carries a token without `HttpOnly`, `Secure` and `SameSite`.
- W: `maximumSessions` without `HttpSessionEventPublisher`, with a principal that lacks `equals` and `hashCode`, or with several instances and no shared session registry.
- E: `rememberMe` with a hard-coded or guessable key.
- W: Logout by GET, or logout that leaves the session or the provider session alive.
- E: Redirect after login or logout to an address from the request without an allow list.

## CORS and headers

- E: Any origin allowed together with credentials: `allowedOriginPatterns("*")` plus `allowCredentials(true)`, or an origin that is reflected from the request.
- W: `*` as origin on an API with non-public data.
- W: CORS configured for Spring MVC but not in the security chain, so that preflight requests fail and someone is tempted to open the rules.
- W: Security headers disabled: `headers().disable()`, frame options, content type options.
- N: No Content Security Policy in an app that renders HTML.
- W: Wrong scheme or host behind a proxy (`server.forward-headers-strategy`), or forwarded headers trusted although clients can reach the app directly.

## Credentials and secrets

- E: `NoOpPasswordEncoder`, `{noop}`, MD5, SHA-1 or plain SHA-2 for passwords, or an own hash.
- E: `User.withDefaultPasswordEncoder()`, `spring.security.user.password` or in-memory users in production.
- E: Signing key, database password or other secret in the repository. The table below applies to these as well.
- E: Disabled certificate or host name verification in HTTP, LDAP or JWKS clients.
- E: Passwords, tokens or authorization headers in logs. W: `logging.level.org.springframework.security=TRACE` or `@EnableWebSecurity(debug = true)` in production.

## Client secret storage

Always check this if a client registration, token introspection or an authorization server uses a client secret. Trace each secret from the property (`registration.*.client-secret`, `opaquetoken.client-secret`, `ClientRegistration.clientSecret(...)`) back to where the value is stored, for every environment in the repository. Record the result in section 4 of the report, also if it is fine.

| Storage | Severity |
| --- | --- |
| Literal in code, `application*.yml`, Compose file, Helm values, CI file or image (`ENV`, `ARG`, copied file) | E. N if it is clearly for local development only and works nowhere else. |
| In the git history, although removed since | E until it is rotated. Deleting the line is not enough. |
| In frontend code, a mobile app or anything else delivered to users | E. Such a client is public: no secret, PKCE instead. |
| Kubernetes `Secret` manifest in the repository | E: Base64 is not encryption. Sealed or SOPS-encrypted manifests are fine if the key is not in the repository. |
| `${CLIENT_SECRET:default}` with a usable default | W: the app starts with a known secret if the variable is missing. |
| Encrypted in the configuration (`{cipher}`, Jasypt) | W if the key is stored next to it, otherwise fine |
| Own database table or file in plain text | E. W if encrypted, but with a key in the same place. |
| Environment variable | N: acceptable, but visible in process details, crash dumps and the actuator `env` endpoint. Find out what sets it; unknown means not verifiable. |
| Secret manager (Vault, cloud service) or mounted secret file through `spring.config.import` | Fine. Check that the credentials for the secret manager are not in the repository. |

Also check:

- W: The same secret for several environments or applications.
- W: No way to rotate the secret without a new build. The maximum age is the policy entry `oauth.clientSecretMaxAge`.
- N: `private_key_jwt` or mTLS would avoid a shared secret, if the provider supports it. For the private key, see the policy entry `keys.privateKeyStorage`.
- E: In an authorization server, `RegisteredClient.clientSecret` stored with `{noop}` or a fast hash for a secret that people chose. Use the `PasswordEncoder`.

## Stored credentials for other systems

Applications often let users or admins enter credentials for other systems: webhook tokens, broker or SMTP passwords, API keys of integrations. Search entities, tables and forms for names such as `credential`, `token`, `secret`, `password` and `apiKey`. These are not client secrets, but list them in the same table of the report.

- W: Stored in plain text in the database. E if people without database access can read them, for example through an API, an export or a log.
- W: The address can be changed while the stored credential is kept. Whoever may edit the entry can then send the credential to their own server. Require a new credential when the host, port or protocol changes. E if ordinary users may edit the entry.
- W: Returned to the browser after saving, also if the field is masked.
- W: Sent without encryption (`http://`, `SASL_PLAINTEXT`, SMTP without TLS), or encryption cannot be switched on.
- W: Webhook addresses in logs or error messages. Many contain the access key.
- N: Built into a configuration string without escaping, such as `sasl.jaas.config` or a JDBC URL. W if ordinary users can enter the value.

## Custom API keys and own authentication schemes

W: Any self-made authentication. Raise at least this warning for every such scheme, also if it is implemented well: the app has to solve expiry, rotation, revocation and auditing itself, and the auth policy does not cover it. Recommend OAuth2 client credentials with `oauth2ResourceServer`, or mTLS.

Look for:

- headers or parameters such as `X-API-Key`, `X-Auth-Token`, `apikey`, `token`, read with `getHeader`, `getParameter` or `@RequestHeader`
- own subclasses of `OncePerRequestFilter`, `GenericFilterBean`, `AbstractAuthenticationProcessingFilter`, `AbstractPreAuthenticatedProcessingFilter`, `WebFilter`, `HandlerInterceptor`, `AuthenticationProvider`, `AuthenticationConverter`
- comparisons with a configured key or token in controllers, aspects or gateway filters
- own HMAC request signatures, self-issued tokens, "magic" links, shared passwords between services
- tables or entities for keys or tokens

Checking the signature of incoming webhooks in the way the sender documents is not such a scheme, but the points below still apply to it.

Raise a separate finding for each of these:

- E: The key is in the repository, or stored in plain text. A long random key may be stored as a SHA-256 hash or HMAC; a key that people chose needs a password hash.
- E: The key is accepted in the URL, where it ends up in logs and browser history.
- E: A missing or empty key is accepted, for example because the configured value is empty as well.
- E: Key generated with `Random`, a timestamp or an ID instead of `SecureRandom` or with less than 128 bits of randomness.
- E: The check covers only some paths, or runs where the request can bypass it.
- W: Compared with `equals` instead of `MessageDigest.isEqual`.
- W: One key shared by all callers, so that nobody can tell them apart or block one of them.
- W: No expiry, rotation or revocation.
- W: Full access with every key instead of limited rights per key.
- W: Outside Spring Security, so that `SecurityContext`, authorization rules and audit events do not know the caller.
- W: No rate limit on failed attempts, and no log entry for them. E if the key itself is logged.
- W: Signed requests or own tokens without protection against replay.

## Exposed endpoints

- E: Actuator endpoints such as `env`, `heapdump`, `loggers`, `threaddump`, `shutdown` or `gateway` reachable without a suitable role. An own chain replaces Spring Boot's actuator protection, so check its rules.
- W: `management.endpoint.health.show-details: always` on a public health endpoint. It reveals components and versions.
- W: `management.endpoint.env.show-values` or `configprops.show-values` set to `always`.
- E: H2 console or development tools available in production.
- W: API documentation public although the API is not.
- W: Stack traces or exception messages in responses (`server.error.include-stacktrace`, `include-message`; `spring.web.error.*` in newer versions; own exception handlers).

## Custom filters and async code

- W: A filter that is a Spring bean (`@Component`) and also added to a chain. In servlet apps, Spring Boot registers it for all requests as well, so it also runs outside the chain. Use a disabled `FilterRegistrationBean`.
- E: A filter that sets an authenticated principal before it has checked the credentials.
- E: `SecurityContextHolder` filled by hand and not cleared, or a shared context object changed instead of creating a new one.
- W: `@Async`, own executors or reactive code that loses the security context. In WebFlux, `SecurityContextHolder` is empty; use `ReactiveSecurityContextHolder`.
- E: A `currentUser` helper that returns a default or admin user if there is no authentication.

## Outgoing calls

- W: A user's token passed to a service that is not its audience. Use token exchange or the app's own credentials.
- W: Calls with the app's own broad rights on behalf of a user, without checking first what that user may do.
- E: Target address taken from user input while credentials or tokens are sent along.
- W: Unencrypted connection, or no authentication, for calls that carry personal or security data.

## Audit logging

Missing events are a deviation from the policy entry `audit.events`. Also check:

- W: A listener waits for an event that is never published, so nothing is recorded although the code looks complete. The entry is not met for these events. Typical cases:
  - WebFlux: `@EventListener` for `AuthenticationSuccessEvent`, `LogoutSuccessEvent`, `AuthorizationDeniedEvent` or similar, or a Spring Boot `AuditEventRepository` that relies on them. It works only if the app publishes the events itself.
  - Servlet: a listener for `AbstractAuthenticationFailureEvent` as the only record of failed OAuth2/OIDC logins. It needs a failure handler on `oauth2Login`, or an `AuthenticationEventPublisher` that maps these exceptions; the latter misses failures before authentication starts, such as a wrong `state`.
- W: Events are published, but no listener stores them, or only `InMemoryAuditEventRepository` does in production.
- W: Log entries without user, time, action or outcome.
- W: User input written to the log without neutralising line breaks, so that entries can be forged.

## Environments

- E: A protection is switched off for development, and production uses the same profile, the default profile or an image with that configuration.
- W: The app starts with weak settings if no profile is set. The default should be the safe one.
- N: Production settings cannot be compared because they are not in the repository.

## Tests

- W: No test that checks that a protected endpoint rejects anonymous users and users with the wrong role.
- N: Tests that switch security off (`addFilters = false`, a permissive test chain) and so do not cover the real configuration.

# Configuration

Applies to servlet and WebFlux. The examples were tested with Spring Boot 4.2, 4.1 and 3.5.

## Dependencies

`spring-boot-starter-oauth2-client` for login, `spring-boot-starter-oauth2-resource-server` for APIs, and `spring-security-test` for tests. Let Spring Boot manage the versions. Spring Boot 4 has new names that start with `spring-boot-starter-security-`; follow what the project uses.

## Properties

```yaml
spring:
  security:
    oauth2:
      client:
        registration:
          oidc:
            client-id: ${OIDC_CLIENT_ID}
            client-secret: ${OIDC_CLIENT_SECRET}
            scope: openid,profile,email
        provider:
          oidc:
            issuer-uri: ${OIDC_ISSUER}
      resourceserver:
        jwt:
          issuer-uri: ${OIDC_ISSUER}
          audiences: ${API_AUDIENCE}
server:
  servlet:            # WebFlux: "reactive" instead of "servlet"
    session:
      timeout: 1h     # session.idleTimeout
      cookie:
        name: __Host-SESSION
        secure: true
        http-only: true
        same-site: lax
```

- **`issuer-uri` of the client**: always set it. With separate endpoint addresses instead, Spring does not check `iss` in the ID token and does not know the provider's logout address. The application reads the provider's metadata at startup, so the provider has to be reachable then.
- **`audiences` of the resource server**: always set it. Spring does not check `aud` in access tokens otherwise, and tokens for other applications of the same issuer are accepted.
- **Scope**: keep `openid`. Without it the login is plain OAuth2, without ID token and nonce. Request only what `privacy.allowedScopes` permits.
- **No default values** for secrets, issuer or audience (`${OIDC_CLIENT_SECRET:changeme}`), so that a missing value stops the start.
- **Cookie**: `__Host-` requires HTTPS, the path `/` and no domain. If the application runs under a context path, set the cookie path to `/`, or leave the prefix out and report it. If local development uses plain HTTP, override name and `secure` in a development profile only; production must be the default.
- **Spring Session** sets its own cookie. Check in the response that name and attributes arrive there.

## Behind a TLS proxy

The application sees HTTP and then creates wrong redirect addresses and sends no HSTS header. Set `server.forward-headers-strategy` (`framework`, or `native`) only if clients cannot reach the application directly and the proxy overwrites the `X-Forwarded-*` headers. Ask if you cannot tell.

## Client secret

Prefer `private_key_jwt` or mTLS if the provider supports it. Otherwise read the secret from a secret manager or a mounted file with `spring.config.import`; an environment variable is acceptable. A secret that was ever committed must be rotated at the provider; removing it from the file is not enough.

## PKCE

| Spring Security | Confidential clients |
| --- | --- |
| 7.x | On by default. Nothing to do. |
| 6.x | **Off.** Set an authorization request resolver with `OAuth2AuthorizationRequestCustomizers.withPkce()`, see the recipes. |

Check for `code_challenge_method=S256` in the redirect to the provider.

## Roles

| Source | What to do |
| --- | --- |
| Scopes in the access token | Nothing: they become `SCOPE_...` authorities |
| Another claim in the access token | `resourceserver.jwt.authorities-claim-name` and `authority-prefix: ROLE_` for a flat list, otherwise a `JwtAuthenticationConverter` bean |
| Claim in the ID token | `GrantedAuthoritiesMapper` bean, or an own OIDC user service. Use only claims that users cannot edit, and map known values only. |
| Application database | Look the role up on each request, see "Current roles" in the recipes |

**Role changes**: authorities are fixed at login and stay until the session ends. A withdrawn role therefore keeps working, and an administrator can use that time to take the role back. Compare with `authorization.maxPermissionStaleness`:

- Roles in the application's database: check the current value on each request. Use the same source in controllers, services and templates. `hasRole`, `@PreAuthorize("hasRole(...)")` and `sec:authorize` still see the value from the login.
- Roles from the identity provider: the application does not learn about a change. Offer the user a choice: end the session within the allowed time (users sign in again, often without noticing), back-channel logout if the provider sends it on role changes, or an accepted deviation.

**Users** are identified by `iss` and `sub`, never by email address. With several providers, `sub` alone is not unique.

## Passwords

Only if the application stores passwords itself. Suggest login through an identity provider first.

```java
@Bean
PasswordEncoder passwordEncoder() {
    // Salt 16 and hash 32 bytes; parallelism, memory and iterations from password.argon2id
    return new DelegatingPasswordEncoder("argon2", Map.of(
            "argon2", new Argon2PasswordEncoder(16, 32, 1, 19456, 2),
            "bcrypt", new BCryptPasswordEncoder()));
}
```

- `Argon2PasswordEncoder` needs `org.bouncycastle:bcprov-jdk18on`, which Spring Boot does not add. Look up the newest version.
- Existing hashes need their prefix, such as `{bcrypt}`. They are replaced at the next login if a `UserDetailsPasswordService` bean exists. Keep only encoders that stored hashes still use.
- Length and block list are checked where a password is set. Spring has `CompromisedPasswordChecker` with an implementation that asks Have I Been Pwned. It sends the first characters of a hash to that service, so ask before adding it.
- Spring does not limit failed logins. Implement `loginProtection.*` per account and per address, with a store shared by all instances. Login, registration and reset must answer the same way for known and unknown accounts.

## Other requirements

- **Revocation at logout** (`tokens.requireRevocationOnLogout`): matters if the application receives refresh tokens. Find out whether the provider revokes them when its session ends. If not, add a logout handler that calls the provider's revocation endpoint. Spring has none built in.
- **Object-level checks** (`authorization.requireObjectLevelChecks`): filter in the query (`findByIdAndOwnerId`) where possible. It cannot be forgotten by the next caller, and answers 404 for objects of others.
- **Actuator**: an own chain replaces Spring Boot's protection. Make only the health status public, without details.
- **Content Security Policy**: if the application renders HTML, suggest one, but introduce it as its own step, because it breaks inline scripts.
- **Not covered by the recipes**: pushed authorization requests, sender-constrained tokens, back-channel logout, MFA. If the policy requires one, use the reference documentation of the version in use and report what the provider has to support.

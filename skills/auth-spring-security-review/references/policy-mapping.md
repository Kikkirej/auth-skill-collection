# Policy entries in Spring

Where to look and what applies if nothing is set. Defaults are for Spring Security 6.5 and 7.x with Spring Boot 3.5 and 4.x unless noted. For other versions, check the reference documentation or the source of that version.

Entries that are not listed have no Spring setting: look for application code, or record them as not verifiable and name the system that decides them.

## Fixed rules

| Rule | In Spring |
| --- | --- |
| Signature | Checked by `NimbusJwtDecoder` and `NimbusReactiveJwtDecoder`. Look for other decoders and for parsing without verification. |
| `iss`, ID token | `OidcIdTokenValidator` compares the issuer **only if the client registration has an issuer**. With explicit `authorization-uri`, `token-uri` and `jwk-set-uri` but no `issuer-uri`, it is not checked. |
| `iss`, access token | Checked if `issuer-uri` is set. With only `jwk-set-uri`, or a decoder built with `withJwkSetUri(...)` and no validator, it is not checked. |
| `aud`, ID token | Checked against the client ID. |
| `aud`, access token | **Not checked by default.** Needs `spring.security.oauth2.resourceserver.jwt.audiences` or an own validator. |
| `exp` | Checked by default. `setJwtValidator(...)` replaces the defaults, so a custom validator must include them (`JwtValidators.createDefaultWithIssuer` or `createDefaultWithValidators`). |
| `nonce` | Sent and checked for OIDC login (scope `openid`). Without `openid` the login is plain OAuth2 and has no ID token. |
| Opaque tokens | The introspection response decides. Check that the issuer and audience are validated there or in a custom introspector. |
| PKCE | Public clients (`client-authentication-method: none`): always. Confidential clients: on by default since Spring Security 7.0. In 6.x it is off unless switched on with `ClientSettings.requireProofKey(true)` (6.5) or `OAuth2AuthorizationRequestCustomizers.withPkce()`. |
| Exact redirect URIs | Registered at the identity provider. In an authorization server: `RegisteredClient.redirectUris` and any custom validator. |
| Slow password hash | See `password.hashAlgorithms`. |
| No secrets in logs | Log statements, `toString()` of records and DTOs, request logging, `TRACE` or `DEBUG` for `org.springframework.security` or web clients. |

## Client and session

| Policy entry | Where | Default |
| --- | --- | --- |
| `oauth.allowedGrants` | `registration.*.authorization-grant-type`, `OAuth2AuthorizedClientProviderBuilder` | Password grant was removed in 7.0 |
| `oauth.clientAuthMethods` | `registration.*.client-authentication-method` | `client_secret_basic` |
| `oauth.clientSecretMaxAge` | Secret store or identity provider | Not verifiable from code. For where the secret is stored, see the checks. |
| `oauth.requireRpInitiatedLogout` | `OidcClientInitiatedLogoutSuccessHandler` or `OidcClientInitiatedServerLogoutSuccessHandler` | Local logout only. The handler needs the provider's `end_session_endpoint`, which comes from discovery with `issuer-uri`. |
| `oauth.requireBackchannelLogout` | `oidcLogout().backChannel(...)` | Off |
| `tokens.*Lifetime`, rotation, reuse detection | Identity provider | Not verifiable from a client |
| `tokens.maxClockSkew` | `JwtTimestampValidator`, `OidcIdTokenValidator.setClockSkew` | 60 seconds |
| `tokens.browserStorage` | Frontend code. `oauth2Login` keeps tokens on the server. | Server side |
| `tokens.requireRevocationOnLogout` | Custom logout handler, or the provider when its session ends | No revocation |
| `tokens.allowTokenInUrl` | `DefaultBearerTokenResolver.setAllowUriQueryParameter` | Off |
| `keys.allowedSigningAlgorithms` | `resourceserver.jwt.jws-algorithms`, `OidcIdTokenDecoderFactory.setJwsAlgorithmResolver` | `RS256` only |
| `keys.jwksCacheMaxAge` | Cache or JWK source of the decoder | WebFlux (checked in 7.1): **no time limit**. Keys are kept until a token has an unknown key ID, so a withdrawn key stays valid until then or until a restart. Servlet: look it up for the version in use. |
| `session.idleTimeout` | `spring.session.timeout`, `server.servlet.session.timeout`, `server.reactive.session.timeout` | 30 minutes |
| `session.absoluteTimeout` | Application code only | **None.** An active session does not end. |
| `session.regenerateIdOnLogin` | `sessionManagement().sessionFixation()` | On (`changeSessionId`); also in WebFlux |
| `session.cookieSecure` | `server.servlet.session.cookie.secure`, `server.reactive.session.cookie.secure` | Set if the request is HTTPS. Behind a TLS proxy this depends on `server.forward-headers-strategy`. |
| `session.cookieHttpOnly` | `...session.cookie.http-only` | On |
| `session.cookieSameSite` | `...session.cookie.same-site` | WebFlux and Spring Session: `Lax`. Plain servlet container: **not set**. |
| `session.cookieHostPrefix` | `...session.cookie.name` starting with `__Host-` | Not used. Needs `Secure`, path `/` and no domain. |
| `session.maxConcurrentSessions` | `maximumSessions(...)` | Unlimited |
| `session.allowRememberMe` | `rememberMe(...)` | Off |
| `privacy.allowedScopes` | `registration.*.scope` | None requested. Without `openid`, the login is plain OAuth2. The `CommonOAuth2Provider` presets (Google, GitHub, ...) set their own. |

## API and authorization

| Policy entry | Where | Default |
| --- | --- | --- |
| `tokens.senderConstrained` | DPoP support of the resource server (6.5 and newer), mTLS-bound tokens | Plain bearer tokens are accepted |
| `authorization.denyByDefault` | Last rule of each chain | A request that no rule matches is denied, but a chain **without any** authorization rules, and a path that no chain matches, is open |
| `authorization.enforceServerSide` | Controllers and services compared with UI conditions such as `sec:authorize` | - |
| `authorization.requireObjectLevelChecks` | `@PreAuthorize`, `@PostAuthorize`, queries limited to the caller, checks in services | None |
| `authorization.requireTenantIsolation` | Tenant from the token or session, never only from a request parameter; every query | None |
| `authorization.roleSource` | `JwtAuthenticationConverter`, `GrantedAuthoritiesMapper`, user services | Resource server: scopes as `SCOPE_...`. Roles from other claims need a converter. |
| `authorization.maxPermissionStaleness` | API: token lifetime. Session login: authorities are fixed **at login**, so the session lifetime counts unless the app reloads them. | Session lifetime |
| `authorization.allowWildcardPermissions` | Authority names and comparison code | - |
| `audit.events` | Servlet: listeners for authentication and authorization events, login failure handler. WebFlux: success, failure, logout and access-denied handlers. Own audit code. | Servlet: events for login, logout and refused access, but **none for a failed OAuth2/OIDC login**. WebFlux (checked in 7.2 with OIDC login; confirm for other versions): **no events** for login, failed login, logout or refused access. Publishing events does not store them. Actuator records audit events only if an `AuditEventRepository` bean exists. |
| `transport.hstsMinMaxAge` | `headers().httpStrictTransportSecurity()` | 1 year, sent on HTTPS requests only |
| `transport.minTlsVersion` | `server.ssl.*`, SSL bundles, or the proxy | Often decided by the proxy |
| `transport.allowedCipherSuites` | `server.ssl.ciphers`, options of an SSL bundle, or the proxy | Java's own list, which is wider than the policy. Often decided by the proxy: then not verifiable here. |
| `transport.allowWildcardCorsOrigin` | `CorsConfigurationSource`, `@CrossOrigin`, `WebMvcConfigurer`, gateway | `@CrossOrigin` without arguments allows every origin |
| `transport.requireCsrfProtection` | `csrf(...)` | On. Requests with a bearer token are exempt with `oauth2ResourceServer`. |

## Accounts

| Policy entry | Where | Default |
| --- | --- | --- |
| `password.hashAlgorithms` | `PasswordEncoder` beans | `DelegatingPasswordEncoder` writes bcrypt with strength 10 |
| `password.argon2id` | `Argon2PasswordEncoder` arguments | Compare all parameters. Prefer explicit arguments to a `defaultsForSpringSecurity_*` preset. |
| `password.minLength`, `maxLengthAtLeast`, block lists | Validation of registration and password change; `CompromisedPasswordChecker` | None. bcrypt uses only the first 72 bytes. |
| `loginProtection.*` | Failure event listeners, rate limit filter, gateway | **No limit on attempts** |
| `loginProtection.preventUserEnumeration` | `hideUserNotFoundExceptions`, messages in login, registration and reset | Login hides unknown users. Registration and reset are application code. |
| `mfa.*` | Provider, or factors in Spring Security 7 (`@EnableMultiFactorAuthentication`) | Single factor |
| `recovery.*` | Reset controller, token storage, `oneTimeTokenLogin` | Application code |

## Authorization server

| Policy entry | Where | Default |
| --- | --- | --- |
| `oauth.authorizationCodeMaxLifetime` | `TokenSettings.authorizationCodeTimeToLive` | 5 minutes |
| `tokens.accessTokenMaxLifetime` | `TokenSettings.accessTokenTimeToLive` | 5 minutes |
| `tokens.refreshTokenIdleLifetime`, `refreshTokenMaxLifetime` | `TokenSettings.refreshTokenTimeToLive` | 60 minutes |
| `tokens.refreshTokenRotation` | `TokenSettings.reuseRefreshTokens(false)` | **Off**: refresh tokens are reused |
| PKCE (fixed rule) | `ClientSettings.requireProofKey` | On since 7.0, off before |
| `oauth.requireConsentForThirdParty` | `ClientSettings.requireAuthorizationConsent` | Off |
| `keys.*` | `JWKSource` bean | A key generated at startup is lost on restart and differs between instances |

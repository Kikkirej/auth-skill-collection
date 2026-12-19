# Policy entries in a realm export

Names are JSON keys in the export. `attributes` are those of the client unless noted. Times are in seconds; policy values are ISO 8601 durations. Defaults were checked with Keycloak 26.8; look them up for other versions.

Entries in scope that are not listed cannot be read from an export. Record them as not verifiable and name who can answer, or as not applicable.

**Client policies first.** `clientPolicies` and `clientProfiles` can enforce rules for some or all clients, for example with the executors `pkce-enforcer`, `reject-implicit-grant`, `reject-ropc-grant` or `secure-client-authenticator`. Built-in profiles such as `oauth-2-1-for-public-client` are used by name and are not in the export. An enabled policy whose conditions match the client can satisfy an entry that the client itself does not meet. Name the policy as evidence.

## Fixed rules

| Rule | In the export |
| --- | --- |
| PKCE with S256 | `attributes["pkce.code.challenge.method"]` is `S256`, for every client with `standardFlowEnabled`. If it is missing, Keycloak accepts requests without PKCE: warning for confidential clients, error for public ones. `plain` is an error. |
| No implicit flow | `implicitFlowEnabled` is `false`: error otherwise. It also allows the hybrid flow. |
| Exact redirect URIs | No `*` in `redirectUris` or in `attributes["post.logout.redirect.uris"]` (separated by `##`; `+` means the same as `redirectUris`). `*` alone, or a wildcard in or right after the host, is an error. A wildcard in the path is a warning, for public clients an error. Only for loopback addresses may the port vary. Built-in consoles use a fixed path on the server itself and are no finding. |
| Passwords of 8 or more characters | `passwordPolicy` contains `length(8)` or more. **Without it there is no minimum**: error if users have passwords in this realm. |
| Password hashing | `hashAlgorithm(...)` in `passwordPolicy`. Keycloak always hashes; without an entry the server default applies (argon2, with FIPS pbkdf2). |
| Tokens from other providers | For each entry in `identityProviders`: `config.validateSignature` is `"true"` with `useJwksUrl` or a key, `config.issuer` is set, `config.disableNonce` is not `"true"`. Keycloak as a client: `config.pkceEnabled` is `"true"` and `config.pkceMethod` is `S256`. |

## OAuth

| Entry | In the export |
| --- | --- |
| `oauth.allowedGrants` | `standardFlowEnabled` (authorization_code), `implicitFlowEnabled`, `directAccessGrantsEnabled` (password), `serviceAccountsEnabled` (client_credentials), `attributes["oauth2.device.authorization.grant.enabled"]` (device_code), `attributes["oidc.ciba.grant.enabled"]`, `attributes["standard.token.exchange.enabled"]`. A client needs only the grants it uses. |
| `oauth.clientAuthMethods` | `clientAuthenticatorType`: `client-jwt` = private_key_jwt, `client-x509` = tls_client_auth, `client-secret-jwt` = client_secret_jwt, `client-secret` = client_secret_basic **and** client_secret_post. Keycloak accepts both for `client-secret`; which one a client uses is not visible. |
| `oauth.clientSecretMaxAge` | `attributes["client.secret.creation.time"]` (Unix time), compared with the date of the review. Only for clients with `client-secret` or `client-secret-jwt`. |
| `oauth.authorizationCodeMaxLifetime` | Realm `accessCodeLifespan`. `accessCodeLifespanLogin` and `accessCodeLifespanUserAction` limit the login pages, not the code. |
| `oauth.requirePushedAuthorizationRequests` | `attributes["require.pushed.authorization.requests"]` |
| `oauth.allowHttpLoopbackRedirect` | `http://127.0.0.1`, `http://[::1]` or `http://localhost` in `redirectUris`. Other `http://` addresses are an error in production. |
| `oauth.requireConsentForThirdParty` | `consentRequired` for clients that belong to another company. Ask which these are. |
| `oauth.requireRpInitiatedLogout` | Keycloak supports it. The client needs `attributes["post.logout.redirect.uris"]` to return to the application. |
| `oauth.requireBackchannelLogout` | `attributes["backchannel.logout.url"]` |

## Tokens and sessions

The helper prints effective values per client. `0` or a missing value means "inherit".

| Entry | In the export |
| --- | --- |
| `tokens.accessTokenMaxLifetime`, `tokens.idTokenMaxLifetime` | `attributes["access.token.lifespan"]`, otherwise realm `accessTokenLifespan`. It applies to both tokens. For the implicit flow: `accessTokenLifespanForImplicitFlow`. |
| `tokens.refreshTokenIdleLifetime`, `tokens.refreshTokenMaxLifetime` | Online: the smaller of `client.session.idle.timeout` / `client.session.max.lifespan` (or the realm's `clientSession...`) and `ssoSessionIdleTimeout` / `ssoSessionMaxLifespan`. Offline tokens: `offlineSessionIdleTimeout`, and `offlineSessionMaxLifespan` **only if `offlineSessionMaxLifespanEnabled` is `true`**. Otherwise they never expire as long as they are used. They are possible if the client has the scope `offline_access` and the user has the role `offline_access`, which is a default role in a new realm. |
| `tokens.refreshTokenRotation` | Realm `revokeRefreshToken` is `true` and `refreshTokenMaxReuse` is `0`. Off in a new realm. |
| `tokens.refreshTokenReuseDetection` | Same settings: Keycloak then ends the client's session if an old token is used again. |
| `tokens.senderConstrained` | `attributes["dpop.bound.access.tokens"]` or `attributes["tls.client.certificate.bound.access.tokens"]` |
| `session.idleTimeout`, `session.absoluteTimeout` | Realm `ssoSessionIdleTimeout`, `ssoSessionMaxLifespan`. This is the login at Keycloak. Sessions inside applications are not visible. |
| `session.allowRememberMe` | Realm `rememberMe`. If it is `true`, also check the two `...RememberMe` times; `0` means the normal ones. |
| `session.maxConcurrentSessions` | Authenticator `user-session-limits` in the browser flow, with its configuration |
| `keys.allowedSigningAlgorithms` | Realm `defaultSignatureAlgorithm` and the client's `...signed.response.alg` attributes |
| `keys.minRsaBits` | `keySize` of the RSA providers in `components["org.keycloak.keys.KeyProvider"]`. Generated keys have 2048 bits if it is missing. For imported keys, look at the certificate. |

## Accounts

Only for realms where users have credentials. With LDAP, the directory may enforce its own password rules: not verifiable here.

| Entry | In the export |
| --- | --- |
| `password.allowed` | A password step in a flow that is in use, for example `auth-username-password-form` in the one named by `browserFlow` |
| `password.minLength`, `minLengthWithMfa`, `maxLengthAtLeast` | `length(n)` and `maxLength(n)` in `passwordPolicy`. The shorter minimum counts only if the second factor is mandatory for everyone. |
| `password.requireCharacterClasses` | `digits`, `upperCase`, `lowerCase`, `specialChars`. With an empty policy list, such rules are a note: they are not needed. |
| `password.blockCommonAndBreached` | `passwordBlacklist(file)`. The file is on the server; ask what it contains. |
| `password.blockContextWords` | `notUsername`, `notContainsUsername`, `notEmail`; words about the service belong in the blacklist file |
| `password.maxAge`, `historyCount` | `forceExpiredPasswordChange(days)`, `passwordHistory(n)` |
| `password.hashAlgorithms`, `argon2id` | `hashAlgorithm(...)`. The argon2 parameters are server options: not verifiable. |
| `mfa.*` | See "Second factor" in the checks. Methods: `webauthn-authenticator`, `webauthn-authenticator-passwordless`, `auth-otp-form`, `auth-recovery-authn-code-form`. SMS and email need an extension. |
| `loginProtection.maxFailedAttempts`, `lockoutMode`, `lockoutDuration`, `failureWindow` | `bruteForceProtected` (off in a new realm), `failureFactor`, `permanentLockout`, `waitIncrementSeconds`, `maxFailureWaitSeconds`, `maxDeltaTimeSeconds`. Wait times grow with each failure, which fits `progressive_delay`. |
| `loginProtection.rateLimitPerIpPerMinute` | Keycloak has none: belongs in the proxy, not verifiable |
| `recovery.resetLinkMaxLifetime` | Realm `attributes["actionTokenGeneratedByUserLifespan.reset-credentials"]`, otherwise `actionTokenGeneratedByUserLifespan`. Only if `resetPasswordAllowed` is `true`. |
| `recovery.requireMfaOnReset` | The flow named by `resetCredentialsFlow`. The built-in `reset-otp` step lets the user **replace** the one-time password after opening the email link; it does not ask for the old one. |
| `recovery.requireVerifiedEmail` | Realm `verifyEmail` |
| `authorization.*` | Roles, composites, default roles and scopes: see the checks |
| `audit.events` | `eventsEnabled` with `enabledEventTypes` (empty means Keycloak's own selection), `adminEventsEnabled` with `adminEventsDetailsEnabled` |
| `audit.retention` | `eventsExpiration` and realm `attributes.adminEventsExpiration`; missing or `0` means no end. If events go elsewhere through `eventsListeners`, retention is decided there. |
| `privacy.allowedScopes`, `allowPiiInAccessToken` | `defaultClientScopes` and `optionalClientScopes` of the client; mappers with `access.token.claim` = `"true"` for personal data |
| `privacy.subjectType` | Mapper `oidc-sha256-pairwise-sub-mapper` means pairwise |
| `transport.*` | `browserSecurityHeaders.strictTransportSecurity`. `webOrigins` for CORS. TLS version and cipher suites are not verifiable. |

## Keycloak

Level: warning, unless the table or the checks name another. If the policy allows something, it is no finding; note it in the configuration overview if it matters.

| Entry | In the export |
| --- | --- |
| `keycloak.allowAccountConsole` | Client `account`: `enabled` is `false` if the console is off. Disabling only `account-console` leaves the page and its API online. Turning it off takes password, second factor and sessions out of the users' hands unless applications link to them with `kc_action`: say so in the fix. |
| `keycloak.allowSelfRegistration` | Realm `registrationAllowed`. Together with the other problems under "Accounts" in the checks: the level named there. |
| `keycloak.allowAnonymousClientRegistration` | See "Anonymous client registration" in the checks. Error. |
| `keycloak.allowFullScope` | `fullScopeAllowed` of own clients, with the levels under "Clients" in the checks |
| `keycloak.allowApplicationsInMasterRealm` | Export of `master`: clients that are not built in, and identity providers or registration for ordinary users |
| `keycloak.sslRequired` | Realm `sslRequired`. `none` is always an error. |
| `keycloak.allowPublic...`, `keycloak.requireFixedHostname` | Not in an export: they depend on the server and its proxy. Not verifiable here; point to `auth-keycloak-external-check`. A realm attribute `frontendUrl` fixes the address for this realm only. |

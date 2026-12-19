# What the results mean

The rating of cipher suites follows the published rules of the [SSL Labs server test](https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide): forward secrecy with GCM or ChaCha20 is good. This is not its grade; do not name one.

Keys are those printed by the helper; `@realm` and `/client` follow where they apply. Behaviour was checked with Keycloak 26.8; look it up for other versions. "Proxy" is whatever stands in front of Keycloak: reverse proxy, ingress, load balancer or CDN.

## Admin access

Keycloak recommends to publish only `/realms/`, `/resources/` and `/.well-known/`, and to keep `/admin/` and `/realms/master/` internal: https://www.keycloak.org/server/reverseproxy. An allow list in the proxy is better than blocking single paths.

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `admin-console-exposed` | Error | Everyone can open the console. Publish `/admin/` only internally, for example on its own host with `hostname-admin`. |
| `admin-api-exposed` | Error | Status 401 is the answer of Keycloak itself, so the API is reachable and a stolen admin token works from anywhere. **`hostname-admin` moves only the console**; the API stays reachable at the public address until the proxy blocks `/admin/`. If applications use the API, let them use the internal address. |
| `master-realm-exposed` | Error | Administrators sign in to `master`. Its token endpoint allows password guessing, even if the console is blocked. Block `/realms/master/` in the proxy. Warning if users also sign in to `master`: then blocking locks them out, and they belong in their own realm first. |
| `admin-block-bypass` | Error | The proxy compares the path before it is normalised. Switch to an allow list and normalise in the proxy. |
| `setup-page-exposed` | Error | Whoever comes first becomes administrator. Take the server offline until an administrator exists, and check that nobody else created one. |
| `admin-host-revealed` | Note | Redirects name the admin address. That is a name, not access. Ask whether to check that host too. |
| `welcome-page-exposed`, `hostname-debug-exposed` | Warning | Do not publish `/`. Set `hostname-debug` back to `false`. |

Blocking can break: administration from outside, automation (Terraform, operators, `kcadm`) and applications that use the public address for the API.

## Management and other ports

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `metrics-exposed` | Warning | Shows load, versions and internal names. Keep it on the management port (9000), and do not publish that. |
| `health-exposed` | Note | Shows little, but is not meant for visitors. If an external load balancer needs it, allow only its address. |
| `port-9000-management` | Warning | The management port is public. Close it in the firewall or the container setup. |
| `port-N-keycloak` | Error | Keycloak answers directly, so the rules of the proxy do not count. Close the port. With `proxy-headers`, visitors can then also fake addresses. |
| `port-N-open` | Note | Something else answers. Ask what it is. |

## TLS and HTTP

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `certificate-untrusted` | Error | `CERT_HAS_EXPIRED`: renew. `ERR_TLS_CERT_ALTNAME_INVALID`: wrong name. `UNABLE_TO_VERIFY_LEAF_SIGNATURE`: usually the intermediate certificate is missing; browsers may hide this, while other clients fail. With a private CA that all clients know, not a finding: repeat with `NODE_EXTRA_CA_CERTS`. |
| `certificate-expires-soon` | Warning below 14 days, Note below 30 | Check whether renewal is automatic. For certificates valid only a few days, this is normal. |
| `tls-old-version` | Error | Allow only the versions of the policy. |
| `tls-broken-cipher` | Error | Remove the suites named: they encrypt weakly or not at all, or do not prove who the server is. |
| `tls-no-forward-secrecy` | Warning | Allow only the suites of the policy. Keycloak's own HTTPS port accepts others too: set `https-cipher-suites`, or let the proxy handle TLS. |
| `tls-cbc-cipher` | Warning if the policy does not allow them (default), otherwise Note | The SSL Labs server test marks them as weak, without lowering the grade. Only clients from before about 2014 need them. Report together with `tls-no-forward-secrecy` as one finding if both are there. |
| `tls-weak-dh` | Warning, below 1024 bits Error | Use parameters of 2048 bits or more, or drop the DHE suites: clients that know ECDHE do not need them. SSL Labs gives at most grade B. |
| `tls13-missing` | Note | Error only if the policy requires 1.3. |
| `http-plain` | Error | Passwords can travel unencrypted. Redirect port 80 to HTTPS, or close it. |
| `http-redirect` | Warning | The redirect does not lead to HTTPS at once. |

## Realm

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `host-header-trusted` | Error | Keycloak builds links from a header that any visitor can set. An attacker requests a password reset for someone else, and the real email leads to the attacker's site. Set `hostname` to the full public URL, and let the proxy **replace** `X-Forwarded-*` and `Forwarded`. |
| `issuer` | Warning | The issuer differs from the address checked. Normal if the server has several names; otherwise tokens fail validation. Check `hostname`, the proxy headers and the path. |
| `endpoint-over-http` | Error | Usually the proxy does not send `X-Forwarded-Proto`, or `hostname` has no `https://`. |
| `endpoint-other-host` | Note | An error in the setup if the name is internal, since clients cannot reach it. |
| `hsts-missing` | Warning | Realm settings, Security defenses, Headers; or in the proxy. |
| `clickjacking` | Warning | Keycloak sends these headers by default, so the realm was changed or the proxy removes them. |
| `nosniff-missing`, `referrer-policy-missing`, `version-revealed` | Note | Same place. A version is a hint for attackers, not a hole. |
| `cookie-not-secure`, `cookie-not-httponly` | Warning | Keycloak believes the connection is not HTTPS: check the proxy headers. |
| `login-over-http` | Error | The form or a script uses `http://`. Check `hostname` and the theme. |
| `login-foreign-script` | Note | Scripts from elsewhere can read every password. Find out who controls them; serve them from the theme if possible. Expected for a CAPTCHA. |
| `login-page` | Info | Self-registration: intended? If so, is there a CAPTCHA and email verification? Custom themes can hide features from the helper. |

## Client

Only with `--client` and `--redirect-uri`. The helper starts logins and looks at the reaction; it never finishes one.

| Key | Level | Meaning and fix |
| --- | --- | --- |
| `pkce-not-required` | Error for a public client, otherwise Warning | Client, Advanced, PKCE method `S256`. Locks out apps that do not send PKCE. |
| `pkce-plain` | Error | Same setting. |
| `implicit-flow` | Error | Turn off "Implicit flow" for the client. |
| `redirect-path-wildcard` | Error for a public client, otherwise Warning | The redirect URI ends in `*`. Register exact addresses. Native apps: only the port of a loopback address may vary. |
| `redirect-any-host` | Error | The redirect URI is `*`. Codes can be sent to any site. Fix at once. |
| `password-grant` | Info | Accepted: compare with `oauth.allowedGrants`. Turn off "Direct access grants". |

The helper does not know whether a client is public. Ask, or look at the application.

## Policy entries

| Entry | Result to compare |
| --- | --- |
| `transport.minTlsVersion` | `tls-versions`: the lowest accepted version |
| `transport.allowedCipherSuites` | `cipher-suites-1.2`, `cipher-suites-1.3`: every suite that is not in the policy is a deviation. Name all of them. Suites the helper does not know are not listed. |
| `transport.hstsMinMaxAge` | `hsts`: `max-age` in seconds |
| `keys.allowedSigningAlgorithms`, `keys.minRsaBits` | `signing-keys`: the published keys. Not which of them a client uses. |
| `oauth.allowedGrants` | `implicit-flow`, `password-grant`, for the named client only |
| `oauth.requirePushedAuthorizationRequests` | `par-required` for the realm, `par` for the client |
| `session.allowRememberMe` | `login-page` shows "remember me" |
| `session.cookieSecure`, `cookieHttpOnly` | Cookies of the login page. Only Keycloak's own, not those of applications. |
| `keycloak.allowPublicAdminConsole`, `allowPublicAdminApi`, `allowPublicMasterRealm` | `admin-console`, `admin-api`, `master-realm`. If the policy allows it, note it in the summary instead of reporting a finding. |
| `keycloak.allowPublicManagement` | `metrics-exposed`, `health-exposed`, `port-9000-management` |
| `keycloak.allowAccountConsole` | `account-console`: "enabled and reachable" is a deviation if the policy forbids it: Warning. "not reachable" means that only the proxy blocks it. See below. |
| `keycloak.requireFixedHostname` | `host-header`: no effect means met. A trusted header stays an error, whatever the policy says. |
| `keycloak.allowSelfRegistration` | `login-page` shows "self-registration": Warning. A custom theme can hide the link, so its absence is no proof. |
| Fixed rules: PKCE, no implicit flow, exact redirect URIs | Client checks |

List the other entries of the scope together as not verifiable from outside, in one line, with a pointer to `auth-keycloak-config-review`. Do not derive them from the metadata.

`keycloak.allowApplicationsInMasterRealm`, `allowAnonymousClientRegistration`, `allowFullScope` and `sslRequired` are visible only in a realm export.

**Turning the Account Console off**: disable the client `account` in the realm. Disabling only `account-console` breaks the login there, but the page and its API stay online. Afterwards users can no longer change their password, second factor or sessions there, so applications need links with `kc_action`, for example `UPDATE_PASSWORD`. If users depend on it, propose `"allowAccountConsole": true` with a recorded reason instead.

## Normal for Keycloak, no finding

- The metadata lists `implicit`, `password`, `plain`, `HS256` and `none` **even if no client may use them**. It shows what the software can do, not what is configured.
- Metadata and the options request of the token endpoint allow every CORS origin, with credentials. The real answer of the token endpoint allows only the `webOrigins` of the client. Not verifiable without a login.
- `KC_AUTH_SESSION_HASH` has no `HttpOnly`; a script reads it. It is no credential.
- Login cookies have `SameSite=None`, which logins across sites need, and their names have no `__Host-` prefix. Neither can be changed.
- `/realms/<realm>` shows the public key. It is public by design.
- The metadata names a `registration_endpoint`. Without a token, a new realm refuses registration through the "Trusted Hosts" policy. Not verifiable, because a test could create a client.
- The version is not shown. Ask for it, then compare with https://www.keycloak.org/downloads and https://github.com/keycloak/keycloak/security/advisories.

## Limits

- One address of the name is checked. IPv6, other regions and servers behind a CDN can differ: compare with the DNS records, and repeat where rules are kept separately.
- "Blocked" is true for the network where the check ran.
- Brute force protection, password rules, second factors and lifetimes are not visible, and testing them would be an attack. Use a realm export.

## Without the helper

With any HTTP client, without following redirects (`curl -i` also exists on Windows, as `curl.exe`):

1. `/admin/master/console/`, `/admin/realms`, `/realms/master`: blocked means 403, 404 or no answer, while `/realms/<realm>` works. `{"error":"HTTP 401 Unauthorized"}` means reachable.
2. `/metrics`, `/health`, and the same on port 9000.
3. `http://` with the same host: must redirect to `https://` or refuse.
4. `/realms/<realm>/.well-known/openid-configuration?probe=<random>`: issuer, endpoints, HSTS. Again with the header `X-Forwarded-Host: probe.invalid`: nothing may change. Always use a new random value, so that no cache stores the answer.
5. A browser shows the certificate and the TLS version in use. Whether old versions are accepted stays not verifiable.

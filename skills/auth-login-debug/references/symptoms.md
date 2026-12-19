# Symptoms

Find the row, then use the check to tell the causes apart. Names in `code` at the end of a cause are finding keys of the helper.

## At the provider, before or during sign-in

| Symptom | Likely causes | Check | Fix |
| --- | --- | --- | --- |
| `redirect_uri_mismatch`, "invalid redirect URI" (`authorize-rejected`) | Scheme, host, port, path or final slash differ from the registration | Compare `redirect_uri` in the address bar with the registered value, character by character | Register the exact URI, or correct the application. No wildcard |
| The redirect URI has `http` or an internal host name (`http-redirect-uri`) | The application is behind a proxy and does not use the forwarded headers | Which headers does the proxy send, and does the framework trust them? | Configure forwarded headers for the trusted proxy only |
| `invalid_client`, "client not found" | Wrong client ID, realm, tenant or environment | Compare the client ID and the issuer | Use the values of the same environment |
| `invalid_scope` | The scope is not assigned to the client | Compare the requested scopes with the client | Assign the scope, or stop asking for it |
| `unauthorized_client`, `unsupported_response_type` | The flow is off for the client | Client settings | Use the code flow with PKCE. Do not turn on the implicit flow |
| PKCE required, "missing code_challenge" (`no-pkce`, `pkce-plain`) | The library does not send PKCE, or sends `plain` | Authorization request | Turn on PKCE with S256 in the library |
| `login_required`, `interaction_required` | `prompt=none` without a session, or third-party cookies blocked in an iframe | Does it fail in an iframe only? | Use a top-level redirect or a back end for the front end, not silent renewal in an iframe |

## On the way back to the application

| Symptom | Likely causes | Check | Fix |
| --- | --- | --- | --- |
| "Invalid state", "authorization request not found" (`state-unknown`, `cookie-not-sent`, `callback-host`) | Session cookie not sent; start and callback on different hosts (`localhost` and `127.0.0.1`, with and without `www`); second tab or back button; several instances without a shared session store | Is the cookie from the start in the callback request? Does it work with one instance? | Same host for start and callback; correct cookie attributes; shared session store |
| Fails only with `response_mode=form_post` | The callback is a cross-site POST, so `SameSite=Lax` cookies are missing | Method of the callback | Use the query response mode with the code flow; otherwise only the short-lived state cookie with `SameSite=None; Secure` |
| Endless login loop (`login-loop`) | Session cookie refused or not sent; callback itself is protected; session is not stored; the API answers 401 and the front end starts a new login | Answer to the callback: is a cookie set, and is it in the next request? | Fix the cookie or store; exempt only the callback path from the login requirement |
| Cookie is set but missing later (`cookie-none`, `cookie-http`) | `Secure` over http, `SameSite=None` without `Secure`, wrong `Domain` or `Path`, `__Host-` rules broken | Developer tools show why a cookie was refused | Correct the attribute; use https |
| 400 or 431 after some attempts (`headers-too-large`) | Tokens in cookies, or a state cookie left behind by each failed login | Size of the `Cookie` header | Keep tokens on the server; delete state cookies after use. Raising the limit hides the cause |

## When tokens are fetched or checked

| Symptom | Likely causes | Check | Fix |
| --- | --- | --- | --- |
| `invalid_grant` for a code | Code used twice (`code-reused`), too late (`code-late`), other `redirect_uri` (`redirect-differs`), wrong verifier (`pkce-mismatch`, `pkce-verifier-missing`) | Provider log names the reason; helper compares the values | Redeem once and immediately; keep the verifier with the state of its own login |
| `invalid_grant` for a refresh token | Expired, revoked, already used with rotation (`refresh-reused`), session ended at the provider | Two refreshes at the same time? Token and session lifetimes | One refresh at a time, shared result; sign in again if it fails. Do not turn off rotation |
| `invalid_client` at the token endpoint | Secret wrong, expired or badly encoded; other authentication method (`client_secret_basic` or `_post`) than registered | Registered method; special characters in the secret | Match the method; rotate the secret |
| Issuer mismatch (`discovery-issuer`, `token-issuer`) | Internal and public host names differ, `http` and `https`, final slash, v1 and v2 endpoints of Entra ID | Discovery document, read from inside the application's container | One public issuer for everybody. Set the provider's host name, or make the public name resolvable inside |
| Audience mismatch (`id-token-audience`, `id-token-as-access-token`) | ID token sent to the API; API not registered as audience or resource | `aud` of the token that is really sent | Send the access token; configure the audience at the provider |
| Signature invalid, unknown `kid` (`unknown-key`) | Key rotated and old keys cached; other realm or environment; an access token that is not meant for this API (Microsoft Graph, for example) | `kid` of the token and of the current key set | Reload the key set when a `kid` is unknown, with a limit |
| Nonce mismatch (`nonce-mismatch`) | Second login overwrote the stored nonce; cached response | Two logins at once? | Store the nonce per login |
| Expired, "not yet valid" (`clock-skew`, `clock-difference`, `token-expired`) | Clocks differ; token is not renewed; container or virtual machine was suspended | `Date` header and the local clock | Synchronise the clocks (NTP). Do not raise the tolerance above the policy |
| Certificate error in the application, not in the browser | Private CA or intermediate certificate is missing in the runtime's trust store | Runtime and its trust store | Add the CA to this runtime. Never turn off the check |
| CORS error in the console (`cors`) | Origin not registered; or the real answer is an error without CORS headers | Status of the request in the network tab | Register the exact origin. Server applications do not need CORS |

## At the API

| Symptom | Likely causes | Check | Fix |
| --- | --- | --- | --- |
| 401 (`api-401`) | No token sent, header removed by a proxy or by a redirect to another host; issuer, audience, signature or expiry refused | `WWW-Authenticate` header; debug log of the API | See the rows above |
| 403 (`api-403`) | The token is valid, but a scope or role is missing, or the claim has another name or prefix than the code expects (`realm_access.roles`, `SCOPE_`, `ROLE_`) | Compare the claims with the rule in the code. A framework can also answer 403 for a missing CSRF token | Fix the mapping or the assignment. Do not open the endpoint |

## Sometimes

If a login fails only now and then, look for what differs: number of instances (session or keys in memory), parallel requests (refresh, double callback), key rotation, clock of one machine, link previews or security scanners that open login links first, old bookmarks of the provider's login page, browsers that block third-party cookies.

## Logout

| Symptom | Likely causes | Fix |
| --- | --- | --- |
| User is signed in again at once | Only the application's session ended, not the one at the provider | Use RP-initiated logout |
| Error at the provider's logout page | `id_token_hint` missing, or the post-logout redirect URI is not registered | Send the hint, register the exact URI |

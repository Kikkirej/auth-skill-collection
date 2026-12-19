# Logs for flow analysis

## Which logs

For one login, the same time range from:

1. **Identity provider or its reverse proxy**: authorization, login pages, token, userinfo, logout.
2. **Application or its proxy**: the callback with `code` and `state`, and the start of the login.
3. **API or gateway**, if the question is about access tokens: the helper does not show these calls, because the token is in a header. Use the gateway's own log with the client and status.
4. **Provider event log** (Keycloak events, Entra ID sign-in logs, Okta system log, Auth0 logs): shows what an access log cannot, such as the grant type, the reason for a failed login and the user's authentication methods. Read it by hand, and use it to confirm the diagram.

Ask for the narrowest slice that contains the flow. Ask the user to remove addresses and user names first if they do not want to share them; the helper does not need them.

## HAR

One flow, in the browser: developer tools, network tab, "preserve log", sign in, then "save all as HAR". It contains cookies and tokens: share it only with the person who analyses it, and delete it afterwards. It is the only source that shows form bodies (`grant_type`, for example). The helper reads it as it is.

## Formats the helper reads

| Format | Notes |
| --- | --- |
| Common and combined log format | nginx, Apache, HAProxy in this format. An Apache `vhost_combined` line starts with `host:port`. Without a host, the file name is used as the host. |
| JSON lines | One object per line. Known field names include nginx (`request`, `remote_addr`, `status`, `http_referer`), Traefik (`RequestPath`, `RequestHost`, `DownstreamStatus`, `ClientHost`), Caddy (`request.uri`, `request.host`, `request.remote_ip`, `ts`) and Envoy-style (`path`, `authority`, `response_code`). Other names: ask for a format with these fields, or map them by hand. |
| HAR | Exported from a browser. |

Time stamps in the common format, ISO 8601 and epoch seconds or milliseconds are understood. Lines that cannot be read are counted and reported.

## What a flow looks like

| Step | Request | In the access log |
| --- | --- | --- |
| Start | The application sends the browser to the provider (`/oauth2/authorization/<id>` in Spring) | Application log, status 302 |
| Authorization | `GET .../authorize` or Keycloak `.../protocol/openid-connect/auth` with `client_id`, `response_type`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method` | Provider log, status 302 to a login page, or 200 |
| Login | Pages of the provider (`login-actions/authenticate`, `/u/login`, MFA, consent) | Provider log. Passwords are in POST bodies, not shown. |
| Callback | `GET <redirect_uri>?code=...&state=...` or `?error=...` | Application log |
| Token | `POST .../token` from the application's server | Provider log, from another address than the browser. `grant_type` is in the body: not shown. |
| After | `userinfo`, `jwks` (keys), `introspect` | Provider log |
| Refresh | `POST .../token` without a login before it | Provider log |
| Logout | `.../logout`, `end_session` | Provider and application |

The implicit flow returns tokens in the URL fragment (`#`), which browsers never send: the log shows the authorization request with a `token` response type and no callback. Pushed authorization requests (PAR) move the parameters into a request that the log does not show; the authorization request then carries only `request_uri`.

## Limits

- Only requests that reach a logged server are visible. Caches, CDNs and browser-only steps are not.
- Several logins at once from one address (a company proxy or NAT) can be mixed up. Narrow the time range.
- The token request is linked to the login that ended just before it. With many logins per second this can be wrong; the helper reports it as inferred.
- Clocks of servers can differ by seconds. Change `--gap`, the time that may pass between steps of one login, for slow logins.
- Query strings are cut by some proxies and by logs set to "path only". Then no flows can be rebuilt.

## Reading by hand

Without the helper, take 20 to 50 lines around the login:

1. Find the line with `client_id` and `response_type`: its parameters are the start.
2. Find the callback with `code` and `state` on the application host, from the same address and shortly afterwards.
3. Find the `POST` to the token endpoint just after it, status 200.
4. Draw them in this order as `sequenceDiagram` with the browser, the application and the identity provider.
5. Do not write codes, tokens or addresses into the report.

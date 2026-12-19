# Getting evidence

Go from top to bottom and stop as soon as the cause is proven.

| Source | Shows | Does not show |
| --- | --- | --- |
| Configuration, logs, discovery document | Settings, the provider's real reason for an error | What the browser does |
| Browser | Redirects, cookies, CORS, answers to the front end | Requests between servers (usually the token request) |
| mitmproxy | The same, and the requests between servers | Checks inside the application |

## Logs

- **Provider**: Keycloak events and server log, Entra ID sign-in logs, Okta system log, Auth0 logs. Search by time and client ID.
- **Application**: raise the log level of the authentication library for a short time, in a test environment, for example `logging.level.org.springframework.security=TRACE` in Spring or `"Microsoft.AspNetCore.Authentication": "Debug"` in ASP.NET Core. Look up the setting for other frameworks in their documentation. Such logs can contain tokens: set the level back afterwards.

## Browser

Start with a new private window, so that old cookies do not disturb, and **open the network view before the login starts**.

**With browser tools of the agent.** Open the start page, stop at the login form and ask the user to sign in. Continue when they are done. Then look at:

1. the chain of redirects from the start to the application, and the status of each request
2. console messages about CORS, cookies or mixed content
3. the cookies of the application after the start and after the callback: attributes, not values

Read only the requests that you need, and do not print bodies or headers with tokens. If the tool can save a HAR file, do that and use the helper. Playwright can, if it is already installed: `npx playwright open --save-har=login.har https://app.example.com`.

**With a HAR file from the user.**

1. Open the developer tools, network tab. Turn on "Preserve log" (Chrome, Edge) or "Persist logs" (Firefox).
2. Do the login until the error appears.
3. Export all as HAR, to a folder outside the repository.

Chrome and Edge leave cookies and the `Authorization` header out unless the developer tools setting "Allow to generate HAR with sensitive data" is on. Start without it. Turn it on only if the question is about cookies or API calls; the helper says when it misses them.

A HAR file works like a password until the sessions in it end. Afterwards, sign out of the test session and delete the file.

## mitmproxy

Backup only, for requests that neither logs nor the browser show. mitmproxy is a free tool that decrypts traffic of programs that trust its certificate. The steps below keep that trust in one browser process and one application process. They do not touch the system.

Not possible or not useful: clients with certificate pinning, and connections with client certificates (mTLS) unless mitmproxy gets that certificate. Do not remove such protections for it.

### Install

Ask first. Use the official builds from https://mitmproxy.org, which need no other software:

- Windows: the installer, or the Microsoft Store
- macOS: `brew install --cask mitmproxy` (Apple silicon only)
- Linux: the standalone binaries. Packages of distributions can be old

### Start

Make a temporary folder outside the repository, readable only by the user, and replace `<temp>` with it. Name **only** the hosts of this login; all other traffic passes through unread.

```text
mitmdump -q --listen-host 127.0.0.1 --listen-port 8080 --set confdir=<temp>/ca --set hardump=<temp>/server.har --allow-hosts "^(app|id)\.example\.com:443$"
```

- The pattern is matched against `host:port`. For a local test, use for example `"^localhost:(8443|9000)$"`.
- `-q` matters: without it, the terminal shows full URLs with codes in them.
- Keep `127.0.0.1`. For an application in a container, listen on the address of the container network instead, never on all addresses.
- `confdir` gives a new certificate for this session only. Its private key is in the same folder: never share it.
- If the provider has a certificate from a private CA, add `--set ssl_verify_upstream_trusted_ca=<ca.pem>`. Do not use `ssl_insecure`.

### Send the browser through it

Needed only if the browser's own HAR file is not enough. Chrome, Edge and Chromium can use a new profile that trusts just this one key, so no certificate is installed. Get the hash of the key:

```text
node <skill>/scripts/trace.mts --spki <temp>/ca/mitmproxy-ca-cert.pem
```

Then start the browser with these options (program: `google-chrome` or `chromium` on Linux, `chrome.exe` or `msedge.exe` on Windows, `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome` on macOS):

```text
--user-data-dir=<temp>/profile --no-first-run --proxy-server=http://127.0.0.1:8080 "--proxy-bypass-list=<-loopback>" --ignore-certificate-errors-spki-list=<hash>
```

`<-loopback>` is meant literally: without it, the browser does not send `localhost` through the proxy. Use this window only for the test login.

Firefox: make a new profile, set the proxy in its settings, import `mitmproxy-ca-cert.pem` under certificates in this profile only, and for `localhost` set `network.proxy.allow_hijacking_localhost` to `true` in `about:config`.

### Send the application through it

Set this only for the one test process, not for the system or in a file that is committed. `<ca>` is `<temp>/ca/mitmproxy-ca-cert.pem`.

| Runtime | Proxy | Trust |
| --- | --- | --- |
| Java | `-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=8080`; add `-Dhttp.nonProxyHosts=` for `localhost`. Some HTTP clients ignore these and need their own setting | Copy the JDK's `cacerts` to `<temp>`, import `<ca>` into the copy with `keytool -importcert`, and use `-Djavax.net.ssl.trustStore=<copy>` |
| Node.js | `HTTPS_PROXY=http://127.0.0.1:8080` and `NODE_USE_ENV_PROXY=1` (recent versions) | `NODE_EXTRA_CA_CERTS=<ca>` |
| Python | `HTTPS_PROXY` | `REQUESTS_CA_BUNDLE=<ca>` (requests) or `SSL_CERT_FILE=<ca>` (others) |
| Go | `HTTPS_PROXY`; never used for `localhost` | `SSL_CERT_FILE=<ca>` on Linux |
| .NET | `HTTPS_PROXY` | `SSL_CERT_FILE=<ca>` on Linux |
| curl | `--proxy http://127.0.0.1:8080` | `--cacert <ca>` |

Variables that replace the trust store, such as `SSL_CERT_FILE`, make the process trust **only** the proxy: hosts that are not in `--allow-hosts` then fail. Add them to a copy of the normal bundle if the process needs them. `NO_PROXY` can exclude the provider by accident.

Windows: set variables in PowerShell with `$env:HTTPS_PROXY = "http://127.0.0.1:8080"`, in the same window in which the application starts.

### Stop

Do the login once, then press Ctrl+C. The HAR file is **written only when mitmdump stops**. Run the helper on it, together with the browser's file if there is one.

Afterwards delete `<temp>` with the certificate, its key and the profile, and start the application without the extra settings. If the user installed the certificate anywhere, remove it there too. If the system proxy was changed, restore it.

### Nothing is captured

- Token request missing: the application did not use the proxy (table above), or `NO_PROXY` excludes the host.
- Certificate error in the application: the process does not trust `<ca>`. Fix the trust, do not turn off the check.
- Host missing: the pattern does not match `host:port`.
- Everything works with the proxy but not without: look at what differs, such as DNS, outgoing firewall rules, or the trust store.

## Checking by hand

Without the helper, compare in this order. Look at the values in the tool, and do not copy them anywhere.

1. Authorization request: `client_id`, `redirect_uri`, `response_type=code`, `code_challenge_method=S256`. Answer 302 or a login page, not an error page.
2. Callback: `error`, or `code` and the same `state` as in step 1. Is the application's session cookie sent?
3. Token request: same `redirect_uri` and `client_id`, a `code_verifier`, sent once and at once. Read `error` in the answer.
4. ID token, decoded locally: `iss` equals the `issuer` of the discovery document, `aud` contains the client ID, same `nonce`, `exp` in the future, `iat` not in the future, `kid` in the key set.
5. After the callback: a new session cookie is set, accepted, and sent with the next request.

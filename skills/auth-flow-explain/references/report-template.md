# Report template

Keep the sections and their order. Translate headings if the report is not in English. Write "None" in an empty section. The reader may not know OIDC or the system: say what happens and why, in plain sentences. Show a finding once, in full, and refer to its key elsewhere.

Never put codes, tokens, state values, user names, session ids or client addresses into the report, not even as examples. Use `client-1`, `client-2` or roles ("a browser").

Mark every statement by its source: *observed* (a request in the logs), *inferred* (linked by order or time) or *from configuration* (defined, not seen).

````markdown
# Authentication flows: <system or question>

| | |
| --- | --- |
| Date | <YYYY-MM-DD> |
| Question | <what the user wanted to know> |
| Sources | <log files with servers and periods, HAR file, configuration; or "none, from configuration"> |
| Requests read | <number, and how many were recognised as login or token requests> |
| Helper script | <used: yes or no; diagram drawn by hand> |

## 1. Summary

<Three to five sentences: which flows exist, who takes part, how a user gets in, and the most important thing that looks wrong, if any.>

## 2. Participants

| Who | Role | Seen as |
| --- | --- | --- |
| <Browser, application, API, identity provider...> | <what it does in the flow> | <host or path, observed or from configuration> |

## 3. Flow: <name, for example "Login with the authorization code flow and PKCE">

```mermaid
<sequenceDiagram>
```

<Numbered steps, one sentence each: what happens, the endpoint and parameters that matter, and what they protect. End with how the flow finishes, and how often it fails.>

Add one section like this for every other kind of flow: refresh, client credentials, logout, an API call with a token, a failing login.

## 4. What the logs show

| Client | response_type | PKCE | Flows | Outcomes |
| --- | --- | --- | --- | --- |
| <client ID> | <code, ...> | <S256, plain, none> | <number> | <for example 40× completed; 3× error access_denied> |

<Scopes, redirect URIs, errors with numbers, and token requests without a login. Leave out columns that are empty.>

## 5. Things that look wrong

Findings come from the helper's keys, for example `implicit-flow@old`. Per finding: what was seen, what can happen, what to change, and which policy entry it touches. Write "None" if the helper found nothing, and add: "Logs cannot show most weaknesses; this is not a review."

| Key | Level | Policy | Seen |
| --- | --- | --- | --- |
| <key> | <Error, Warning, Note> | <entry, or "fixed rule", or "none"> | <what was observed> |

## 6. Policy

Entries of the scope that logs can show: `oauth.allowedGrants`, `oauth.requirePushedAuthorizationRequests`, `oauth.allowHttpLoopbackRedirect`, `tokens.allowTokenInUrl`.

| Entry | Required | Observed |
| --- | --- | --- |
| <entry> | <value> | <what the logs show, or "not visible"> |

## 7. Not visible

<What the sources cannot show here, and the best source for each: a HAR file for bodies, the provider's event log for logins and errors, the application's log for the callback, `auth-code-review` for how tokens are validated.>

## Appendix: how this was made

<Helper options, the gap used to link requests, and every inference: for example "the token request at 20:00:10 is assigned to the login of client-1 because it follows its callback within one second".>
````

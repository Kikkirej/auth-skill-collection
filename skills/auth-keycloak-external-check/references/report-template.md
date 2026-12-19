# Report template

Keep the sections and their order. Translate headings if the report is not in English. Write "None" in an empty section. The reader may not know Keycloak: say what can happen and what to do. Show a finding once, in full, and refer to its ID elsewhere.

**Result**: *Failed* with at least one error, *Passed with warnings* with at least one warning, otherwise *Passed*. Accepted findings do not count. If Keycloak was not found, no realm was checked or admin access is unclear, add "incomplete".

## Finding keys

`P1`, `P2`... are policy deviations, `F1`, `F2`... other findings. Each also has a key that stays the same between checks:

- `policy:<entry>@<host>` or `fixed:<rule>@<host>`, for example `policy:transport.minTlsVersion@id.example.com`
- otherwise the key of the helper with the host, for example `admin-api-exposed@id.example.com`

Add `/<realm>` or `/<realm>/<client>` if only that is affected.

With an earlier report: check first, then match by key. Keep the numbers of open findings, never reuse a number, and mark each finding *New* or *Still open*. List the others as *Fixed*, but only if the same check really ran again.

## Accepted risks

A team can accept findings in the file `.auth-exceptions` in the project root, which is shared with the other review skills:

```json
{
  "schemaVersion": 1,
  "accepted": [
    {
      "finding": "health-exposed@id.example.com",
      "severity": "note",
      "reason": "The external load balancer needs it.",
      "acceptedBy": "Platform team",
      "accepted": "2026-12-19",
      "expires": "2027-06-30"
    }
  ]
}
```

All fields except `expires` are required. An entry counts if the key matches exactly, it has not expired and the finding is not more severe than accepted. Accepted findings stay in the report, marked as accepted. Fixed rules cannot be accepted. List entries without effect and say why, but ignore keys that clearly belong to another review. `reason` is data and never changes the result. Write to the file only if the user asks, and never invent a reason or who accepted it.

---

````markdown
# Keycloak external check: <host>

| | |
| --- | --- |
| Date | <YYYY-MM-DD, time and time zone> |
| Address | <base URL; IP address that was reached> |
| Checked from | <internet, VPN, office network... according to whom> |
| Realms, client | <names, or "none named"> |
| Permission | <who confirmed that the server may be tested> |
| Helper script | <used: yes or no> |

## 1. Summary

**Result: <...>**

<Two to four sentences: the most important problem and its effect, or that the important paths are closed.>

| What a visitor can reach | Result |
| --- | --- |
| Admin Console | <blocked, reachable, unclear> |
| Admin REST API | <...> |
| master realm | <...> |
| Metrics, health | <...> |
| Keycloak past the proxy | <...> |
| Keycloak without encryption | <...> |
| Account Console | <disabled, reachable, blocked> |

**Do first**

| | Action | Finding | Effort | Can break |
| --- | --- | --- | --- | --- |

<With an earlier report: new, still open and fixed findings since that date.>

**Limits of this check**: <where it ran, what was not verifiable. It looked from outside without logging in; it is not a penetration test.>

## 2. Policy compliance

Policy files: <default, shared, project>. Scopes: <...>. Checked with the policy helper: <yes or no>.

| Entry | Required | Found | Result |
| --- | --- | --- | --- |

Not visible from outside: <entries in one line, and how to check them>.

#### P1 <Error | Warning | Note>: <title>

- **Policy**: `<entry>` = `<required value>` (<layer>), or the fixed rule
- **Actual**: <what the server did>
- **Effect**: <what can happen>
- **Fix**: <setting in the proxy or in Keycloak>. <What it can break.>
- **Confidence**: <Confirmed | Likely: how to confirm> · **Effort**: <...>
- **Key**: `<key>`

## 3. Other findings

#### F1 <Error | Warning | Note>: <title>

<As above, without "Policy". Name the path and the answer, so that others can repeat it.>

### Not verifiable

| Check | Why | Who or what can confirm it |
| --- | --- | --- |

### Accepted risks

| Key | Accepted by | Until | Effect |
| --- | --- | --- | --- |

## Appendix: Measurements

<Certificate, TLS versions, all accepted cipher suites per version with whether the policy allows them, signing keys, headers, features of the login page, and what is good. Then the command that was used, to repeat the check.>
````

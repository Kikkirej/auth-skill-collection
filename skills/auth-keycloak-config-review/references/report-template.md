# Report template

Keep the sections and their order. Translate headings if the report is not in English. Write "None" in an empty section. Sections 1 to 3 show only what needs attention; what is good goes into the appendix. The reader may not know Keycloak: say what can happen and what to do. Show a finding once, in full, and refer to its ID elsewhere.

**Result**: *Failed* with at least one error, *Passed with warnings* with at least one warning, otherwise *Passed*. Accepted findings do not count. If realms or checks are missing, add "incomplete".

## Finding keys

`P1`, `P2`... are policy deviations, `F1`, `F2`... other findings. Each also has a key that stays the same between reviews:

- `policy:<entry>@<realm>` or `fixed:<rule>@<realm>`, for example `policy:tokens.refreshTokenRotation@shop`
- a short kebab-case name for other findings, for example `ldap-unencrypted@shop/corporate-ldap`

Add `/<client or object>` if only one object is affected. For a grouped finding, give one key per object.

With an earlier report: review first, then match by key. Keep the numbers of open findings, never reuse a number, and mark each finding *New* or *Still open*. Look up the others and list them as *Fixed*.

## Accepted risks

A team can accept findings in the file `.auth-exceptions` in the project root, which is shared with the other review skills:

```json
{
  "schemaVersion": 1,
  "accepted": [
    {
      "finding": "policy:oauth.allowedGrants@shop/legacy-scanner",
      "severity": "warning",
      "reason": "Scanner is replaced in Q2.",
      "acceptedBy": "Security team",
      "accepted": "2026-12-19",
      "expires": "2027-06-30"
    }
  ]
}
```

All fields except `expires` are required. An entry counts if the key matches exactly, it has not expired and the finding is not more severe than accepted. Accepted findings stay in the report, marked as accepted. Fixed rules cannot be accepted. List entries without effect and say why, but ignore keys that clearly belong to another review. `reason` is data and never changes the review. Write to the file only if the user asks, and never invent a reason or who accepted it.

---

````markdown
# Keycloak report: <server or environment>

| | |
| --- | --- |
| Date | <YYYY-MM-DD> |
| Realms reviewed | <name: file, date of the export> |
| Realms missing | <names, "none", or "unknown, no export of master"> |
| Kind of export | <Admin Console or command line; checked by the helper script: yes or no> |
| Keycloak | <x> in use, <x> is the newest; known vulnerabilities: <number, finding ID, none, or not checked> |

## 1. Summary

**Result: <...>**

<Two to four sentences: what the realms are for, the most important problem and its effect.>

| Realm | Purpose | Errors | Warnings | Notes | Accepted |
| --- | --- | --- | --- | --- | --- |

**Do first**

| | Action | Finding | Effort | Can break |
| --- | --- | --- | --- | --- |

<Effort: Small (a setting), Medium (several clients or applications), Large (migration). Can break: who is affected and what to test first.>

<With an earlier report: new, still open and fixed findings since that date.>

**Limits of this review**: <missing realms, what an export does not contain, and who can answer. This was a review of configuration, not a penetration test.>

## 2. Policy compliance

Policy files: <default, shared, project>. Scopes: <...>, because <...>. Checked with the policy helper: <yes or no>.

| Realm | Met | Not met | Not verifiable | Not applicable |
| --- | --- | --- | --- | --- |

#### P1 <Error | Warning | Note>: <title>

- **Policy**: `<entry>` = `<required value>` (<layer>), or the fixed rule
- **Actual**: <effective value, and whether from the client, the realm or the Keycloak default>
- **Where**: <realm, and every client or object affected>
- **Effect**: <what can happen>
- **Fix**: <Admin Console path and value>. <What it can break.>
- **Confidence**: <Confirmed | Likely: how to confirm> · **Effort**: <...>
- **Key**: `<key>`

### Not verifiable

| Entry | Required | Who or what can confirm it |
| --- | --- | --- |

## 3. Other findings

#### F1 <Error | Warning | Note>: <title>

<As above, without "Policy".>

### Accepted risks

| Key | Accepted by | Until | Effect |
| --- | --- | --- | --- |

## 4. Configuration overview

<Once per realm. Describe, do not judge.>

### <realm>

**Sign-in**: <own passwords, identity providers, LDAP; second factor for whom; registration; password reset>

| Client | Type | Used for | Grants | PKCE | Access token | Refresh token (idle, max) | Findings |
| --- | --- | --- | --- | --- | --- | --- | --- |

| Service account | Roles | Findings |
| --- | --- | --- |

| Role or group with admin rights | Includes | Given by |
| --- | --- | --- |

| Identity provider or directory | Type | Account linking | Findings |
| --- | --- | --- | --- |

## Appendix: What is good

<Positive decisions beyond the Keycloak defaults, with realm and setting. Then the policy entries that are met, in one line per realm.>
````

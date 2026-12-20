# Report template

Keep the four numbered sections, the appendix, their order and the tables. Translate headings if the report is not in English. Text in `<...>` is for you to fill in. Write "None" in an empty section instead of removing it.

**Keep it short.** Use one line per bullet where possible, and leave out table columns and subsections that would be empty for every row, except where the template asks for "None". Add a table to section 4 only if the application has the thing; leave out the rest.

**What is good goes into the appendix.** Sections 1 to 3 show only what needs attention: no praise, no requirements that are met, no checks that passed. The one exception is the count of met entries in section 2. Section 4 describes neutrally how things work, without judging them.

The reader may not know the code or the framework. Say what can happen and what to do, in plain sentences. Show a finding once, in full, and refer to its ID elsewhere.

IDs: `P1`, `P2`... for policy deviations, `F1`, `F2`... for other findings. Findings that come from a specialised skill keep the ID of its report with a prefix, such as `spring:F2`, and are described there, not here. Keys, numbering in later reports and accepted findings: see [accepted-risks.md](accepted-risks.md). If a policy entry covers a problem, report it in section 2 only.

**Result**: *Failed* with at least one error, *Passed with warnings* with at least one warning, otherwise *Passed*. Counts include the findings of specialised skills, each problem once even if several reports contain it (see [delegation.md](delegation.md#merging-the-results)). Accepted findings do not count. Not verifiable entries do not change the result, but the summary must mention them.

**Status in section 2**: *Met*, *Not met*, *Not verifiable*, *Not applicable*. With several parts, the worst status counts; name the parts that cause it.

**Fixed rules**: signature, `iss`, `aud`, `exp` and `nonce` are validated; `alg: none` is never accepted; PKCE with S256 and no implicit flow; exact redirect URIs; no plain text or fast password hashes; no passwords, tokens or secrets in logs; no passwords shorter than 8 characters. In section 2, list only those that are not met or not verifiable; the appendix lists the met ones.

---

````markdown
# Auth code review: <application or project>

| | |
| --- | --- |
| Date | <YYYY-MM-DD> |
| Reviewed state | <branch and commit; uncommitted changes yes or no> |
| Applications | <module, language, framework and version, for each> |
| Configuration assumed for production | <environment and source> |

## 1. Summary

**Result: <Failed | Passed with warnings | Passed>**

<Two to four sentences: how users and services sign in, the most important problem and its effect.>

| | Errors | Warnings | Notes | Accepted |
| --- | --- | --- | --- | --- |
| Policy | <n> | <n> | <n> | <n> |
| Other findings | <n> | <n> | <n> | <n> |

<Accepted findings appear only in the last column.>

**Do first**

| | Action | Finding | Effort |
| --- | --- | --- | --- |
| 1 | <action> | <ID> | <Small, Medium, Large> |

### How the review was done

| Part | Reviewed with | Version | Complete | Report |
| --- | --- | --- | --- | --- |
| <module or component> | <specialised skill, or "this skill with documentation"> | <skill version> | <yes, or "incomplete: reason"> | <path of its report, or "-"> |

**Documentation used** (parts without a specialised skill): <framework, version, URL of each page that a finding relies on, newest stable version, known CVEs: finding ID, none, or not checked>

**Next steps**: <skills that fit the follow-up, at most three, each with the finding IDs. Leave out if none fits.>

### Changes since <date of the last report>

| Status | Findings |
| --- | --- |
| New | <IDs> |
| Still open | <IDs> |
| Fixed | <IDs; details in the appendix> |
| No longer found | <ID, title> |

<Without an earlier report, write "No earlier report found." instead of the table, and leave out "Status" in all findings.>

**Limits of this review**: <what was not reviewed or is not verifiable, and who can check it; parts where no specialised skill exists; documentation that could not be reached. This was a review of code and configuration, not a penetration test.>

## 2. Policy compliance

### Where the policy comes from

| Layer | Source | Used |
| --- | --- | --- |
| Default | <auth-policy skill version, path inside the skill> | Yes |
| Shared | <path or address, for git with the commit, and whether from `extends`, `AUTH_POLICY_SHARED` or the home folder> | <Yes / None found> |
| Project | <path> | <Yes / None found> |

Scopes checked: <client, api, ...> because <reason>. Scopes left out: <...> because <reason>.
Policy checked with the helper script: <yes, with result / no, because ...>

<If any: policy values weaker than the layer below, with reason and end date of the exception, or "no exception recorded".>

### Result

| Status | Entries | Fixed rules |
| --- | --- | --- |
| Met | <n> | <n> |
| Not met | <n> | <n> |
| Not verifiable | <n> | <n> |
| Not applicable | <n> | <n> |

<Count each of the fixed rules named at the top of this template once. The two numbers for "Not met" together equal the number of P findings, or say why not.>

<Met entries are listed in the appendix.>

### Fixed rules

<Only rules that are not met or not verifiable. Otherwise: "All fixed rules that apply are met.">

| Rule | Status | Evidence |
| --- | --- | --- |

### Deviations

#### P1 <Error | Warning | Note>: <short title>

- **Policy**: `<entry>` = `<required value>` (<layer>)
- **Actual**: <value or behaviour; name the framework default if nothing is set>
- **Where**: `<file>:<line>`
- **Effect**: <what can happen>
- **Fix**: <concrete change, with a short snippet if it helps>
- **Evidence**: <documentation URL and version that shows the default or the option, if the finding relies on it>
- **Confidence**: <Confirmed | Likely: how to confirm> · **Effort**: <Small | Medium | Large> · **Status**: <New | Still open>
- **Standards**: <CWE and ASVS 5.0.0 section, or "-">
- **Key**: `<key>`

<If accepted, add "(accepted)" to the title and this line first:>
- **Accepted** by <team> on <date> until <date, or "no end date">: <reason>

<Deviations found by a specialised skill: one line each with its ID and a pointer to its report. For a problem in several reports, one line with all IDs.>

### Not verifiable

| Entry | Required | Who or what can confirm it |
| --- | --- | --- |

## 3. Other findings

<Errors first, then warnings, then notes.>

#### F1 <Error | Warning | Note>: <short title>

- **Where**: `<file>:<line>`
- **Problem**: <what is wrong, and under which conditions>
- **Effect**: <what can happen>
- **Fix**: <concrete change>
- **Evidence**: <documentation URL and version, if the finding relies on it>
- **Confidence**: <...> · **Effort**: <...> · **Status**: <...>
- **Standards**: <...>
- **Key**: `<key>`

<Accepted findings as in section 2, after the open ones. Findings of specialised skills: one line each with its ID and a pointer to its report.>

### Accepted risks

| Key | Finding | Accepted by | Until | Effect |
| --- | --- | --- | --- | --- |

<Every entry in `.auth-exceptions`, for both sections. Effect: accepted, or why the entry has no effect (expired, more severe now, fixed rule, incomplete, no matching finding in any report, or not checked because its part was not reviewed in full). Without the file: "No `.auth-exceptions` found.">

## 4. Summary of the auth configuration

<For parts reviewed by a specialised skill, give a one-line pointer to its section 4 instead of repeating it.>

### How users and services sign in

<Per mechanism: type, provider or user store, registration, flow, scopes, how roles are assigned, logout. Describe what the code does.>

#### Login flow

<One diagram per login mechanism for users. Draw what this application does, not the textbook flow: leave out or mark steps that are missing, and refer to the finding. Check that the diagram is valid Mermaid.>

```mermaid
sequenceDiagram
    actor User as Browser
    participant App as <application>
    participant IdP as <identity provider>
    User->>App: GET protected page
    App-->>User: Redirect to IdP with state, nonce and PKCE challenge
    User->>IdP: Sign in
    IdP-->>User: Redirect to App with code and state
    User->>App: GET <callback path>
    App->>IdP: Exchange code with client secret and PKCE verifier
    IdP-->>App: ID token and access token
    App->>App: Validate ID token, load roles from <source>
    App-->>User: New session cookie, redirect to the page
```

### Client secrets and keys

| Secret | Used for | Stored in | Environment | Findings |
| --- | --- | --- | --- | --- |

<Where each client secret, private key and API key comes from. Never the value. "Not verifiable" if it is set outside the repository.>

### Custom authentication

<Every self-made scheme, such as API keys: which callers and paths use it, and its finding ID. "None found" if there is none.>

### Request pipeline

| Order | Layer | Matches | Does | Defined in |
| --- | --- | --- | --- | --- |

<The middleware, filters, interceptors or guards that run before a handler, in order, for each application. Name the framework's own term.>

### What is secured how

| Path or operation | Methods | Access | Enforced by | Object check | Findings |
| --- | --- | --- | --- | --- | --- |

<Access: public, signed in, or the role or scope. Enforced by: rule, annotation or decorator with file and line. Object check: yes with location, no, or not needed.>

### Roles and authorities

| Role or authority | Comes from | Grants |
| --- | --- | --- |

### What each role can do

| Function or path | Anonymous | <role> | <role> |
| --- | --- | --- | --- |
| <function> | - | read | read, change |

<One column per role, one row per function. Use "-" for no access and "own" for access to own objects only. Below the table: roles that are never assigned or never checked.>

### Outgoing calls

| Target | Purpose | Authentication | Acts as | Encrypted | Defined in | Findings |
| --- | --- | --- | --- | --- | --- | --- |

<Acts as: the user (token passed on or exchanged) or the application.>

### Audit logging

| Event | Logged | Where it goes | Details recorded | Evidence |
| --- | --- | --- | --- | --- |

<One row per event in the policy entry `audit.events`, plus other security events the app logs. Logged: yes, no, or not verifiable.>

### Differences between environments

| Setting | <development> | <test> | <production> | Assessment |
| --- | --- | --- | --- | --- |

<Security settings that differ, only. Never secret values. Assessment: intended, or the finding ID.>

### Sessions, tokens and headers

| Setting | Effective value | Source |
| --- | --- | --- |

## Appendix: What is good

### Positive findings

| | What is good | Why it matters | Where |
| --- | --- | --- | --- |
| G1 | <concrete protection or decision> | <what it prevents> | `<file>:<line>` |

### Fixed since the last report

| Finding | What changed |
| --- | --- |
| <ID, title> | <change, with file and line> |

<Leave this part out if there is no earlier report.>

### Policy requirements that are met

| Entry or fixed rule | Actual | Evidence |
| --- | --- | --- |

<Only entries that the application fulfils through its own code or configuration.>

Met by framework defaults: <entries in one line, separated by commas, with the documentation that states the default>.

### Not applicable

<One line per reason, not per entry: "No native app: `oauth.allowHttpLoopbackRedirect`".>
````

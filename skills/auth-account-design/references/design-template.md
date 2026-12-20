# Design document template

Keep the numbered sections and their order. Text in `<...>` is for you to fill in. Write "None" in an empty section instead of removing it. Leave out columns that are empty for every row.

Readers are developers, support staff and the people who own the product, and may not know the terms. Write plain sentences and explain a term once. Say why, not only what. Mark every assumption and every open question.

---

````markdown
# Account design: <system>

| | |
| --- | --- |
| Date | <YYYY-MM-DD> |
| Status | <Draft, Agreed, Implemented> |
| Policy | <path or "default policy", version> |
| Written for | <team or role> |

## 1. Summary

<Four to six sentences: how people sign in, how they get back in after a loss, the most important decision, cases that still fail, and the biggest open question.>

## 2. Context

| | |
| --- | --- |
| Identity provider | <product, or own implementation with the reason> |
| Clients and domains | <web, mobile, domains> |
| Today | <existing users, factors, passwords> |
| What an attacker gains | <text> |

| Group | Who | Number | Risk |
| --- | --- | --- | --- |
| <customers> | <text> | <about> | <low, medium, high, with the reason> |

**Assumptions**

- <assumption>

## 3. Sign-in

| Group | Main way | Fallback | Second factor | Phishing-resistant |
| --- | --- | --- | --- | --- |
| <group> | <passkey, company login, ...> | <text> | <required, optional, part of the passkey> | <yes, no, with fallback> |

<Why, in the users' terms, and one alternative that was considered. Passkey decisions: RP ID, user verification, number per account. Password rules if there are passwords.>

### Enrolment and migration

<When users are asked, what protects the enrolment, the date from which it is required, and what happens to those who do nothing.>

### Step-up

| Action | Needs | Login not older than | Checked where |
| --- | --- | --- | --- |
| <change email address> | <which factor> | <time> | <component, claims> |

### Protection against guessing

<Limits, delays, same answers for unknown accounts, notifications.>

## 4. Recovery

| Lost | Group | Way back | What an attacker would need | As strong as the login? |
| --- | --- | --- | --- | --- |
| Password | <group> | <steps> | <proofs> | <yes, no> |
| Second factor or passkey | | | | |
| Everything | | | | |

<Mermaid diagram of the recovery if it has more than three steps.>

**Help desk:** <what support may do, how it checks callers, who approves, what is logged.>

**Emergency access:** <accounts, storage, alarm, test.>

## 5. Identities and life cycle

| Topic | Design |
| --- | --- |
| Key of an account | <internal ID; external identities by issuer and subject> |
| Sign-up and verification | <text> |
| Linking and unlinking | <rules> |
| Change of address | <steps> |
| Notifications | <events and channels> |
| Deactivation and deletion | <trigger, time, what is kept> |

## 6. Cases

| # | Case | Group | What happens | Result |
| --- | --- | --- | --- | --- |
| 1 | <Phone lost> | <group> | <steps in one or two sentences> | <Passes, Fails, Accepted by name> |

## 7. Policy compliance

| Entry | Policy value | Design | Status |
| --- | --- | --- | --- |
| `recovery.requireMfaOnReset` | <value> | <how> | <Met, Deviates, Open> |

Statuses: *Met*, *Deviates*, *Open*, *Not applicable*. Describe each deviation with the entry, the reason and who accepted it.

## 8. Tests and rollout

<Tests for the cases above that can be automated, such as a reset without the second factor, linking with an unverified address or a step-up with an old login. Order of the rollout, numbers to watch (failed logins, recoveries, support cases), and how to go back.>

## 9. Open questions and next steps

| | Question or step | Owner |
| --- | --- | --- |
| 1 | <text> | <who> |

Next steps: <provider settings or the setup skill for the framework, if any; review the result with `auth-code-review`>
````

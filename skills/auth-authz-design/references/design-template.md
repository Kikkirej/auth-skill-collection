# Design document template

Keep the numbered sections and their order. Text in `<...>` is for you to fill in. Write "None" in an empty section instead of removing it. Leave out columns that are empty for every row.

The reader may be a developer, an architect or the person who owns the rules, and may not know the framework. Write plain sentences. Say why, not only what. Mark every assumption and every open question.

---

````markdown
# Authorization design: <system>

| | |
| --- | --- |
| Date | <YYYY-MM-DD> |
| Status | <Draft, Agreed, Implemented> |
| Policy | <path or "default policy", version> |
| Written for | <team or role> |

## 1. Summary

**Recommended model: <rbac | abac | rebac | hybrid>**, decided <in the service | by an engine: name>.

<Three to five sentences: who may do what in this system in one paragraph, the main idea of the model, the most important decision and the biggest open question.>

## 2. Context

| | |
| --- | --- |
| Actors | <people, services, on-behalf-of> |
| Resources | <list> |
| Tenants | <single, multi; users in several; own roles per tenant yes or no> |
| Identity provider and tokens | <issuer, claims used> |
| Existing parts | <gateway, framework, language> |

**Assumptions**

- <assumption>

## 3. Model

<Why this model, in the user's terms. One alternative considered and why it was not chosen. What would change the recommendation.>

### Permissions

| Permission | Meaning |
| --- | --- |
| `<resource>:<action>` | <text> |

### Roles and rules

| Permission | <role 1> | <role 2> | Condition |
| --- | --- | --- | --- |
| `<permission>` | yes | | <tenant, owner, team, status> |

### Tenants

<Where the caller's tenant comes from, how it is bound to every query, how cross-tenant access works.>

### Roles: source and freshness

<Source (`idp_claims`, `application`, `directory`), claim names, who changes roles, how a revoked role stops working and how long it takes.>

## 4. Decisions and enforcement

<Mermaid diagram of the decision flow if it has more than two steps.>

| Layer | What it decides | Where in the system |
| --- | --- | --- |
| <gateway, endpoint, object, data> | <text> | <component> |

**If a decision cannot be made:** <deny, and what the user sees>

**Engine:** <plain code, framework, name and version, with the reason; where it runs; how rules are tested and released.>

## 5. Privileged access, review and audit

| Topic | Design |
| --- | --- |
| Who grants roles | <text> |
| Temporary admin access | <duration, approval> |
| Access review | <interval, who> |
| Logged decisions | <events> |

## 6. Policy compliance

| Entry | Policy value | Design | Status |
| --- | --- | --- | --- |
| `authorization.denyByDefault` | <value> | <how> | <Met, Deviates, Open> |

Statuses: *Met*, *Deviates*, *Open*, *Not applicable*. Describe each deviation with the entry, the reason and who accepted it.

## 7. Tests

<Matrix tests for denied cells, cross-tenant tests, staleness test, route coverage test, as they apply.>

## 8. Open questions and next steps

| | Question or step | Owner |
| --- | --- | --- |
| 1 | <text> | <who> |

Next steps: <implement with the setup skill for the framework, if any; review the result with `auth-code-review`>
````

---
name: auth-authz-design
description: Design the authorization of a system, and write the design as a Markdown document. Helps choose between RBAC, ABAC and ReBAC (or a mix), models roles, permissions, resources and tenants with consistent names, decides where roles and permissions come from (identity provider claims, application, directory) and where each decision is enforced, and picks an engine if one is needed (OpenFGA, Cedar, OPA, Casbin or plain code). Checks the design against the authorization entries of the auth policy. Use when starting a new application or API, adding multi-tenancy, replacing hard-coded role checks, or deciding how to model who may do what. Not for reviewing existing code (use auth-code-review) or for login and token flows (use auth-oidc-basics).
metadata:
  version: 1.0.0
---

# Authorization design

Help the user decide how access control works in their system before it is built or changed, and write the result as one design document. Ask questions first, recommend one model with reasons, and keep the design as small as the problem allows.

## Policy

Policy scope: api
Policy keys: authorization, audit.events

Before giving advice, resolve the policy as described in [auth-policy](../auth-policy/SKILL.md#using-the-policy-from-another-skill) and read, check and report only the entries listed here. Its values override numbers in this skill. A design must not contradict the policy: if the user wants something stricter, fine; if they want something weaker, say which entry it breaks and let them decide (the report records an accepted deviation, it does not hide it). If `auth-policy` is not installed, say so in the document and mark the policy section as not checked.

## References

- [references/models.md](references/models.md): RBAC, ABAC, ReBAC and hybrids, how to choose, and the engines
- [references/modelling.md](references/modelling.md): naming, roles versus permissions, tenants, where decisions are enforced, stale permissions, testing
- [references/design-template.md](references/design-template.md): structure of the design document

Read all three before you recommend anything.

## Ground rules

- **Design, not code review.** Do not rate existing code. If the user has an application, read it only to learn what resources, actors and rules exist; send findings to `auth-code-review`.
- **Deny by default, enforce on the server.** Every design states where each decision is enforced. A check that exists only in the user interface is not part of the design.
- **Authentication is not authorization.** A valid token proves who the caller is. The design says what that identity may do with which object.
- **Keep it simple.** Recommend the simplest model that covers the stated rules and the rules that are sure to come. Do not recommend a policy engine or a graph store for five roles and one tenant.
- **No secrets or real data.** Use placeholders in examples (`example.com`, `acme`, `user-1`).
- **Do not decide business rules.** Ask who may do what. If the user does not know, write it as an open question; do not invent permissions.

## Workflow

### 1. Learn the system

Read the project if there is one (README, API definitions, routes, existing role checks, data model). Then ask for what is still missing, in one message and with a suggested answer where you can:

- **Actors**: people (customers, staff, admins), services, and who acts on behalf of whom.
- **Resources and actions**: what is protected (documents, orders, projects, tenants) and what can be done with it.
- **Rules**, in the user's words: "an editor can change documents of their team", "support can read, never delete", "a customer sees only their own orders".
- **Tenants**: one organisation or many? Can a user belong to several? Can tenants define their own roles?
- **Sharing and delegation**: does a user share one object with another user, or hand rights on?
- **Scale and change**: number of users, resources and roles, how often rules change, who changes them (developers, admins, tenants).
- **Existing parts**: identity provider and how it gives roles or groups, API gateway, framework, language.
- **Needs**: audit of "who could see this?", temporary admin access, regulatory limits, offline or mobile decisions.

If the answers are thin, continue with the stated assumptions and list them in the document.

### 2. Choose the model

Follow [models.md](references/models.md#choosing). Recommend one model (`rbac`, `abac`, `rebac` or `hybrid`, the values used by the policy entry `authorization.model`) and say why in the user's terms. If the policy fixes the model, either follow it or show the deviation.

Name one alternative that you considered and why it lost. Say what would make you change the recommendation (for example "if users start sharing single documents, add relationships").

### 3. Model it

Following [modelling.md](references/modelling.md):

1. List the **resources, actions and actors**.
2. Define the **permissions** (`resource:action`) first, the **roles** second, as named bundles of permissions. Code checks permissions, never role names.
3. Build the **matrix**: which role gets which permission, and which conditions or relationships narrow it (own objects, same tenant, same team, status).
4. Define the **tenant boundary**: where the tenant comes from (token claim, path, lookup), and how every query and check is bound to it.
5. Decide the **source of roles** (`authorization.roleSource`): identity provider claims for coarse roles that change rarely; the application for roles that tenants or admins manage; a directory for company-wide groups. Say how a revoked role stops working (`authorization.maxPermissionStaleness`, and the access token lifetime of the identity provider, which is not part of this scope).
6. Decide the **enforcement points**: gateway (coarse: is the caller allowed to call this API at all), service (endpoint and object level), data layer (tenant filter). Every object-level rule is enforced in the service or the data layer.
7. Decide **privileged access**: who may grant roles, how admin rights are limited in time (`authorization.privilegedAccessMaxDuration`), how access is reviewed (`authorization.accessReviewInterval`).
8. Decide **audit**: which decisions are logged (at least denials and role changes, see `audit.events`), with what, and without personal data that is not needed.

Draw the decision flow as a Mermaid sequence or flow diagram if it has more than two steps.

### 4. Choose how to decide (engine or code)

Use [models.md](references/models.md#engines). Default to plain code with a small, central authorization module when rules fit a table. Recommend an engine only for a reason you can state: rules change without a release, many services must agree, relationships are deep, or auditors need to read the rules. Give the shape of the integration (library, sidecar, service), the latency and failure behaviour (what happens when the engine is down: deny), and how rules are tested and versioned.

### 5. Check against the policy

For each entry in scope (`authorization.*`, `audit.events`), say whether the design meets it, deviates from it or leaves it open. `denyByDefault`, `enforceServerSide`, `requireObjectLevelChecks` and `requireTenantIsolation` must be met by the design itself, not left to later.

### 6. Write the design document

**Always write the document**, also if questions are open or the user asked only for a recommendation. An answer in the chat does not replace it. Use the [design template](references/design-template.md). Write to the path the user names, otherwise to `auth-authz-design.md` in the project root (or `docs/` if the project has one). If the file exists, read it first, treat it as the earlier design and ask before replacing it, or add the date to the name. Write in the language the user uses.

Then tell the user in a few lines: the recommended model, the three decisions that matter most, what is still open, and where the document is. Offer the next steps: implement it (the setup skill for their framework, if one exists in this collection), then check the result with `auth-code-review`.

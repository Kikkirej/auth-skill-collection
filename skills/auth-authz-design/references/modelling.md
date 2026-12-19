# Modelling guide

## Names

- **Permissions** are `resource:action` in lower case: `order:read`, `order:cancel`, `project:member.add`. Use a few verbs consistently (`read`, `create`, `update`, `delete`, plus domain verbs such as `approve`, `export`). Split `read` from `export` when export is bulk or sensitive.
- **Roles** are job-like nouns: `viewer`, `editor`, `billing-admin`. A role name says who, not what.
- **Code checks permissions**, never role names (`can(user, "order:cancel", order)`, not `user.role == "admin"`). Then roles can change without a release.
- No wildcards in grants (`*`, `order:*`) unless the policy allows it (`authorization.allowWildcardPermissions`). A super-admin is a named role with an explicit list.
- Keep role and permission names stable. Renaming is a migration of data and tokens.

## The matrix

Give the user a table they can check with the people who own the rules:

| Permission | viewer | editor | admin | Condition |
| --- | --- | --- | --- | --- |
| `document:read` | yes | yes | yes | same tenant |
| `document:update` | | yes | yes | same tenant, and own team |
| `document:delete` | | | yes | same tenant, status is not `locked` |

Every "yes" has a condition column: at least the tenant. Empty cell means denied.

## Tenants

- The tenant of the **caller** comes from the verified token or the session, never from a request parameter. A tenant in the path or body is compared with the caller's tenant.
- The tenant of the **object** comes from the database. Every query is filtered by tenant, ideally in one place (repository base class, row-level security, a mandatory query parameter).
- Cross-tenant access (support staff, partners) is a separate, named, audited permission with an expiry, not a role that skips the filter.
- A user in several tenants has a role per tenant. The active tenant is chosen explicitly and checked on every request.
- IDs of other tenants' objects return the same answer as non-existing ones (usually 404), so that existence is not revealed.

## Where to enforce

| Layer | Decides | Notes |
| --- | --- | --- |
| Gateway or middleware | May this caller reach this API or route at all (valid token, audience, coarse scope or role) | Fast and coarse. Not enough on its own. |
| Service, endpoint | May this role call this operation | Declarative, close to the handler. |
| Service, object | May this caller act on **this** object | Load the object, then check owner, tenant, team, status. Missing this is the most common authorization bug (IDOR, BOLA). |
| Data layer | Never return other tenants' rows | Defence in depth: tenant filter, row-level security. |
| User interface | Hide what the user cannot use | Convenience only; never a control. |

List operations (search, export, reports) need the filter built into the query, not a check after the fact. Batch and background jobs run with their own identity and the same checks.

## Roles and tokens

- Coarse roles may come as claims. Name the claim, the issuer, and who sets it. Validate `iss` and `aud` before trusting any claim.
- A token carries a snapshot. A revoked role works until the token expires or the application asks again, so the token lifetime must fit `authorization.maxPermissionStaleness`. For faster revocation, check the role in the application's own store on sensitive operations.
- Do not put a long list of permissions or object IDs into a token; look them up.
- Do not use the token's `scope` as the user's permissions (see [models.md](models.md#model-details)).

## Privileged access

- Granting roles is itself a permission, held by few. Nobody grants themselves a higher role.
- Admin access that is needed rarely is temporary (`authorization.privilegedAccessMaxDuration`), requested, and logged.
- Access is reviewed at the policy's interval (`authorization.accessReviewInterval`): who has which role, who still needs it, and an owner for each review. The design says who produces the list and who signs it off.
- Break-glass accounts are separate, alarmed and reviewed after use.

## Audit

Log decisions that matter, with who, what, which object, the result and the reason or rule: all denials of authenticated callers, role and permission changes, grants and revocations, cross-tenant and admin access. Use the events in the policy entry `audit.events`. Do not log tokens or the content of the objects.

## Failure behaviour

- Cannot reach the engine or the role store: deny.
- Unknown role, unknown permission, missing tenant: deny.
- Rules that fail to load: keep the last good version and alert, or deny; decide it and write it down.

## Testing the design

- A test for every cell of the matrix that is **denied**, not only those that are allowed.
- A cross-tenant test per resource: the caller of tenant A asks for an object of tenant B.
- A test that a changed or revoked role stops working within the allowed staleness.
- Property: every endpoint is covered by a rule. A test that lists all routes and fails on one with no authorization rule catches the forgotten endpoint.

## Migration from hard-coded checks

1. Inventory the existing checks (search for role names in code, annotations, middleware and front-end guards).
2. Derive permissions from what each check protects.
3. Introduce the central `can(...)` function and move the checks one by one, with the old behaviour as test.
4. Only then change the model, engine or source of roles.

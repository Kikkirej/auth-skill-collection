# Access control models

## Choosing

Start with the rules the user stated, not with the model.

| If the rules look like | Use | Because |
| --- | --- | --- |
| "Admins can do X, editors can do Y", few roles, same for everyone | **RBAC** | Simple, easy to explain and audit. |
| "Only while the order is open", "only from the office network", "only if the amount is below the limit", "only for records of the same department" | **ABAC** (or RBAC plus conditions) | The decision depends on attributes of user, object or context. |
| "The owner of a folder can share it", "members of a team can see its projects", "a manager sees what her reports see" | **ReBAC** | The decision follows relationships between users and objects, often through several steps. |
| A mix | **hybrid** | Typical: RBAC for what a user may do in general, plus an object-level condition (owner, tenant, team). |

Rules of thumb:

- **Start with RBAC and add conditions in code** (`own`, `same tenant`) before leaving RBAC. Most systems end up as a hybrid.
- **Role explosion** (roles such as `editor-eu-finance-readonly`) is the sign that attributes or relationships are missing. Do not multiply roles; add the attribute or relationship.
- **Sharing single objects between users** means ReBAC, or a list of grants per object. Roles cannot express it.
- **Per-tenant custom roles** are RBAC where roles are data, not code. Store them in the application, not at the identity provider.
- **Few rules that never change** need no engine. Plain code is easier to read and to test.

Map the result to the policy value `authorization.model`: `rbac`, `abac`, `rebac` or `hybrid`.

## Model details

**RBAC.** Users have roles, roles have permissions. Variants: hierarchical roles (an admin includes an editor, keep the hierarchy shallow), roles per tenant (a user is `editor` in tenant A and `viewer` in B; the role is always bound to a scope). Check permissions in code, not role names.

**ABAC.** A rule is a function of subject, resource, action and environment attributes. Good for conditions, hard to answer "who can see this?". Keep the attribute list small and name the source of each attribute (token, database, request). Attributes from the client are never trusted for the decision.

**ReBAC.** Relationships are tuples such as `document:readme#viewer@user:anne` and `folder:docs#parent@document:readme`. Permissions follow the relationships. Good for sharing, folders, teams and organisations; also answers "who can see this?" and "what can this user see?". Needs a store and consistency rules for the tuples.

**Beyond the user.** Services also need authorization: a service has its own identity and its own narrow permissions. A service acting for a user carries the user's identity as well (token exchange or a forwarded token), and the decision considers both. Never use a service's broad rights to answer a user's request without checking the user.

**Scopes are not permissions.** OAuth2 scopes limit what a client may ask the API for in the name of a user. They do not say what the user may do. The effective right is the intersection of what the user may do and what the token's scope allows.

## Engines

| Option | Fits | Watch for |
| --- | --- | --- |
| **Plain code** in one authorization module | A few roles, simple conditions, one service | Checks spread across controllers; keep one place and test the matrix. |
| **Framework support** (method security, policies, guards) | Roles and simple object checks inside one application | Annotations on the wrong layer; check the object, not only the endpoint. |
| **OpenFGA** (or another Zanzibar-style store such as SpiceDB) | ReBAC, sharing, folders, teams, "who can see this?" | Needs a service and tuple writes kept in step with your data; consistency modes. |
| **Cedar** | Readable ABAC and RBAC policies, can be analysed, embedded as a library | Schema and entity data must be supplied per request. |
| **OPA** (Rego) | Many services and gateways need the same policy; infrastructure and API policies | Rego is a language of its own; keep data small, decide where it runs. |
| **Casbin** | RBAC and ABAC in an application library | Model file and policy storage; keep to simple models. |
| **Identity provider authorization** (for example roles and groups in tokens, Keycloak authorization services) | Coarse roles that change rarely | Tokens go stale until they expire, token size limits, hard to express object-level rules. |

Always state: where the decision runs, what happens when it cannot be made (**deny**), how long a changed permission takes to take effect, how rules are tested and how rule changes are reviewed and released.

Check the current version and documentation of any engine you recommend; do not rely on memory.

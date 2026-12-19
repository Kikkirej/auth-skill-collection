# Checks beyond the policy

Levels are for production realms. If a policy entry covers the same problem, report it there only.

## Administration

- **Applications in `master`**: own clients or ordinary users belong in their own realm. Accounts in `master` can control every realm. Warning.
- **Admin roles given too widely**: look for roles of `realm-management`, and in `master` the roles `admin`, `create-realm` and those of the `<realm>-realm` clients, in
  - `defaultRole` and its composites, or `defaultGroups`: every user becomes an administrator. Error.
  - composites of ordinary roles, and `realmRoles` or `clientRoles` of `groups`. Warning, or error if the name hides it.
  - service accounts (`users` in the export). `realm-admin`, `manage-realm`, `manage-users`, `manage-clients` or `impersonation` for a service that needs less: error if the client is public-facing or uses a shared secret, otherwise warning. Propose the smallest role, such as `view-users`.
- **Impersonation**: the role `impersonation` outside the built-in admin roles. Warning.
- **Who holds admin roles** is not in an Admin Console export. Ask, and ask whether the temporary first administrator was removed.

## Clients

Skip disabled clients, except for a note that they can be deleted.

- **`webOrigins` contains `*`**: any website may read responses with a token. Warning; error together with a public client and a wildcard redirect URI.
- **`fullScopeAllowed` is `true`** for own clients: each token carries all roles of the user, also for other applications. Warning if the client is public, belongs to a third party or the realm has admin roles in use; otherwise note. On by default for new clients, so group them.
- **Public client that could be confidential**: an app with a server should authenticate. Confidential client for a browser or native app: its secret is not secret. Ask which kind it is. Warning.
- **Service account and user login in one client**: a stolen secret opens both. Note.
- **Audience missing**: an API can only check `aud` if an `oidc-audience-mapper` (or a client role through `oidc-audience-resolve-mapper`) puts it in the token. No API audience for a client that calls APIs: warning.
- **Fixed roles and claims**: mappers of type `oidc-hardcoded-role-mapper` or `oidc-hardcoded-claim-mapper` give every user the same right. Judge the value. Error for an admin role.
- **Claims from attributes the user can edit**: a mapper puts a user attribute, such as `tenant` or `role`, into a token, and the user may change it. See "Accounts". Error if an application uses it for access.
- **Weaker login for one client**: `authenticationFlowBindingOverrides` points to a flow without the second factor that the realm requires. Error.
- **Signing**: `user.info.response.signature.alg`, `id.token.signed.response.alg` or `request.object.signature.alg` set to `none`. Warning.
- **Token exchange or authorization services** enabled without use: note. With `authorizationSettings`, a `policyEnforcementMode` of `PERMISSIVE` or `DISABLED`: error.
- **SAML**: `saml.client.signature` `false` (requests unsigned): warning. Neither `saml.server.signature` nor `saml.assertion.signature` `true`: error. `saml.signature.algorithm` with SHA1: warning. `saml.allow.ecp.flow` `true` without use: note.
- **Leftovers**: names such as `test` or `demo`, localhost addresses or example domains in production. Warning if the client is enabled and the domain is not under your control.

## Anonymous client registration

`components["org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy"]`, `subType` `anonymous`. Without the policy *Trusted Hosts*, or with both of its checks `false`, anyone can register clients. Error. *Consent Required*, *Full Scope Disabled* or *Max Clients* removed: warning.

## Second factor

Read the flow named by `browserFlow` and follow every `flowAlias`.

- The built-in flow asks for a second factor **only if the user has set one up** (`conditional-user-configured`). Nobody is forced to. If the policy requires a factor, this is not met.
- It is enforced if the factor step is `REQUIRED` in a flow that always runs, or runs on the condition `conditional-user-role` with the admin role. A required action with `defaultAction` `true`, such as `CONFIGURE_TOTP`, reaches only new users.
- `ALTERNATIVE` steps next to each other: the weakest one decides. A `REQUIRED` step on the same level disables `ALTERNATIVE` ones.
- Check the other ways in as well: `directGrantFlow` (if any client allows the password grant), flows of identity providers (`postBrokerLoginFlowAlias`), `resetCredentialsFlow`, and client-specific flows. A second factor in the browser only is an error if another way avoids it.
- Login through an identity provider: whether it asks for a second factor is not verifiable here. Say who to ask.

## Accounts

- **`registrationAllowed`**: may anyone create an account? Ask if it is intended. Together with default roles that grant access: error. Without `verifyEmail`: warning.
- **`verifyEmail` off** while applications identify users by email: error, otherwise warning.
- **`duplicateEmailsAllowed`**: warning. `editUsernameAllowed`: warning if applications use the username as an identifier.
- **Attributes users may edit**: `kc.user.profile.config` in `components["org.keycloak.userprofile.UserProfileProvider"]` contains JSON. `unmanagedAttributePolicy` `ENABLED` lets users set any attribute; also check attributes with `user` under `permissions.edit`. Error if a mapper or application uses one for access, otherwise warning. If the component is missing, the default profile applies.
- **`offline_access` as a default role** without need: warning, because any user can then get long-lived tokens for clients that offer the scope.

## Identity providers

For each enabled entry in `identityProviders`:

- **`trustEmail` with automatic linking**: `firstBrokerLoginFlowAlias` leads to a flow with `idp-auto-link`, or without confirmation by email or password. Someone who controls an address at the provider takes over the local account. Error.
- **`trustEmail`** for a provider that does not verify addresses: warning.
- **Multi-tenant providers**, for example Microsoft with `common` or any Google account: anybody can sign in unless restricted. Error if unintended; ask.
- **SAML**: `validateSignature` or `wantAssertionsSigned` not `"true"`: error.
- **Mappers** that give a fixed role or copy roles: who decides about them at the other side? Admin roles: error.
- **`storeToken`** with `addReadTokenRoleOnCreate`: users can read stored tokens of the other provider. Warning if not needed.
- Any `http://` address: error.

## LDAP and Kerberos

`components["org.keycloak.storage.UserStorageProvider"]`:

- `connectionUrl` with `ldap://` and `startTls` not `"true"`: passwords cross the network unencrypted. Error.
- `bindDn` is an administrator of the directory: warning. `editMode` `WRITABLE` without need: warning.
- `trustEmail` `"true"`: only if the directory verifies addresses. Note.
- Group or role mappers that lead to admin roles: the directory decides who administers Keycloak. Note, so that it is known.

## Mail, pages and events

- `smtpServer` without `ssl` or `starttls` `"true"`: reset links are sent unencrypted. Warning.
- `browserSecurityHeaders`: empty `contentSecurityPolicy` or `xFrameOptions`, or `frame-ancestors` with foreign addresses or `*`: error if login pages can be framed by anyone, otherwise warning.
- `attributes.frontendUrl` with `http://`: error.
- Events off (`eventsEnabled`, `adminEventsEnabled` are off in a new realm): covered by `audit.events`. Check `eventsListeners` too: the default `jboss-logging` writes successful events only at debug level, so successful logins are usually missing in the log.

## Secrets

- Plain text secrets reported by the helper in custom attributes or mappers: warning. They are shown to every administrator who may view the realm, and fixed claims also end up in tokens, then error. Fix: move the secret out of Keycloak and replace it.
- An export with secrets in version control: error. Deleting the file is not enough, because it stays in the history.

# Identities and the life of an account

## Identifiers

- Every account has an internal, random ID that never changes and is never reused. All data refers to it.
- An external identity is the pair of **issuer and subject** (`iss`, `sub`). Never find an account by email address, user name or phone number from a token: they change, are reused, and some providers let users or tenant admins set them without proof.
- One account has many identities and factors: keep them in their own table, each with type, date added and last use.
- The sign-in name can be an email address, but it is an attribute, not the key. Compare addresses in one normalised form, and do not treat different addresses as equal by provider-specific rules (dots, plus signs).

## Sign-up

- An address counts only after it was verified. Until then the account can do nothing that depends on it, and it does not block the address for its real owner.
- When the address is verified for an account that existed unverified, remove sessions, passwords, identities and factors that were added before. Otherwise somebody who signed up first keeps a way in.
- Ask only for data that is needed. Protect sign-up against automated use.
- By invitation: the link is single use and short-lived, and it is bound to the invited address or company.

## Linking identities

| Situation | Do |
| --- | --- |
| Signed-in user adds another login | Step-up, then sign in at the other provider, then link. The normal case |
| New external login with an address that an account already has | Do not link silently. Ask the user to sign in to the existing account first, then link |
| Automatic link | Only if the provider is responsible for this mail domain (the company's own provider, configured for this customer), says that the address is verified, and the account's address is verified too. Never for admins |
| Identity is already linked to another account | Refuse. Merging is a separate, described process |
| Removing an identity | Step-up. Never the last way in |

Bind company logins to the tenant: a login from the provider of customer A can only reach accounts of customer A, whatever address it claims. Check who owns a mail domain before you route logins by it.

Linking and unlinking are logged and sent as a notification. The link request needs its own `state`, bound to the session, so that nobody can attach their identity to someone else's account.

## Changing the email address or phone number

1. Step-up.
2. Verify the new address.
3. Tell the old address, with a link to object that works for some days.
4. Only then switch. During the objection period, the new address alone cannot recover the account.

If the old mailbox is gone, this is a recovery, not a change.

## Notifications

Send one for: new factor, removed factor, password or address changed, recovery started and finished, recovery code used, identity linked, login from a new device (`recovery.notifyOnCredentialChange`, `loginProtection.notifyOnNewDevice`).

- Send to **all** verified channels, also to the one that was just replaced.
- Say what happened, when and roughly where, and how to react. No codes or tokens, and no login link that trains people to click.
- The "this was not me" path must work for someone who is locked out already.

## Sessions

Show the user their active sessions and devices, and let them end one or all. Changes of password or factor end the others. Lifetimes belong to the application and provider, outside the scope of this design; name who decides them.

## The end of an account

- **Deactivate first**: sign-in, sessions, refresh tokens, API keys and app passwords stop at once. Then delete after the agreed time.
- **Staff and company customers**: the source is the directory or HR system, by SCIM or similar. Single sign-on alone does not end existing sessions or local passwords. Say how long it takes.
- **Deletion by the user**: step-up, a short time to undo, then delete factors, identities and personal data. Name what must be kept, and why. Ask the person responsible for data protection.
- **Inactive accounts**: `privacy.inactiveAccountMaxAge`. Warn first. Remember that people come back for invoices.
- A deleted user name or address is not given to someone else together with old data or rights.

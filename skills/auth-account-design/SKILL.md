---
name: auth-account-design
description: Design how people get, use, recover and lose their accounts, and write the design as a Markdown document. Covers sign-up, passkeys, passwords, multi-factor authentication, step-up for sensitive actions, recovery after a lost device or password, linking of social and company logins, help desk resets, changes of email address, notifications and account deletion. Plays through cases such as a lost phone or a stolen mailbox, to find ways around the login. Checks the design against the account entries of the auth policy. Use when adding or replacing a login, introducing passkeys or MFA, planning a password reset or account recovery, or deciding how to link identities. Not for roles and permissions (use auth-authz-design), for reviewing existing code (use auth-code-review) or for a login that fails (use auth-login-debug).
metadata:
  version: 1.0.0
---

# Account design

Help the user decide how accounts work over their whole life, before it is built or changed, and write the result as one design document. An account is only as strong as the weakest way into it, so design sign-in, recovery and help desk together.

## Policy

Policy scope: account
Policy keys: password, mfa, loginProtection, recovery, audit.events, privacy.inactiveAccountMaxAge

Before giving advice, resolve the policy as described in [auth-policy](../auth-policy/SKILL.md#using-the-policy-from-another-skill) and read, check and report only the entries listed here. Its values override numbers in this skill. If the user wants something weaker than the policy, say which entry it breaks and let them decide; the document records the deviation, it does not hide it. If `auth-policy` is not installed, say so in the document and mark the policy section as not checked.

## References

- [references/sign-in.md](references/sign-in.md): choosing factors, passkeys, passwords, MFA enrolment, step-up
- [references/recovery.md](references/recovery.md): lost password, lost factor, help desk, and the cases to play through
- [references/identities.md](references/identities.md): identifiers, linking, email changes, notifications, the end of an account
- [references/design-template.md](references/design-template.md): structure of the design document

Read all four before you recommend anything.

## Ground rules

- **Do not build what the provider has.** If an identity provider is in use or planned, design with its features and settings. Recommend own password storage or passkey code only for a reason you can state.
- **Recovery is a login.** A recovery path must not be weaker than the sign-in it replaces. If someone with access to the mailbox alone can get in, the second factor protects nothing.
- **Nobody is locked out for good by design.** Every user has at least two independent ways in, or a described recovery.
- **The server decides.** Factors, step-up and recovery are enforced on the server or at the provider, never only in the user interface.
- **Design, not code review.** Read an existing project only to learn what exists. Send findings to `auth-code-review`.
- **Do not decide for the business.** Who the users are, how much friction is acceptable and what law applies are questions for the user. Write open ones down; do not give legal advice.
- **No real data.** Use placeholders (`example.com`, `user-1`).

## Workflow

### 1. Learn the situation

Read the project and the provider's configuration if there are any. Then ask for what is missing, in one message, with a suggested answer where you can:

- **Users**: customers, staff, admins, partners; children or people with disabilities; shared devices; people without a smartphone.
- **What an attacker gains** from one account: money, health or company data, nothing much. What an admin account can do.
- **Sign-in today**: provider, passwords, social or company login, existing users and their factors.
- **Clients**: web, mobile apps, several domains or brands.
- **Support**: is there a help desk? What may it do today when someone cannot get in?
- **Rules**: law, customer contracts, a required assurance level.

If answers are thin, continue with stated assumptions and list them in the document.

### 2. Group the users

Make as few groups as possible, usually two or three (for example customers, staff, admins). Every later decision is made per group. Company users who sign in at their employer's provider get their factors, resets and lockout there: the design covers only linking, step-up and what happens when they leave.

### 3. Design the sign-in

Follow [sign-in.md](references/sign-in.md). For each group decide:

1. the **main way in** and the **fallback**. Recommend passkeys first, with a migration path, unless a stated reason speaks against it.
2. **second factors**: who needs one (`mfa.requiredFor`), which (`mfa.allowedMethods`), who needs a phishing-resistant one (`mfa.phishingResistantFor`)
3. **password rules**, only if passwords stay (`password.*`)
4. **enrolment**: when the user is asked, and what stops an attacker with a stolen password from enrolling their own factor
5. **step-up**: which actions need a recent or stronger login (`mfa.stepUpActions`, `mfa.stepUpMaxAuthAge`), and how the server checks it
6. **protection against guessing** (`loginProtection.*`), without letting a stranger lock someone out

### 4. Design the recovery

Follow [recovery.md](references/recovery.md). Decide per group what happens after a lost password, a lost factor, and when both are gone; who may help, and how the help desk knows who is calling.

### 5. Design identities and the life of the account

Follow [identities.md](references/identities.md): stable key of an account, sign-up, when two identities may be linked, change of email address, notifications, deactivation and deletion.

### 6. Play through the cases

Take every case from [the case list](references/recovery.md#cases-to-play-through) and walk through the design, step by step, for each group it applies to. Write down the result: the person gets in, the attacker stays out, or not. A case that fails means that the design changes, or that the user accepts the risk by name. Do not skip this step; it finds the gaps between parts that look fine alone.

### 7. Check against the policy

For each entry in scope, say whether the design meets it, deviates from it or leaves it open. Leave out `password.*` if no passwords are used.

### 8. Write the design document

**Always write the document**, also if questions are open or the user asked only for a recommendation. An answer in the chat does not replace it. Use the [design template](references/design-template.md). Write to the path the user names, otherwise to `auth-account-design.md` in the project root (or `docs/` if the project has one). If the file exists, read it first, treat it as the earlier design and ask before replacing it, or add the date to the name. Write in the language the user uses.

Then tell the user in a few lines: the way in and the way back for each group, cases that still fail, what is open, and where the document is. Offer the next steps: implement it with the provider's settings or the setup skill for their framework, if this collection has one, then check the result with `auth-code-review`.

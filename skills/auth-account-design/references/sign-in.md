# Sign-in, factors and step-up

References: NIST SP 800-63B-4 (authenticators and their life cycle), Web Authentication Level 3 (W3C), OWASP Authentication and Multifactor Authentication cheat sheets. Policy values win over numbers here.

## Choosing factors

| Way in | Stops phishing | Alone enough for MFA | Notes |
| --- | --- | --- | --- |
| Passkey, synced (`passkey`) | Yes | Yes, if the device checks the user (PIN or biometrics) | Best default. As safe as the account that syncs it (Apple, Google, password manager) |
| Security key or device-bound passkey (`security_key`) | Yes | Yes, with PIN | For admins and high risk. Two keys per person |
| Authenticator app, code (`totp`) | No | No | Works offline, widely known. Codes can be phished |
| Push with number matching (`push_number_matching`) | No | No | Needs an app and limits on requests. Never push without number matching |
| SMS or voice (`sms`) | No | No | Number can be taken over. NIST restricts its use. Only as a step on the way to something better, and only if the policy allows it |
| Code or link by email (`email`) | No | No | Not a second factor: the mailbox usually resets the password too. NIST does not accept it for out-of-band authentication |
| Password | No | No | Only with the rules below |

Choose in this order:

1. **Staff and company customers**: single sign-on at their own provider. Their provider does MFA; ask for proof in the token (`acr`, `amr`) if it matters.
2. **Admins**: phishing-resistant only, no weaker fallback. If a required assurance level forbids exportable keys (NIST AAL3 does), use device-bound keys.
3. **Everyone else**: passkey as the main way, a password with a second factor or a company or social login as a fallback. Whatever is offered as a fallback sets the real strength of the account.

## Passkeys

Decide and write down:

- **RP ID**: the domain to which passkeys are bound. It cannot be changed later without new passkeys for everybody. Choose the registrable domain (`example.com`) if several subdomains need it and all of them are trusted; otherwise the login host. For several domains, prefer one central login host; related origin requests (`/.well-known/webauthn`) are the alternative, so check browser support.
- **Where passkeys live**: at the identity provider, not in each application.
- **User verification**: `required` if the passkey stands for two factors. The server must check the flag in the answer.
- **Sign-in without a user name**: discoverable credentials, offered in the autofill of the user name field. This also avoids showing which accounts exist.
- **Several per account**: let users add, name and remove them, with date of creation and last use. Suggest a second one when the first is not synced.
- **Moving users over**: offer a passkey right after a successful login, not at sign-up only. Browsers that support conditional creation can add one after a password login without another prompt; check the capability first.
- **After migration**: an account with a passkey and an old password is as weak as the password. Say when the password is removed or needs a second factor.
- **Attestation**: ask for it only if the company must allow certain key models.
- **Deleted on the server, still on the device**: use the WebAuthn signal methods where they are supported, and a clear error text elsewhere.
- **Shared or old devices**: use a passkey on a phone by QR code, or the fallback.

## Passwords

Only if passwords stay (`password.allowed`):

- Length instead of complexity rules, long maximum, paste and password managers allowed, no forced regular change.
- `password.minLengthWithMfa` may be used only for groups where a second factor is **always** required, recovery included. If MFA is optional, `password.minLength` applies to everyone in the group.
- Check new passwords against known breached ones without sending the password away (a local list, or a service that gets only the start of a hash).
- Storage: `password.hashAlgorithms`. Old hashes are upgraded at the next login; wrap or expire those of users who do not come back.
- Never mail passwords, not even temporary ones. Admins start a reset; they do not set passwords.

## Enrolling a factor

The weak moment: whoever signs in first with a stolen password enrols their own factor.

- Enrol during sign-up, or in a session that was just authenticated with all factors the account has.
- For existing users without a factor, ask for proof beyond the password at enrolment, such as a code to the verified address, and tell them through every known channel.
- Require two ways in: second passkey, authenticator app, or recovery codes (`mfa.recoveryCodes`).
- Set a date from which the group needs a factor. Say what happens to people who do nothing.
- Adding or removing a factor is a step-up action and sends a notification.

## Step-up

Ask again for actions in `mfa.stepUpActions` if the login is older than `mfa.stepUpMaxAuthAge`. Suggest further actions that fit the system: payment, export of data, deletion of the account, new API key.

With OpenID Connect:

1. The application sends a new authorization request with `max_age`, and with `acr_values` if a stronger factor is needed.
2. It checks `auth_time` and `acr` in the new ID token. Sending the parameter alone proves nothing.
3. An API asks for it with the error `insufficient_user_authentication` (RFC 9470), and checks the same claims in the access token.
4. The proof counts for the action and a short time, not for the rest of the session.

Check that the provider supports this: the meaning of `acr` values is its own configuration.

Do not skip the second factor on known devices unless `mfa.rememberDeviceMaxAge` allows it. Never skip it for step-up.

## Guessing and stuffing

- Count failures per account and limit per address (`loginProtection.*`). Prefer growing delays to a lock, because a lock lets a stranger shut somebody out. Count second-factor and recovery attempts too.
- A passkey login keeps working while password attempts are delayed.
- Same answer and timing for known and unknown accounts (`loginProtection.preventUserEnumeration`), at login, **sign-up** and reset. At sign-up, say "check your mail" in both cases and tell the owner of an existing account by mail.
- Tell the user about a login from a new device (`loginProtection.notifyOnNewDevice`), with a way to react.

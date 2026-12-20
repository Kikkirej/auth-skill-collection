# Recovery

References: NIST SP 800-63B-4 section 4.2 (account recovery), OWASP Forgot Password cheat sheet. Policy values win over numbers here.

## Principle

Ask for each path: **what does someone need to get in this way?** Compare it with the normal login. If the login needs two factors and recovery needs one, recovery is the real login.

## Lost password

1. The user enters the address. The answer is always the same, whether the account exists or not.
2. The **verified** address gets a link: random, single use, at most `recovery.resetLinkMaxLifetime`, stored as a hash. It is built from a configured host name, never from the request. Opening the link changes nothing; mail scanners open links too.
3. A user with a second factor must also use it, or a recovery code (`recovery.requireMfaOnReset`).
4. After the new password is set: end other sessions and refresh tokens, cancel other open links, notify the user, and let them sign in normally. No automatic login.

Accounts without a password (passkey, social or company login) must not get one through this path. Send a mail that says how they sign in.

## Lost factor, password or passkey still there

In this order:

1. another enrolled factor or passkey
2. a recovery code: `mfa.recoveryCodes` codes, at least 64 bits of randomness, shown once, stored as hashes, each used once. Tell the user when one was used and when few are left
3. the recovery with a person, below

Then the user enrols a new factor at once, and the lost one is removed.

A synced passkey usually comes back with the platform account on a new device. Say this in the help text, but do not rely on it.

## Everything lost

Choose what fits the value of the account:

| Option | Fits | Needs |
| --- | --- | --- |
| Two separate proofs (for example a code to the verified address **and** a recovery contact or a code by post) | Consumers with moderate risk | Both set up before the loss |
| Waiting period with notices to all known channels, any of which can stop it | Consumers | Days, not minutes. Alone not enough for high risk |
| Identity check again, in the same strength as at sign-up | Accounts bound to a checked identity | A process or service; data protection |
| Manager or colleague confirms in person or by video | Staff | Two people, recorded |
| No recovery; a new account | Low value or anonymous accounts | Said clearly at sign-up |

Never: security questions, date of birth or customer number as proof, a single text message, an unverified new address given by the caller.

## Help desk

Attackers call the help desk, because it is often the easiest way around MFA.

- Support starts the normal recovery. It cannot set passwords, read codes, enrol factors or change the address on its own.
- The caller proves who they are through a channel that was known before the call: call back a stored number, a push to an enrolled device, the manager. Never through data that can be looked up.
- Resetting a factor for an admin needs two people.
- A temporary access code is single use, short-lived, given only after the check, and good only for enrolling a new factor.
- Each case is logged with who, why and which proof (`audit.events`), and the user is told on all known channels.
- Urgency is a warning sign. Write down that support may say no.

## Emergency access for administrators

If the provider itself fails or all admins are locked out: two separate accounts, security keys stored in different places, not dependent on single sign-on, alarm on every use, tested regularly.

## After a takeover

Plan it as well: the user or support ends all sessions and tokens, removes factors, linked identities, API keys and forwarding addresses added since the takeover, and restores access through a channel that was **not** changed recently.

## Cases to play through

For each group, walk through the design and write down the result.

| # | Case | The design passes if |
| --- | --- | --- |
| 1 | Phone lost, the only device with a factor | The user gets in again without weakening the account for others |
| 2 | Phone and password manager lost on holiday | There is a described way, or a clear "no" that was told beforehand |
| 3 | Attacker controls the mailbox | Mailbox alone is not enough to get in to accounts with a second factor |
| 4 | Attacker has the password from another site's leak | No login, and no enrolment of their own factor |
| 5 | Attacker runs a copy of the login page in real time | Groups with phishing-resistant factors are safe, also through the fallback |
| 6 | Attacker takes over the phone number | Number alone resets nothing |
| 7 | Attacker calls the help desk and knows personal data | Support cannot help them |
| 8 | Attacker uses an unlocked, signed-in computer | Cannot change factors, address or password without step-up |
| 9 | Attacker signs up with the victim's address before the victim does | The victim's later login does not join the attacker's account |
| 10 | Attacker makes an account at a social provider with the victim's address | It is not linked to the victim's account |
| 11 | User changes the email address, or loses the old mailbox | Old address is told and can object; the account survives |
| 12 | Address or phone number is given to a new person | The new owner does not get the old account |
| 13 | Employee leaves the company | Access ends everywhere, in a known time, also for sessions and local passwords |
| 14 | Stranger fails the login many times on purpose | The real user can still get in |
| 15 | The only administrator is unavailable | Emergency access works without a shared password |

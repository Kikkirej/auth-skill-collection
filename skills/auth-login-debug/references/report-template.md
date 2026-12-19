# Report template

Keep the sections and their order. Translate headings if the report is not in English. Keep it short: the reader wants to know what was wrong, what was changed and whether it works now. Write "None" in an empty section.

Never put codes, tokens, cookies, state values, secrets, user names or mail addresses into the report. Use the helper's labels, such as `code#1`.

Mark each statement in the evidence as *observed* (seen in a capture, log or answer) or *inferred*.

````markdown
# Login problem: <symptom in a few words>

| | |
| --- | --- |
| Date | <YYYY-MM-DD> |
| Environment | <application, provider, stage> |
| Status | <Fixed and verified; fixed, not verified; cause found, not fixed; cause not found> |
| Evidence from | <configuration, logs, browser, HAR file, mitmproxy> |
| Helper script | <used: yes or no> |

## 1. Cause

<Two or three sentences in plain words: what is wrong, where, and why this leads to the symptom. If the cause was not found: what is ruled out, and the best remaining explanation.>

## 2. Evidence

| Step | Expected | Seen | Source |
| --- | --- | --- | --- |
| <for example token request> | <same redirect URI as in the login> | <differs in the final slash> | <observed, HAR #5> |

## 3. Fix

<What was changed or must be changed, with file and line or the exact provider setting. Name the policy entries it touches and whether it fits them.>

## 4. Verification

<How the login was repeated, the result, the check that the protection still works, and the regression test. "Not verified" with the reason, if so.>

## 5. Ruled out

<Other causes that were checked, and how.>

## 6. Left over

<Temporary changes that still exist, captures that must be deleted, secrets that should be rotated, and other weaknesses seen on the way, one line each.>
````
